import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { isGitGrantComponent } from '../access-contract.mjs';
import { validateDocumentRequest } from '../document-store.mjs';

const COMMIT_ID = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const DOCUMENT_ID = /^doc_[A-Za-z0-9_-]{16,128}$/;
const MAX_DOCUMENT_BYTES = 1024 * 1024;

function readGit(repository, args, maxBuffer = 16 * 1024) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('GIT_')));
  const result = spawnSync('git', ['--no-replace-objects', '--literal-pathspecs', '-C', repository, ...args], {
    env: { ...env, GIT_ALLOW_PROTOCOL: '', GIT_NO_LAZY_FETCH: '1', GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' },
    maxBuffer,
    timeout: 10_000,
  });
  if (result.status !== 0 || result.error) throw new Error('git_document_source_unavailable');
  return result.stdout;
}

function allowedDocument(source, documentId) {
  const entries = source.documents.filter(entry => entry?.documentId === documentId);
  if (entries.length !== 1) throw new Error('git_document_not_allowlisted');
  const entry = entries[0];
  if (typeof entry.path !== 'string' || entry.path.length > 4096 || /[\\\x00-\x1f\x7f]/u.test(entry.path)
    || entry.path.split('/').some(part => part === '' || part === '.' || part === '..')
    || !['text/markdown', 'text/plain'].includes(entry.mediaType)
    || source.documents.filter(other => other?.path === entry.path).length !== 1) {
    throw new Error('git_document_invalid_mapping');
  }
  return entry;
}

export function planGitDocument({ source, documentId, sourceRevision, observedAt, current = null }) {
  if (typeof sourceRevision !== 'string' || !COMMIT_ID.test(sourceRevision)
    || typeof observedAt !== 'string' || !Number.isFinite(Date.parse(observedAt))) {
    throw new Error('git_document_invalid_snapshot');
  }
  if (typeof source?.repository !== 'string' || !isAbsolute(source.repository) || !Array.isArray(source.documents)
    || !isGitGrantComponent(source.vaultId) || !isGitGrantComponent(source.sourceInstance)
    || typeof source.actor !== 'string' || !source.actor
    || typeof documentId !== 'string' || !DOCUMENT_ID.test(documentId)) {
    throw new Error('git_document_invalid_source');
  }
  const { path, mediaType } = allowedDocument(source, documentId);
  const repository = realpathSync(source.repository);
  if (readGit(repository, ['rev-parse', '--show-toplevel']).toString('utf8').trimEnd() !== repository
    || readGit(repository, ['cat-file', '-t', sourceRevision]).toString('ascii').trim() !== 'commit') {
    throw new Error('git_document_invalid_snapshot');
  }

  const entry = readGit(repository, ['ls-tree', '-z', sourceRevision, '--', path]).toString('utf8');
  const treeEntry = /^100(?:644|755) blob ([a-f0-9]{40}|[a-f0-9]{64})\t([^\0]+)\0$/u.exec(entry);
  if (!treeEntry || treeEntry[2] !== path) throw new Error('git_document_not_regular');
  const blobId = treeEntry[1];
  const size = Number(readGit(repository, ['cat-file', '-s', blobId]).toString('ascii').trim());
  if (!Number.isSafeInteger(size) || size < 0 || size > MAX_DOCUMENT_BYTES) {
    throw new Error('git_document_size_limit');
  }
  const bytes = readGit(repository, ['cat-file', 'blob', blobId], MAX_DOCUMENT_BYTES);
  if (bytes.length !== size || bytes.includes(0)) throw new Error('git_document_invalid_text');
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  const contentDigest = 'sha256:' + createHash('sha256').update(bytes).digest('hex');

  if (current !== null) {
    const prior = current.provenance;
    if (current.documentId !== documentId || current.vaultId !== source.vaultId
      || prior?.sourceKind !== 'git' || prior.sourceInstance !== source.sourceInstance
      || typeof prior.sourceRevision !== 'string' || !COMMIT_ID.test(prior.sourceRevision)
      || !Number.isSafeInteger(current.revision) || current.revision < 1 || current.tombstone !== false) {
      throw new Error('git_document_current_mismatch');
    }
    if (prior.sourceRevision === sourceRevision) {
      if (current.path !== path || current.mediaType !== mediaType || current.contentDigest !== contentDigest) {
        throw new Error('git_document_snapshot_mismatch');
      }
      return null;
    }
    if (readGit(repository, ['merge-base', prior.sourceRevision, sourceRevision]).toString('ascii').trim() !== prior.sourceRevision) {
      throw new Error('git_document_non_fast_forward');
    }
  }

  const revision = (current?.revision ?? 0) + 1;
  const sourceModifiedAt = readGit(repository, ['show', '-s', '--format=%cI', sourceRevision]).toString('ascii').trim();
  const document = {
    schema: 'amf.document/v1', documentId, vaultId: source.vaultId, path,
    previousPath: current && current.path !== path ? current.path : null,
    revision, contentDigest, mediaType, sourceModifiedAt, tombstone: false,
    extraction: { status: 'extracted', extractor: 'git-utf8', provider: null, textDigest: contentDigest, errorCode: null },
    provenance: {
      sourceKind: 'git', sourceInstance: source.sourceInstance, sourceRevision,
      observedAt: new Date(observedAt).toISOString(), actor: source.actor,
    },
  };
  return validateDocumentRequest({
    document,
    text,
    expectedRevision: current?.revision ?? null,
    idempotencyKey: `doc:${source.vaultId}:${documentId.slice(4)}:${revision}:${contentDigest.slice(7)}`,
  });
}
