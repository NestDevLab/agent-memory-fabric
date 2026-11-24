import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { MemoryDocumentStore } from '../src/document-store.mjs';
import { planGitDocument } from '../src/ingest/git-document-source.mjs';

const repository = fileURLToPath(new URL('../', import.meta.url));
const path = 'docs/document-contract-v1.md';
const documentId = 'doc_fixture-document-contract';
const sourceRevision = execFileSync('git', ['-C', repository, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
const observedAt = '2026-01-01T00:00:00.000Z';
const source = {
  repository, sourceInstance: 'fixture-repository', actor: 'service:fixture-importer', vaultId: 'fixture-vault',
  documents: [{ documentId, path, mediaType: 'text/markdown' }],
};
const input = { source, documentId, sourceRevision, observedAt };

test('Git planner reads the pinned blob and produces a deterministic AMF request', () => {
  const request = planGitDocument(input);
  const bytes = execFileSync('git', ['-C', repository, 'cat-file', 'blob', sourceRevision + ':' + path]);
  assert.deepEqual(Buffer.from(request.text, 'utf8'), bytes);
  assert.equal(request.document.contentDigest, 'sha256:' + createHash('sha256').update(bytes).digest('hex'));
  assert.equal(request.document.provenance.sourceRevision, sourceRevision);
  assert.equal(request.document.provenance.observedAt, observedAt);
  assert.equal(request.document.sourceModifiedAt, execFileSync('git', ['-C', repository, 'show', '-s', '--format=%cI', sourceRevision], { encoding: 'utf8' }).trim());
  assert.deepEqual(planGitDocument(input), request);
  assert.equal(request.expectedRevision, null);

  const store = new MemoryDocumentStore();
  assert.equal(store.upsert(request).duplicate, false);
  assert.equal(store.upsert(request).duplicate, true);
  const current = store.read({ documentId });
  assert.equal(planGitDocument({ ...input, current }), null);
  assert.throws(() => planGitDocument({ ...input, current: { ...current, contentDigest: 'sha256:' + '0'.repeat(64) } }), /git_document_snapshot_mismatch/);
  assert.throws(() => planGitDocument({ ...input, current: { ...current, tombstone: true } }), /git_document_current_mismatch/);
  assert.throws(() => planGitDocument({ ...input, current: { ...current, vaultId: 'other-vault' } }), /git_document_current_mismatch/);
});

test('Git planner limits reads to a unique configured path and a commit at the configured root', () => {
  assert.throws(() => planGitDocument({ ...input, documentId: 'doc_other-fixture-document' }), /git_document_not_allowlisted/);
  assert.throws(() => planGitDocument({ ...input, sourceRevision: 'HEAD' }), /git_document_invalid_snapshot/);
  const blob = execFileSync('git', ['-C', repository, 'rev-parse', sourceRevision + ':' + path], { encoding: 'utf8' }).trim();
  assert.throws(() => planGitDocument({ ...input, sourceRevision: blob }), /git_document_invalid_snapshot/);
  assert.throws(() => planGitDocument({ ...input, source: { ...source, repository: repository + 'docs' } }), /git_document_invalid_snapshot/);
  for (const invalidPath of ['../outside.md', 'docs//duplicate.md', 'docs/./nested.md', '/absolute.md']) {
    const documents = [{ ...source.documents[0], path: invalidPath }];
    assert.throws(() => planGitDocument({ ...input, source: { ...source, documents } }), /git_document_invalid_mapping/);
  }
  const documents = [source.documents[0], { ...source.documents[0], documentId: 'doc_other-fixture-document' }];
  assert.throws(() => planGitDocument({ ...input, source: { ...source, documents } }), /git_document_invalid_mapping/);
  const missing = [{ ...source.documents[0], path: 'docs/not-in-this-commit.md' }];
  assert.throws(() => planGitDocument({ ...input, source: { ...source, documents: missing } }), /git_document_not_regular/);
});
