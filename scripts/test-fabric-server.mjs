import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { FabricStore, MemoryCatalog, MemoryRawStore } from '../src/fabric-store.mjs';
import { aadSha256For } from '../src/amf-memory-record-validator.mjs';
import { createAgentMemoryFabricServer, loadAuthRegistry } from '../src/server.mjs';
import { ContextTokenVerifier, issueContextToken, issueSessionRouteBinding, requestDigest } from '../src/context-token.mjs';
import { buildContextRequest } from '../src/access-contract.mjs';
import { CanonicalPamBridge, CuratorReceiptCoordinator, MemoryReceiptLedger } from '../src/canonical-memory-bridge.mjs';
import { MemoryDocumentStore } from '../src/document-store.mjs';
import { aggregatePauseCheckpointInputs, createPauseManifest, verifyPauseManifest } from '../src/migration-pause.mjs';
import { INTERACTIVE_MCP_TOOLS } from '../src/operator/interactive-mcp-provisioning.mjs';
import { INTERACTIVE_MCP_PROPOSAL_CANDIDATE_SCHEMA } from '../src/operator/interactive-mcp-contract.mjs';

const testPolicyPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', 'config', 'policies.example.json');
const CONTEXT_RING = { currentKeyVersion: 'ctx-v1', keys: { 'ctx-v1': Buffer.alloc(32, 7).toString('base64') } };
const CONTEXT_NOW = Date.parse('2026-07-12T12:00:00Z');
const ROOM_A = `hmac-sha256:routing-v1:${'a'.repeat(64)}`;
const ROOM_B = `hmac-sha256:routing-v1:${'b'.repeat(64)}`;
const documentFixture = JSON.parse(fs.readFileSync(new URL('./fixtures/contracts/obsidian-document-lifecycle.json', import.meta.url), 'utf8'));
const migrationKey = { schema: 'amf.migration-signing-key/v1', keyId: 'migration-key-test', key: Buffer.alloc(32, 9).toString('base64') };
function verifiedMigrationPause() {
  const checkpoint = (id, byte) => ({ id, digest: `sha256:${byte.repeat(64)}` });
  const collectorId = `pause-collector-${'7'.repeat(64)}`;
  const child = {
    schema: 'amf.migration-pause-checkpoints/v1', manifestId: 'pause-manifest-test', revision: 1,
    keyId: 'migration-key-test', pause: { state: 'paused',
      collectorCursor: checkpoint('collector-cursor-test', '1'), pendingOutbox: checkpoint('pending-outbox-test', '2'),
      acknowledgements: checkpoint('acknowledgements-test', '3'), deadLetters: checkpoint('dead-letters-test', '4'),
      sourceCheckpoint: checkpoint('source-checkpoint-test', '5'), nativeTranscriptAuthority: checkpoint('native-authority-test', '6'),
      evidence: checkpoint(collectorId, '7') }
  };
  const aggregate = aggregatePauseCheckpointInputs([child], { schema: 'amf.migration-pause-collector-roster/v1',
    manifestId: 'pause-manifest-test', revision: 1, keyId: 'migration-key-test', collectors: [collectorId] });
  return verifyPauseManifest(createPauseManifest(aggregate, migrationKey), migrationKey);
}
function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
function contextTokenFor({ actor = 'test-actor', purpose, operation, input, room = ROOM_A,
  conversationKind = 'group', contextTags = null, canonicalScopes = ['room:team'] }) {
  return issueContextToken({ actor, runtime: 'principia', profile: 'test', conversationKind,
    contextTags: contextTags || { conversation: [room], room: [room] }, canonicalScopes,
    purpose, policyRevision: 'policy-test', issuedAt: new Date(CONTEXT_NOW - 1000).toISOString(),
    expiresAt: new Date(CONTEXT_NOW + 60_000).toISOString(), nonce: crypto.randomBytes(16).toString('base64url'),
    requestDigest: requestDigest(buildContextRequest(operation, input)) }, CONTEXT_RING);
}

function makeStore() {
  return new FabricStore({
    rawStore: new MemoryRawStore({ encryptionKey: crypto.randomBytes(32).toString('base64') }),
    catalog: new MemoryCatalog()
  });
}

function canonicalRecord(text, scope = 'main-lab', revision = 1) {
  const timestamp = '2026-07-11T12:00:00Z';
  const canonicalScope = scope.includes(':') ? scope : `domain:${scope}`;
  const record = {
    schema: 'amf-memory/v1', id: `mem_${crypto.createHash('sha256').update(`${scope}:${text}`).digest('hex').slice(0, 16)}`, revision,
    claimType: 'fact', scope: { type: 'domain', id: canonicalScope }, visibility: 'restricted',
    subjects: [{ identityId: 'agent:test', role: 'owner' }],
    claim: { encoding: 'sealed', alg: 'AES-256-GCM', kekId: 'kek:test-v1', keyRef: 'key:test-record-v1', iv: Buffer.alloc(12, 1).toString('base64'), ciphertext: Buffer.from(text).toString('base64'), tag: Buffer.alloc(16, 2).toString('base64'), aadSha256: '' },
    confidence: { score: 0.9, basis: 'asserted', assessedAt: timestamp },
    provenance: [{ sourceType: 'test', sourceId: 'test-suite', eventId: 'event-stable-0001', contentSha256: crypto.createHash('sha256').update(text).digest('hex'), capturedAt: timestamp }],
    lifecycle: { status: 'active', validFrom: timestamp, validTo: null, supersedes: [], revokedAt: null, revocationReason: null },
    createdAt: timestamp, updatedAt: timestamp
  };
  record.claim.aadSha256 = aadSha256For(record);
  return record;
}

function canonicalProposal(text, scope = 'main-lab', revision = 1) {
  return { record: canonicalRecord(text, scope, revision), rationale: 'test_evidence', expectedRevision: revision - 1 };
}

async function withServer(run, { sessionOptions, clock, configuredSessionReader = true, conversationSessionReaderConfigured = configuredSessionReader,
  sessionReader: sessionReaderOverride, conversationSessionReader: conversationSessionReaderOverride, extractorSessionReader,
  fabricStore: fabricStoreOverride,
  canonicalStore, documentStore, contextVerifier, receiptCoordinator, routeManifestSetup, migrationPause } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'amf-server-'));
  const registryPath = path.join(dir, 'auth.json');
  const registry = {
    rows: [
      {
        token: 'test-token',
        active: true,
        actor: 'test-actor',
        mode: 'allow_all',
        allowedScopes: '*',
        permissions: '*'
      },
      {
        token: 'limited-token',
        active: true,
        actor: 'limited-actor',
        mode: 'scoped',
        allowedScopes: 'main-lab,room:team',
        permissions: 'memory:search,memory:read,sessions:read,purpose:continuity_resume,purpose:incident_debug,purpose:operator_review'
      },
      {
        token: 'curator-token',
        active: true,
        actor: 'curator-actor',
        mode: 'scoped',
        allowedScopes: 'domain:main-lab',
        permissions: 'memory:curate'
      },
      {
        token: 'applicator-token',
        active: true,
        actor: 'applicator-actor',
        mode: 'scoped',
        allowedScopes: 'domain:main-lab',
        permissions: 'memory:apply-receipt'
      },
      {
        token: 'curator-two-token', active: true, actor: 'curator-two', mode: 'scoped',
        allowedScopes: 'domain:main-lab', permissions: 'memory:curate'
      },
      {
        tokenSha256: '556510a5888bb3f061617bfec75649cbe0d04f8c5efe6a2807a9ca3ef231f382',
        active: true,
        actor: 'search-only',
        mode: 'scoped',
        allowedScopes: 'main-lab',
        permissions: 'memory:search,purpose:operator_review'
      },
      {
        token: 'tirrenia-token',
        active: true,
        actor: 'tirrenia-actor',
        mode: 'scoped',
        allowedScopes: 'tirrenia',
        permissions: 'memory:read,sessions:read,purpose:operator_review'
      },
      {
        token: 'doc-limited-token', active: true, actor: 'doc-limited-actor', mode: 'scoped',
        allowedScopes: 'main-lab', allowedVaults: ['vault-other'],
        permissions: 'documents:search,documents:read,purpose:operator_review'
      }
    ]
  };
  const writeRegistry = () => fs.writeFileSync(registryPath, JSON.stringify(registry));
  writeRegistry();
  const originalRegistry = process.env.AMF_AUTH_REGISTRY_PATH;
  process.env.AMF_AUTH_REGISTRY_PATH = registryPath;
  const fabricStore = fabricStoreOverride || makeStore();
  const sessionReader = sessionReaderOverride || {
    kind: 'test-session-reader',
    configured: true,
    async search({ query }) { return { items: [{ id: 'session-1', title: query, scope: 'main-lab', ownerActor: 'test-actor', conversationKind: 'group', contextTags: { conversation: [ROOM_A], room: [ROOM_A] } }] }; },
    async get({ id }) { return { id, title: 'Session', scope: 'main-lab', ownerActor: 'test-actor', conversationKind: 'group', contextTags: { conversation: [ROOM_A], room: [ROOM_A] } }; },
    async transcript({ id, view }) { return { id, view, items: [], nextCursor: null }; }
  };
  const effectiveContextVerifier = contextVerifier || new ContextTokenVerifier({ keyRing: CONTEXT_RING, policyRevision: 'policy-test', clock: () => CONTEXT_NOW });
  const routeManifestPath = path.join(dir, 'session-routes.json');
  fs.writeFileSync(routeManifestPath, JSON.stringify({ schema: 'amf.session-route-manifest/v1', bindings: [
    issueSessionRouteBinding({ actor: 'test-actor', canonicalScope: 'room:team', conversationKind: 'group',
      contextTags: { conversation: [ROOM_A], room: [ROOM_A] } }, CONTEXT_RING),
    issueSessionRouteBinding({ actor: 'limited-actor', canonicalScope: 'room:team', conversationKind: 'group',
      contextTags: { conversation: [ROOM_A], room: [ROOM_A] } }, CONTEXT_RING),
    issueSessionRouteBinding({ actor: 'tirrenia-actor', canonicalScope: 'tirrenia', conversationKind: 'session',
      contextTags: { conversation: [ROOM_A], room: [ROOM_A] } }, CONTEXT_RING)
  ] }), { mode: 0o600 });
  fs.chmodSync(routeManifestPath, 0o600);
  const effectiveRouteManifestPath = routeManifestSetup
    ? routeManifestSetup({ dir, routeManifestPath }) || routeManifestPath : routeManifestPath;
  const server = createAgentMemoryFabricServer({ fabricStore, canonicalStore,
    documentStore,
    contextVerifier: effectiveContextVerifier, routeManifestPath: effectiveRouteManifestPath, receiptCoordinator,
    sessionReader: configuredSessionReader ? sessionReader : undefined,
    conversationSessionReader: conversationSessionReaderConfigured ? (conversationSessionReaderOverride || sessionReader) : undefined,
    extractorSessionReader,
    sessionOptions, clock,
    policyPath: testPolicyPath, migrationPause });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const api = async (pathname, options = {}) => {
    const response = await fetch(`${baseUrl}${pathname}`, {
      ...options,
      headers: {
        authorization: 'Bearer test-token',
        'content-type': 'application/json',
        ...(options.headers || {})
      }
    });
    const text = await response.text();
    return { response, body: text ? JSON.parse(text) : null };
  };
  try {
    await run({ api, baseUrl, fabricStore, registry, writeRegistry, routeManifestPath: effectiveRouteManifestPath });
  } finally {
    await new Promise(resolve => server.close(resolve));
    if (originalRegistry === undefined) delete process.env.AMF_AUTH_REGISTRY_PATH;
    else process.env.AMF_AUTH_REGISTRY_PATH = originalRegistry;
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('v2 REST queues idempotently while canonical read never exposes proposal payloads', async () => {
  await withServer(async ({ api, fabricStore }) => {
    const request = {
      method: 'POST',
      headers: { 'idempotency-key': 'event-123' },
      body: JSON.stringify(canonicalProposal('Remember the appointment'))
    };
    const first = await api('/v2/memory/proposals', request);
    const duplicate = await api('/v2/memory/proposals', request);

    assert.equal(first.response.status, 202);
    assert.equal(first.body.ok, true);
    assert.equal(first.body.meta.service, 'agent-memory-fabric');
    assert.equal(first.body.data.status, 'queued');
    assert.equal(first.body.data.idempotencyKey, 'event-123');
    assert.equal(duplicate.response.status, 200);
    assert.equal(duplicate.body.data.proposalId, first.body.data.proposalId);
    assert.equal(duplicate.body.data.duplicate, true);
    assert.equal(duplicate.body.data.idempotencyKey, 'event-123');

    const status = await api(`/v2/memory/proposals/${first.body.data.proposalId}`);
    assert.equal(status.body.data.status, 'queued');
    assert.equal(status.body.data.record, undefined);
    const read = await api(`/v2/memory/${first.body.data.proposalId}?purpose=operator_review`);
    assert.equal(read.response.status, 503);
    assert.equal(read.body.error.code, 'canonical_store_unconfigured');
    assert.equal(JSON.stringify(read.body).includes('Remember the appointment'), false);
  });
});

test('verified migration pause keeps status readable and fences RAW ingest before body, storage, or audit', async () => {
  const fabricStore = makeStore();
  let ingestCalls = 0;
  let auditCalls = 0;
  const originalIngest = fabricStore.ingestRawEvent.bind(fabricStore);
  const originalAudit = fabricStore.audit.bind(fabricStore);
  fabricStore.ingestRawEvent = async (...args) => { ingestCalls += 1; return originalIngest(...args); };
  fabricStore.audit = async (...args) => { auditCalls += 1; return originalAudit(...args); };
  const migrationPause = verifiedMigrationPause();

  await withServer(async ({ api }) => {
    const status = await api('/v2/status');
    assert.equal(status.response.status, 200);
    assert.deepEqual(status.body.data.migration, { rawIngest: {
      state: 'paused', health: 'degraded', verified: true,
      manifestId: 'pause-manifest-test', revision: 1
    } });
    assert.doesNotMatch(JSON.stringify(status.body.data.migration), /key|digest|checkpoint/i);
    const unauthenticated = await api('/v2/ingest/raw-events', {
      method: 'POST', headers: { authorization: '' }, body: '{'
    });
    assert.equal(unauthenticated.response.status, 401);
    const forbidden = await api('/v2/ingest/raw-events', {
      method: 'POST', headers: { authorization: 'Bearer limited-token' }, body: '{'
    });
    assert.equal(forbidden.response.status, 403);
    const auditBeforeIngest = auditCalls;
    const result = await api('/v2/ingest/raw-events', { method: 'POST', body: '{' });
    assert.equal(result.response.status, 503);
    assert.equal(result.body.error.code, 'migration_paused');
    assert.equal(ingestCalls, 0);
    assert.equal(auditCalls, auditBeforeIngest);
  }, { fabricStore, migrationPause });
});

test('RAW ingest behavior is unchanged when no migration pause is configured', async () => {
  await withServer(async ({ api, fabricStore }) => {
    const auditBefore = fabricStore.catalog.auditEvents.length;
    const result = await api('/v2/ingest/raw-events', { method: 'POST', body: '{' });
    assert.equal(result.response.status, 400);
    assert.equal(result.body.error.code, 'invalid_json');
    assert.equal(fabricStore.catalog.auditEvents.length, auditBefore + 1);
    const status = await api('/v2/status');
    assert.equal(status.body.data.migration, undefined);
  });
});

test('memory_status/allowed is sampled and flushed before the fabric store closes on shutdown', async () => {
  const fabricStore = makeStore();
  const order = [];
  const originalAudit = fabricStore.audit.bind(fabricStore);
  fabricStore.audit = async event => {
    await new Promise(resolve => setTimeout(resolve, 20));
    order.push(`audit:${event.action}:${event.details?.sampledCount ?? '-'}`);
    return originalAudit(event);
  };
  let closed;
  const closedPromise = new Promise(resolve => { closed = resolve; });
  fabricStore.close = async () => { order.push('close'); closed(); };
  await withServer(async ({ api }) => {
    for (let i = 0; i < 3; i += 1) assert.equal((await api('/v2/status')).response.status, 200);
    assert.equal(fabricStore.catalog.auditEvents.filter(event => event.action === 'memory_status').length, 0);
  }, { fabricStore });
  await closedPromise;
  assert.deepEqual(order, ['audit:memory_status:3', 'close']);
  const sampled = fabricStore.catalog.auditEvents.filter(event => event.action === 'memory_status');
  assert.equal(sampled.length, 1);
  assert.equal(sampled[0].outcome, 'allowed');
  assert.equal(sampled[0].details.sampledCount, 3);
});

test('server construction rejects unverified pause-shaped state', () => {
  assert.throws(() => createAgentMemoryFabricServer({ migrationPause: {
    state: 'paused', health: 'degraded', verified: true,
    manifestId: 'pause-manifest-test', revision: 1
  } }), /migration_pause_state_invalid/);
});

test('raw extractor can read only service-authorized redacted sessions', async () => {
  const sessionReader = {
    configured: true, kind: 'extractor-test-reader',
    async search({ actor, ownerActors, context }) {
      assert.equal(actor, 'service:raw-extractor'); assert.ok(ownerActors.includes('test-actor')); assert.equal(context, null);
      return { items: [{ id: 'ses_extract', title: 'hidden', scope: 'main-lab', ownerActor: 'test-actor', conversationKind: 'session' }], nextCursor: 'signed-next' };
    },
    async get({ id, context }) { assert.equal(id, 'ses_extract'); assert.equal(context, null); return { id, scope: 'main-lab', ownerActor: 'test-actor' }; },
    async transcript({ id, view, context }) { assert.equal(id, 'ses_extract'); assert.equal(view, 'redacted'); assert.equal(context, null); return { id, view, items: [{ role: 'user', text: 'We decided to keep it slow.' }], nextCursor: null }; }
  };
  await withServer(async ({ api, fabricStore, registry, writeRegistry }) => {
    registry.rows.push({
      token: 'extractor-token', active: true, actor: 'service:raw-extractor', mode: 'scoped',
      allowedScopes: ['shared:global'], sessionOwnerActors: ['test-actor'],
      permissions: ['raw:extract', 'memory:search', 'memory:propose', 'memory:status', 'purpose:memory_curation']
    });
    writeRegistry();
    const headers = { authorization: 'Bearer extractor-token' };
    const page = await api('/v2/internal/extractor/sessions?limit=1', { headers });
    assert.equal(page.response.status, 200); assert.equal(page.body.data.items[0].id, 'ses_extract'); assert.equal(page.body.data.nextCursor, 'signed-next');
    const metadata = await api('/v2/internal/extractor/sessions/ses_extract', { headers });
    assert.equal(metadata.response.status, 200); assert.equal(metadata.body.data.id, 'ses_extract');
    const transcript = await api('/v2/internal/extractor/sessions/ses_extract/transcript?limit=100&window=newest', { headers });
    assert.equal(transcript.response.status, 200); assert.equal(transcript.body.data.view, 'redacted'); assert.equal(transcript.body.data.items[0].text, 'We decided to keep it slow.');
    const denied = await api('/v2/internal/extractor/sessions?limit=1');
    assert.equal(denied.response.status, 403);
    assert.ok(fabricStore.catalog.auditEvents.some(event => event.action === 'raw_extractor_session_read'));
    assert.ok(fabricStore.catalog.auditEvents.some(event => event.action === 'raw_extractor_transcript_read'));
  }, { sessionReader });
});

test('document REST and MCP enforce revision, vault ACL, context binding, and audit', async () => {
  const documentStore = new MemoryDocumentStore();
  await withServer(async ({ api, fabricStore }) => {
    const id = documentFixture.create.document.documentId;
    const create = await api(`/v2/documents/${id}`, { method: 'PUT', body: JSON.stringify(documentFixture.create) });
    const replay = await api(`/v2/documents/${id}`, { method: 'PUT', body: JSON.stringify(documentFixture.create) });
    assert.equal(create.response.status, 201); assert.equal(replay.response.status, 200); assert.equal(replay.body.data.duplicate, true);
    const renamed = await api(`/v2/documents/${id}`, { method: 'PUT', body: JSON.stringify(documentFixture.rename) });
    assert.equal(renamed.body.data.document.path, documentFixture.rename.document.path);

    const searchInput = { query: 'memory fabric', vaultIds: ['vault-personal'], purpose: 'operator_review' };
    const searchToken = contextTokenFor({ purpose: searchInput.purpose, operation: 'documents_search', input: searchInput });
    const searched = await api('/v2/documents/search', { method: 'POST', headers: { 'x-amf-context-token': searchToken }, body: JSON.stringify(searchInput) });
    assert.equal(searched.response.status, 200); assert.deepEqual(searched.body.data.items.map(item => item.documentId), [id]);
    assert.equal(searched.body.data.items[0].text, undefined, 'search permission must not expose the complete document body');
    assert.match(searched.body.data.items[0].snippet, /memory fabric/i);
    assert.ok(searched.body.data.items[0].snippet.length <= 600);

    const readInput = { documentId: id, revision: 1, purpose: 'operator_review' };
    const readToken = contextTokenFor({ purpose: readInput.purpose, operation: 'document_read', input: readInput });
    const read = await api('/v2/documents/read', { method: 'POST', headers: { 'x-amf-context-token': readToken }, body: JSON.stringify(readInput) });
    assert.equal(read.body.data.document.path, documentFixture.create.document.path);

    const listed = await api('/mcp/test-client/documents', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
    const toolNames = listed.body.result.tools.map(tool => tool.name);
    for (const name of ['documents_search', 'document_read', 'document_upsert', 'document_delete']) assert.ok(toolNames.includes(name));
    const mcp = await api('/mcp/test-client/documents', { method: 'POST', headers: { 'mcp-session-id': listed.response.headers.get('mcp-session-id') },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'documents_search', arguments: { ...searchInput, contextToken: searchToken } } }) });
    assert.equal(JSON.parse(mcp.body.result.content[0].text).items.length, 1);

    const forbiddenSearch = await api('/v2/documents/search', { method: 'POST', headers: { authorization: 'Bearer doc-limited-token', 'x-amf-context-token': searchToken }, body: JSON.stringify(searchInput) });
    assert.equal(forbiddenSearch.response.status, 403);
    const limitedReadToken = contextTokenFor({ actor: 'doc-limited-actor', purpose: readInput.purpose, operation: 'document_read', input: readInput });
    const forbiddenRead = await api('/v2/documents/read', { method: 'POST', headers: { authorization: 'Bearer doc-limited-token', 'x-amf-context-token': limitedReadToken }, body: JSON.stringify(readInput) });
    assert.equal(forbiddenRead.response.status, 404, 'cross-vault reads expose no document existence oracle');

    const removed = await api(`/v2/documents/${id}`, { method: 'DELETE', body: JSON.stringify(documentFixture.delete) });
    assert.equal(removed.response.status, 200); assert.equal(removed.body.data.document.tombstone, true);
    const afterDelete = await api('/v2/documents/search', { method: 'POST', headers: { 'x-amf-context-token': searchToken }, body: JSON.stringify(searchInput) });
    assert.equal(afterDelete.body.data.items.length, 0);
    const actions = fabricStore.catalog.auditEvents.map(event => event.action);
    for (const action of ['document_upsert', 'documents_search', 'document_read', 'document_delete']) assert.ok(actions.includes(action));
  }, { documentStore });
});

test('Git document writes require an exact vault and source grant for the authenticated actor', async () => {
  const documentStore = new MemoryDocumentStore();
  await withServer(async ({ api, registry, writeRegistry }) => {
    registry.rows.push({
      token: 'git-document-test-token', active: true, actor: 'client:git:fixture', mode: 'scoped',
      allowedScopes: ['domain:main-lab'], allowedVaults: ['vault-personal'],
      permissions: [
        'documents:write:git:vault-personal:fixture-repository',
        'documents:write:git:vault-personal:fixture:repository',
      ],
    });
    writeRegistry();
    const request = structuredClone(documentFixture.create);
    const provenance = {
      ...request.document.provenance,
      sourceKind: 'git',
      sourceInstance: 'fixture-repository',
      sourceRevision: 'a'.repeat(40),
      actor: 'client:git:fixture',
    };
    const { documentId, path: sourcePath, sourceModifiedAt } = request.document;
    const path = `/v2/documents/${documentId}`;
    const headers = { authorization: 'Bearer git-document-test-token' };
    const put = (patch, auth) => api(path, {
      method: 'PUT',
      headers: auth,
      body: JSON.stringify({ ...request, document: { ...request.document, provenance: { ...provenance, ...patch } } }),
    });
    assert.equal((await put({ actor: 'test-actor' }, undefined)).response.status, 403);
    assert.equal((await put({ actor: 'other-actor' }, headers)).response.status, 403);
    assert.equal((await put({ sourceInstance: 'other-repository' }, headers)).response.status, 403);
    assert.equal((await put({ sourceInstance: 'fixture:repository' }, headers)).response.status, 403);
    assert.equal((await put({ sourceRevision: 'main' }, headers)).response.status, 400);
    assert.equal((await api(path, { method: 'PUT', headers, body: JSON.stringify(request) })).response.status, 403);
    const otherVault = { ...request.document, vaultId: 'other-vault', provenance };
    assert.equal((await api(path, {
      method: 'PUT', headers, body: JSON.stringify({ ...request, document: otherVault }),
    })).response.status, 403);
    const allowed = await put({}, headers);
    assert.equal(allowed.response.status, 201);
    assert.deepEqual(allowed.body.data.document.provenance, provenance);

    const searchInput = { query: 'memory fabric', vaultIds: ['vault-personal'], purpose: 'operator_review' };
    const searchToken = contextTokenFor({ purpose: searchInput.purpose, operation: 'documents_search', input: searchInput });
    const search = await api('/v2/documents/search', {
      method: 'POST', headers: { 'x-amf-context-token': searchToken }, body: JSON.stringify(searchInput),
    });
    assert.equal(search.response.status, 200);
    const [found] = search.body.data.items;
    assert.equal(found.path, sourcePath);
    assert.equal(found.sourceModifiedAt, sourceModifiedAt);
    assert.deepEqual(found.provenance, provenance);

    const readInput = { documentId, revision: 1, purpose: 'operator_review' };
    const readToken = contextTokenFor({ purpose: readInput.purpose, operation: 'document_read', input: readInput });
    const read = await api('/v2/documents/read', {
      method: 'POST', headers: { 'x-amf-context-token': readToken }, body: JSON.stringify(readInput),
    });
    assert.equal(read.response.status, 200);
    assert.deepEqual(read.body.data.document.provenance, provenance);
  }, { documentStore });
});

test('operation grants allow read wildcards but keep proposals and document writes fail-closed', async () => {
  const documentStore = new MemoryDocumentStore();
  await withServer(async ({ api, registry, writeRegistry }) => {
    registry.rows.push({
      token: 'operation-grant-token', active: true, actor: 'operation-grant-actor', mode: 'scoped',
      // These legacy fields are deliberately narrow for rollback safety.
      allowedScopes: ['domain:main-lab'], allowedVaults: ['vault-personal'],
      readScopes: ['*'], proposeScopes: ['domain:main-lab'], readVaults: ['*'], writeVaults: ['vault-personal'],
      permissions: ['memory:search', 'memory:propose', 'documents:search', 'documents:read', 'documents:write', 'purpose:operator_review', 'purpose:memory_curation']
    });
    writeRegistry();
    const headers = { authorization: 'Bearer operation-grant-token' };
    const created = await api(`/v2/documents/${documentFixture.create.document.documentId}`, { method: 'PUT', body: JSON.stringify(documentFixture.create) });
    assert.equal(created.response.status, 201);

    const searchInput = { query: 'memory fabric', vaultIds: ['*'], purpose: 'operator_review' };
    const searchToken = contextTokenFor({ actor: 'operation-grant-actor', purpose: searchInput.purpose, operation: 'documents_search', input: searchInput });
    const searched = await api('/v2/documents/search', { method: 'POST', headers: { ...headers, 'x-amf-context-token': searchToken }, body: JSON.stringify(searchInput) });
    assert.equal(searched.response.status, 200); assert.deepEqual(searched.body.data.vaultIds, ['vault-personal']);

    const allowedProposal = await api('/v2/memory/proposals', { method: 'POST', headers: { ...headers, 'idempotency-key': 'operation-grant-allowed' }, body: JSON.stringify(canonicalProposal('allowed', 'main-lab')) });
    assert.equal(allowedProposal.response.status, 202);
    const deniedProposal = await api('/v2/memory/proposals', { method: 'POST', headers: { ...headers, 'idempotency-key': 'operation-grant-denied' }, body: JSON.stringify(canonicalProposal('denied', 'tirrenia')) });
    assert.equal(deniedProposal.response.status, 403);

    const allowedWrite = await api(`/v2/documents/${documentFixture.rename.document.documentId}`, { method: 'PUT', headers, body: JSON.stringify(documentFixture.rename) });
    assert.equal(allowedWrite.response.status, 201);
    const other = structuredClone(documentFixture.create);
    other.document.documentId = 'doc_01JYYYYYYYYYYYYYYYYYYYYYYY'; other.document.vaultId = 'vault-other';
    other.idempotencyKey = `doc:vault-other:${other.document.documentId.slice(4)}:1:${other.document.contentDigest.slice(7)}`;
    const deniedWrite = await api(`/v2/documents/${other.document.documentId}`, { method: 'PUT', headers, body: JSON.stringify(other) });
    assert.equal(deniedWrite.response.status, 403);
  }, { documentStore });
});

test('V2 proposal candidates queue personal-scope input without weakening canonical-record sealing', async () => {
  await withServer(async ({ api, fabricStore }) => {
    const candidate = {
      scope: 'person:alice', text: 'Private runtime candidate', infer: false,
      metadata: { source: 'adapter-e2e', sourceAdapter: 'amf' }
    };
    const first = await api('/v2/memory/proposals', {
      method: 'POST', headers: { 'idempotency-key': 'v2-person-candidate' }, body: JSON.stringify(candidate)
    });
    assert.equal(first.response.status, 202);
    assert.equal(first.body.data.status, 'queued');
    const duplicate = await api('/v2/memory/proposals', {
      method: 'POST', headers: { 'idempotency-key': 'v2-person-candidate' }, body: JSON.stringify(candidate)
    });
    assert.equal(duplicate.response.status, 200);
    assert.equal(duplicate.body.data.duplicate, true);
    assert.equal(duplicate.body.data.proposalId, first.body.data.proposalId);
    const stored = await fabricStore.readProposal(first.body.data.proposalId);
    assert.deepEqual(stored.payload, {
      type: 'memory-proposal', actor: 'test-actor', scope: 'person:alice',
      text: 'Private runtime candidate', infer: false,
      metadata: { source: 'adapter-e2e', sourceAdapter: 'amf' }
    });

    const plainPersonalRecord = canonicalRecord('Plain personal record');
    plainPersonalRecord.scope = { type: 'person', id: 'person:alice' };
    plainPersonalRecord.visibility = 'private';
    plainPersonalRecord.claim = { encoding: 'plain', text: 'must remain rejected' };
    const rejected = await api('/v2/memory/proposals', {
      method: 'POST', headers: { 'idempotency-key': 'v2-plain-person-rejected' },
      body: JSON.stringify({ record: plainPersonalRecord, rationale: 'must stay sealed', expectedRevision: 0 })
    });
    assert.equal(rejected.response.status, 400);
    assert.equal(rejected.body.error.code, 'canonical_record_invalid');
  });
});

test('server enforces the persisted interactive MCP tool surface and rejects legacy proposal wildcards', async () => {
  await withServer(async ({ api, registry, writeRegistry }) => {
    registry.rows.push({
      token: 'interactive-mcp-token', active: true, actor: 'client:mcp:codex', mode: 'scoped',
      allowedScopes: ['domain:main-lab'], allowedVaults: ['vault-personal'],
      readScopes: ['*'], proposeScopes: ['domain:main-lab'], readVaults: ['*'], writeVaults: ['vault-personal'],
      permissions: ['memory:search', 'memory:read', 'memory:propose', 'memory:status', 'documents:search', 'documents:read', 'documents:write', 'purpose:conversation_recall', 'purpose:memory_curation', 'purpose:operator_review'],
      tools: [...INTERACTIVE_MCP_TOOLS]
    });
    registry.rows.push({
      token: 'legacy-proposal-wildcard-token', active: true, actor: 'legacy-proposal-wildcard', mode: 'scoped',
      allowedScopes: ['*'], permissions: ['memory:propose']
    });
    registry.rows.push({
      token: 'unmigrated-mcp-token', active: true, actor: 'client:mcp:claude', mode: 'scoped',
      allowedScopes: ['domain:main-lab'], permissions: ['memory:status']
    });
    registry.rows.push({
      token: 'unknown-mcp-token', active: true, actor: 'client:mcp:other', mode: 'scoped',
      allowedScopes: ['domain:main-lab'], permissions: ['memory:status'], tools: [...INTERACTIVE_MCP_TOOLS]
    });
    writeRegistry();

    const headers = { authorization: 'Bearer interactive-mcp-token' };
    const listed = await api('/mcp/codex/interactive', {
      method: 'POST', headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })
    });
    assert.deepEqual(listed.body.result.tools.map(tool => tool.name), INTERACTIVE_MCP_TOOLS);
    assert.deepEqual(listed.body.result.tools.find(tool => tool.name === 'memory_propose').inputSchema, INTERACTIVE_MCP_PROPOSAL_CANDIDATE_SCHEMA);
    const sessionHeaders = { ...headers, 'mcp-session-id': listed.response.headers.get('mcp-session-id') };

    const allowedStatus = await api('/mcp/codex/interactive', {
      method: 'POST', headers: sessionHeaders,
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'memory_status', arguments: {} } })
    });
    assert.equal(allowedStatus.body.error, undefined);

    const candidateProposal = await api('/mcp/codex/interactive', {
      method: 'POST', headers: sessionHeaders,
      body: JSON.stringify({ jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'memory_propose', arguments: { scope: 'domain:main-lab', text: 'interactive candidate', idempotencyKey: 'interactive-candidate' } } })
    });
    assert.equal(candidateProposal.body.error, undefined);
    assert.equal(JSON.parse(candidateProposal.body.result.content[0].text).status, 'queued');

    const forbiddenCanonical = await api('/mcp/codex/interactive', {
      method: 'POST', headers: sessionHeaders,
      body: JSON.stringify({ jsonrpc: '2.0', id: 22, method: 'tools/call', params: { name: 'memory_propose', arguments: { ...canonicalProposal('interactive canonical denied', 'main-lab'), idempotencyKey: 'interactive-canonical' } } })
    });
    assert.equal(forbiddenCanonical.body.error.message, 'invalid_request');

    for (const name of ['context_search', 'list_scopes', 'gateway_health']) {
      const forbidden = await api('/mcp/codex/interactive', {
        method: 'POST', headers: sessionHeaders,
        body: JSON.stringify({ jsonrpc: '2.0', id: name, method: 'tools/call', params: { name, arguments: {} } })
      });
      assert.equal(forbidden.body.error.code, -32000);
      assert.equal(forbidden.body.error.message, 'mcp_tool_forbidden');
    }

    const unmigrated = await api('/mcp/claude/interactive', {
      method: 'POST', headers: { authorization: 'Bearer unmigrated-mcp-token' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' })
    });
    assert.deepEqual(unmigrated.body.result.tools, []);
    const unmigratedCall = await api('/mcp/claude/interactive', {
      method: 'POST', headers: { authorization: 'Bearer unmigrated-mcp-token', 'mcp-session-id': unmigrated.response.headers.get('mcp-session-id') },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'memory_status', arguments: {} } })
    });
    assert.equal(unmigratedCall.body.error.message, 'mcp_tool_forbidden');

    const unknownActor = await api('/mcp/other/interactive', {
      method: 'POST', headers: { authorization: 'Bearer unknown-mcp-token' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/list' })
    });
    assert.deepEqual(unknownActor.body.result.tools, []);

    registry.rows.find(row => row.actor === 'client:mcp:codex').tools = ['context_search'];
    writeRegistry();
    const injected = await api('/mcp/codex/interactive', {
      method: 'POST', headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'tools/list' })
    });
    assert.deepEqual(injected.body.result.tools, []);
    const injectedCall = await api('/mcp/codex/interactive', {
      method: 'POST', headers: { ...headers, 'mcp-session-id': injected.response.headers.get('mcp-session-id') },
      body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'context_search', arguments: {} } })
    });
    assert.equal(injectedCall.body.error.message, 'mcp_tool_forbidden');

    const proposal = await api('/v2/memory/proposals', {
      method: 'POST', headers: { authorization: 'Bearer legacy-proposal-wildcard-token', 'idempotency-key': 'legacy-wildcard-denied' },
      body: JSON.stringify(canonicalProposal('legacy wildcard denied', 'main-lab'))
    });
    assert.equal(proposal.response.status, 403);
    assert.equal(proposal.body.error.code, 'scope_forbidden');
  });
});

test('context search interleaves canonical memories and bounded document candidates', async () => {
  const documentStore = new MemoryDocumentStore();
  documentStore.upsert(documentFixture.create);
  const record = canonicalRecord('Memory architecture decision', 'main-lab');
  const canonicalStore = {
    configured: true, kind: 'test-canonical',
    async search() { return { items: [record], nextCursor: null }; },
    routingContext() { return null; },
    async close() {}
  };
  await withServer(async ({ api, fabricStore }) => {
    const input = { query: 'Memory', scopes: ['domain:main-lab'], vaultIds: ['vault-personal'], purpose: 'operator_review', limit: 10 };
    const token = contextTokenFor({ purpose: input.purpose, operation: 'context_search', input,
      conversationKind: 'session', canonicalScopes: ['domain:main-lab'] });
    const searched = await api('/v2/context/search', { method: 'POST', headers: { 'x-amf-context-token': token }, body: JSON.stringify(input) });
    assert.equal(searched.response.status, 200);
    assert.deepEqual(searched.body.data.items.map(item => item.kind), ['memory', 'document']);
    assert.equal(searched.body.data.items[0].record.id, record.id);
    assert.equal(searched.body.data.items[1].path, documentFixture.create.document.path);
    assert.match(searched.body.data.items[1].snippet, /Memory Fabric/);
    assert.equal(searched.body.data.items[1].text, undefined);
    assert.deepEqual(searched.body.data.sources, { memory: 1, document: 1 });

    const listed = await api('/mcp/test-client/context-search', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
    assert.ok(listed.body.result.tools.some(tool => tool.name === 'context_search'));
    const mcp = await api('/mcp/test-client/context-search', { method: 'POST', headers: { 'mcp-session-id': listed.response.headers.get('mcp-session-id') },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'context_search', arguments: { ...input, contextToken: token } } }) });
    assert.equal(JSON.parse(mcp.body.result.content[0].text).items.length, 2);

    const limitedToken = contextTokenFor({ actor: 'doc-limited-actor', purpose: input.purpose, operation: 'context_search', input,
      conversationKind: 'session', canonicalScopes: ['domain:main-lab'] });
    const denied = await api('/v2/context/search', { method: 'POST', headers: { authorization: 'Bearer doc-limited-token', 'x-amf-context-token': limitedToken }, body: JSON.stringify(input) });
    assert.equal(denied.response.status, 403);
    assert.ok(fabricStore.catalog.auditEvents.some(event => event.action === 'context_search' && event.outcome === 'allowed'));
  }, { documentStore, canonicalStore });
});

test('least-privilege curator polls bounded metadata and reads one digest-bound proposal', async () => {
  await withServer(async ({ api }) => {
    const proposalIds = [];
    for (let index = 0; index < 3; index += 1) {
      const queued = await api('/v2/memory/proposals', {
        method: 'POST', headers: { 'idempotency-key': `curation-poll-${index}` },
        body: JSON.stringify(canonicalProposal(`curation candidate ${index}`))
      });
      proposalIds.push(queued.body.data.proposalId);
    }
    const curatorHeaders = { authorization: 'Bearer curator-token' };
    const first = await api('/v2/internal/curation/proposals?status=queued&limit=2', { headers: curatorHeaders });
    assert.equal(first.response.status, 200);
    assert.equal(first.body.data.items.length, 2);
    assert.equal(typeof first.body.data.nextCursor, 'string');
    assert.equal(JSON.stringify(first.body).includes('curation candidate'), false);
    const crossFilter = await api(`/v2/internal/curation/proposals?status=review&limit=2&cursor=${encodeURIComponent(first.body.data.nextCursor)}`, { headers: curatorHeaders });
    assert.equal(crossFilter.response.status, 400);
    const crossActor = await api(`/v2/internal/curation/proposals?status=queued&limit=2&cursor=${encodeURIComponent(first.body.data.nextCursor)}`, { headers: { authorization: 'Bearer curator-two-token' } });
    assert.equal(crossActor.response.status, 400);
    const tamperedCursor = `${first.body.data.nextCursor.slice(0, -1)}${first.body.data.nextCursor.endsWith('A') ? 'B' : 'A'}`;
    const tampered = await api(`/v2/internal/curation/proposals?status=queued&limit=2&cursor=${encodeURIComponent(tamperedCursor)}`, { headers: curatorHeaders });
    assert.equal(tampered.response.status, 400);
    const decoded = JSON.parse(Buffer.from(first.body.data.nextCursor, 'base64url').toString('utf8'));
    decoded.id = `${decoded.id.slice(0, -1)}${decoded.id.endsWith('0') ? '1' : '0'}`;
    const semanticForgery = Buffer.from(JSON.stringify(decoded), 'utf8').toString('base64url');
    const forged = await api(`/v2/internal/curation/proposals?status=queued&limit=2&cursor=${encodeURIComponent(semanticForgery)}`, { headers: curatorHeaders });
    assert.equal(forged.response.status, 400);
    const second = await api(`/v2/internal/curation/proposals?status=queued&limit=2&cursor=${encodeURIComponent(first.body.data.nextCursor)}`, { headers: curatorHeaders });
    assert.equal(second.response.status, 200);
    assert.equal(second.body.data.items.length, 1);
    assert.equal(second.body.data.nextCursor, null);
    assert.deepEqual(new Set([...first.body.data.items, ...second.body.data.items].map(item => item.proposalId)), new Set(proposalIds));

    const selected = await api(`/v2/internal/curation/proposals/${proposalIds[0]}`, { headers: curatorHeaders });
    assert.equal(selected.response.status, 200);
    assert.equal(selected.body.data.proposalId, proposalIds[0]);
    assert.equal(selected.body.data.status, 'queued');
    assert.equal(selected.body.data.proposalDigest, crypto.createHash('sha256').update(canonicalJson(selected.body.data.payload)).digest('hex'));
    assert.equal(selected.body.data.payload.record.claim.encoding, 'sealed');
  });
});

test('0.5.5 composes signed session routes, canonicalScopes, PAM contextRefs and scope-bound curation receipts', async () => {
  const routingKey = Buffer.alloc(32, 21); const literal = 'room:team';
  const tag = namespace => `hmac-sha256:routing-v1:${crypto.createHmac('sha256', routingKey).update(canonicalJson([namespace, literal])).digest('hex')}`;
  const contextTags = { conversation: [tag('conversation')], room: [tag('room')] };
  const record = canonicalRecord('Integrated recall', 'main-lab');
  record.scope = { type: 'room', id: literal }; record.visibility = 'shared';
  record.claim = { encoding: 'plain', text: 'Integrated recall' };
  const recordPath = `memory/amf/records/${record.id}.md`;
  const canonicalStore = new CanonicalPamBridge({
    index: { records: { [record.id]: { path: recordPath, scope: literal, contextRefs: { conversation: [literal], room: [literal] } } } },
    routingKeys: { currentKeyVersion: 'routing-v1', keys: new Map([['routing-v1', routingKey]]) },
    async callTool(name) {
      if (name === 'memory_search') return { results: [{ path: recordPath }] };
      if (name === 'memory_record_validate') return { status: 'valid', metadata: record };
      throw new Error('unexpected_tool');
    }
  });
  const fabricStore = makeStore();
  const receiptCoordinator = new CuratorReceiptCoordinator({ ledger: new MemoryReceiptLedger(), canonicalStore, proposalStore: fabricStore });
  const sessionReader = {
    configured: true, kind: 'integrated-route-reader',
    async search() { return { items: [{ id: 'session-integrated', scope: 'main-lab', ownerActor: 'test-actor', conversationKind: 'group', contextTags }] }; },
    async get({ id }) { return { id, scope: 'main-lab', ownerActor: 'test-actor', conversationKind: 'group', contextTags }; },
    async transcript({ id, view }) { return { id, view, items: [], nextCursor: null }; }
  };
  await withServer(async ({ api }) => {
    const sessionInput = { query: 'integrated', purpose: 'continuity_resume' };
    const sessionToken = contextTokenFor({ purpose: sessionInput.purpose, operation: 'sessions_search', input: sessionInput, contextTags, canonicalScopes: [literal] });
    const sessions = await api('/v2/sessions/search', { method: 'POST', body: JSON.stringify({ ...sessionInput, contextToken: sessionToken }) });
    assert.deepEqual(sessions.body.data.items.map(item => [item.id, item.scope]), [['session-integrated', literal]]);

    const recallInput = { query: 'Integrated', scopes: [literal], purpose: 'conversation_recall' };
    const recallToken = contextTokenFor({ purpose: recallInput.purpose, operation: 'memory_search', input: recallInput, contextTags, canonicalScopes: [literal] });
    const recalled = await api('/v2/memory/search', { method: 'POST', body: JSON.stringify({ ...recallInput, contextToken: recallToken }) });
    assert.deepEqual(recalled.body.data.items.map(item => item.id), [record.id]);

    const queued = await api('/v2/memory/proposals', { method: 'POST', headers: { 'idempotency-key': 'integrated-curation-0001' }, body: JSON.stringify(canonicalProposal('Integrated curation')) });
    const persisted = await fabricStore.readProposal(queued.body.data.proposalId);
    const digest = value => crypto.createHash('sha256').update(canonicalJson(value)).digest('hex');
    const base = { proposalId: persisted.id, proposalScope: persisted.scope, decisionId: 'decision-integrated-0001', status: 'approved_pending_apply', proposalDigest: persisted.proposalDigest, policyDigest: digest('integrated-policy') };
    const receipt = { kind: 'decision', ...base, decisionDigest: digest(base), timestamp: '2026-07-12T12:00:00Z' };
    const accepted = await api('/v2/internal/curation/receipts', { method: 'POST', headers: { authorization: 'Bearer curator-token' }, body: JSON.stringify(receipt) });
    assert.equal(accepted.response.status, 201); assert.equal(accepted.body.data.status, 'approved_pending_apply');
  }, {
    canonicalStore, fabricStore, receiptCoordinator, sessionReader,
    routeManifestSetup({ routeManifestPath }) {
      fs.writeFileSync(routeManifestPath, JSON.stringify({ schema: 'amf.session-route-manifest/v1', bindings: [
        issueSessionRouteBinding({ actor: 'test-actor', canonicalScope: literal, conversationKind: 'group', contextTags }, CONTEXT_RING)
      ] }), { mode: 0o600 });
      fs.chmodSync(routeManifestPath, 0o600); return routeManifestPath;
    }
  });
});

test('receipt actors cannot advance cross-scope or unknown proposals and receive no existence oracle', async () => {
  const store = makeStore();
  const coordinator = new CuratorReceiptCoordinator({
    ledger: new MemoryReceiptLedger(), proposalStore: store,
    canonicalStore: { async read() { throw new Error('must_not_read'); }, async verifyApplyReceipt() { throw new Error('must_not_verify'); } }
  });
  await withServer(async ({ api }) => {
    const queued = await api('/v2/memory/proposals', {
      method: 'POST', headers: { 'idempotency-key': 'cross-scope-receipt-0001' },
      body: JSON.stringify(canonicalProposal('private other domain', 'tirrenia'))
    });
    const persisted = await store.readProposal(queued.body.data.proposalId);
    const digest = value => crypto.createHash('sha256').update(canonicalJson(value)).digest('hex');
    const makeReceipt = (proposalId, proposalScope, proposalDigest) => {
      const base = { proposalId, proposalScope, decisionId: 'decision-cross-scope', status: 'approved_pending_apply', proposalDigest, policyDigest: digest('policy') };
      return { kind: 'decision', ...base, decisionDigest: digest(base), timestamp: '2026-07-12T12:00:00Z' };
    };
    let decryptions = 0; const originalGet = store.rawStore.get.bind(store.rawStore);
    store.rawStore.get = async (...args) => { decryptions += 1; return originalGet(...args); };
    const denied = await api('/v2/internal/curation/receipts', { method: 'POST', headers: { authorization: 'Bearer curator-token' }, body: JSON.stringify(makeReceipt(persisted.id, persisted.scope, persisted.proposalDigest)) });
    const missing = await api('/v2/internal/curation/receipts', { method: 'POST', headers: { authorization: 'Bearer curator-token' }, body: JSON.stringify(makeReceipt('proposal-does-not-exist', persisted.scope, persisted.proposalDigest)) });
    assert.equal(denied.response.status, 404); assert.equal(missing.response.status, 404);
    assert.equal(denied.body.error.code, 'memory_not_found'); assert.equal(missing.body.error.code, 'memory_not_found');
    assert.equal(decryptions, 0);
  }, { fabricStore: store, receiptCoordinator: coordinator });
});

test('curation reconcile pages only actor-authorized receipts and binds cursors without cross-scope leaks', async () => {
  const ledger = new MemoryReceiptLedger();
  const digest = value => crypto.createHash('sha256').update(canonicalJson(value)).digest('hex');
  const addPending = (proposalId, proposalScope) => {
    const base = { proposalId, proposalScope, decisionId: `decision-${proposalId}`, status: 'approved_pending_apply', proposalDigest: digest(`payload-${proposalId}`), policyDigest: digest(`policy-${proposalId}`) };
    ledger.recordDecision({ kind: 'decision', ...base, decisionDigest: digest(base), timestamp: '2026-07-12T12:00:00Z' });
  };
  addPending('proposal-main-a', 'domain:main-lab');
  addPending('proposal-private-secret', 'domain:tirrenia');
  addPending('proposal-main-b', 'domain:main-lab');
  const coordinator = new CuratorReceiptCoordinator({ ledger, canonicalStore: { async read() { throw new Error('not_used'); } } });
  await withServer(async ({ api }) => {
    const denied = await api('/v2/internal/curation/reconcile', { method: 'POST', headers: { authorization: 'Bearer curator-token' }, body: '{}' });
    assert.equal(denied.response.status, 403);

    const first = await api('/v2/internal/curation/reconcile', { method: 'POST', headers: { authorization: 'Bearer applicator-token' }, body: JSON.stringify({ limit: 1 }) });
    assert.equal(first.response.status, 409); assert.equal(first.body.data.scanned, 1); assert.equal(first.body.data.complete, false);
    assert.deepEqual(first.body.data.findings, [{ proposalId: 'proposal-main-a', code: 'apply_receipt_pending' }]);
    assert.equal(typeof first.body.data.nextCursor, 'string');
    assert.doesNotMatch(JSON.stringify(first.body), /proposal-private-secret|domain:tirrenia/);

    const second = await api('/v2/internal/curation/reconcile', { method: 'POST', headers: { authorization: 'Bearer applicator-token' }, body: JSON.stringify({ limit: 1, cursor: first.body.data.nextCursor }) });
    assert.deepEqual(second.body.data.findings, [{ proposalId: 'proposal-main-b', code: 'apply_receipt_pending' }]);
    assert.equal(second.body.data.complete, true); assert.equal(second.body.data.nextCursor, null);
    assert.doesNotMatch(JSON.stringify(second.body), /proposal-private-secret|domain:tirrenia/);

    const wrongActorCursor = await api('/v2/internal/curation/reconcile', { method: 'POST', body: JSON.stringify({ limit: 1, cursor: first.body.data.nextCursor }) });
    assert.equal(wrongActorCursor.response.status, 400); assert.equal(wrongActorCursor.body.error.code, 'invalid_request');
    const all = await api('/v2/internal/curation/reconcile', { method: 'POST', body: JSON.stringify({ limit: 100 }) });
    assert.deepEqual(all.body.data.findings.map(item => item.proposalId), ['proposal-main-a', 'proposal-main-b', 'proposal-private-secret']);
    const oversized = await api('/v2/internal/curation/reconcile', { method: 'POST', body: JSON.stringify({ limit: 101 }) });
    assert.equal(oversized.response.status, 400);
    const forged = await api('/v2/internal/curation/reconcile', { method: 'POST', headers: { authorization: 'Bearer applicator-token' }, body: JSON.stringify({ cursor: `${first.body.data.nextCursor}x` }) });
    assert.equal(forged.response.status, 400);
  }, { receiptCoordinator: coordinator });
});

test('curation exact read permits retry states but denies terminal rejected/revoked before decrypt', async () => {
  await withServer(async ({ api, fabricStore }) => {
    const ids = [];
    for (const key of ['review', 'promoted', 'rejected', 'revoked']) {
      const queued = await api('/v2/memory/proposals', { method: 'POST', headers: { 'idempotency-key': `curation-state-${key}` }, body: JSON.stringify(canonicalProposal(`state ${key}`)) });
      ids.push([key, queued.body.data.proposalId]); fabricStore.catalog.proposals.get(queued.body.data.proposalId).status = key;
    }
    let decryptions = 0; const originalGet = fabricStore.rawStore.get.bind(fabricStore.rawStore);
    fabricStore.rawStore.get = async (...args) => { decryptions += 1; return originalGet(...args); };
    for (const [status, id] of ids) {
      const result = await api(`/v2/internal/curation/proposals/${id}`, { headers: { authorization: 'Bearer curator-token' } });
      assert.equal(result.response.status, ['review', 'promoted'].includes(status) ? 200 : 404);
    }
    assert.equal(decryptions, 2);
  });
});

test('curation payload denial happens before proposal decryption', async () => {
  await withServer(async ({ api, fabricStore }) => {
    const queued = await api('/v2/memory/proposals', {
      method: 'POST', headers: { 'idempotency-key': 'curation-deny-0001' },
      body: JSON.stringify(canonicalProposal('curation deny candidate'))
    });
    let decryptions = 0;
    const originalGet = fabricStore.rawStore.get.bind(fabricStore.rawStore);
    fabricStore.rawStore.get = async (...args) => { decryptions += 1; return originalGet(...args); };
    const denied = await api(`/v2/internal/curation/proposals/${queued.body.data.proposalId}`, { headers: { authorization: 'Bearer applicator-token' } });
    assert.equal(denied.response.status, 403);
    assert.equal(decryptions, 0);
    const deniedList = await api('/v2/internal/curation/proposals?limit=1', { headers: { authorization: 'Bearer limited-token' } });
    assert.equal(deniedList.response.status, 403);
    assert.equal(decryptions, 0);
  });
});

test('canonical search fails closed across v2 and v1 when PAM is unconfigured', async () => {
  await withServer(async ({ api }) => {
    const input = { query: 'appointment', scopes: ['domain:main-lab'], purpose: 'operator_review' };
    for (const [path, expectedEnvelope] of [['/v2/memory/search', true], ['/v1/memory/search', false]]) {
      const result = await api(path, { method: 'POST', body: JSON.stringify(input) });
      assert.equal(result.response.status, 503);
      assert.equal(expectedEnvelope ? result.body.error.code : result.body.error, 'canonical_store_unconfigured');
    }
  });
});

test('canonical PAM search/read and conversation recall bind the exact signed context', async () => {
  const canonical = canonicalRecord('Shared appointment', 'main-lab');
  canonical.visibility = 'shared';
  canonical.claim.aadSha256 = aadSha256For(canonical);
  const canonicalStore = {
    configured: true, kind: 'test-pam',
    async search() { return { items: [canonical], nextCursor: null }; },
    async read({ id }) { if (id !== canonical.id) throw Object.assign(new Error('memory_not_found'), { status: 404 }); return canonical; }
  };
  const keyRing = CONTEXT_RING;
  const now = Date.now();
  const contextVerifier = new ContextTokenVerifier({ keyRing, policyRevision: 'policy-test', clock: () => now });
  const request = buildContextRequest('memory_search', { query: 'appointment', scopes: ['domain:main-lab'] });
  const contextToken = issueContextToken({
    actor: 'test-actor', runtime: 'principia', profile: 'test', conversationKind: 'group',
    contextTags: { conversation: [ROOM_A], room: [ROOM_A] }, purpose: 'conversation_recall', policyRevision: 'policy-test',
    issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 60_000).toISOString(), nonce: 'nonce_1234567890abcdef', requestDigest: requestDigest(request)
  }, keyRing);
  await withServer(async ({ api }) => {
    const missing = await api('/v2/memory/search', { method: 'POST', body: JSON.stringify({ scopes: ['domain:main-lab'], query: 'appointment', purpose: 'conversation_recall' }) });
    assert.equal(missing.response.status, 403);
    assert.equal(missing.body.error.code, 'context_required');
    const found = await api('/v2/memory/search', { method: 'POST', body: JSON.stringify({ scopes: ['domain:main-lab'], query: 'appointment', purpose: 'conversation_recall', contextToken }) });
    assert.equal(found.response.status, 200);
    assert.deepEqual(found.body.data.items.map(item => item.id), [canonical.id]);
    const replayChanged = await api('/v2/memory/search', { method: 'POST', body: JSON.stringify({ scopes: ['domain:main-lab'], query: 'different', purpose: 'conversation_recall', contextToken }) });
    assert.equal(replayChanged.response.status, 403);
    assert.equal(replayChanged.body.error.code, 'context_invalid');
    const read = await api(`/v2/memory/${canonical.id}?purpose=operator_review`);
    assert.equal(read.response.status, 200);
    assert.equal(read.body.data.record.id, canonical.id);
  }, { canonicalStore, contextVerifier });
});

test('room and person canonical recall require exact context intersection across token and PAM index routing', async () => {
  const roomRecord = canonicalRecord('Room appointment', 'main-lab');
  roomRecord.scope = { type: 'room', id: 'room:team' }; roomRecord.visibility = 'shared'; roomRecord.claim.aadSha256 = aadSha256For(roomRecord);
  const canonicalStore = {
    configured: true,
    routingContext() { return { conversation: [ROOM_B], room: [ROOM_B] }; },
    async search() { return { items: [roomRecord], nextCursor: null }; },
    async read() { return roomRecord; }
  };
  await withServer(async ({ api }) => {
    const input = { query: 'appointment', scopes: ['room:team'], purpose: 'conversation_recall' };
    const wrongToken = contextTokenFor({ purpose: input.purpose, operation: 'memory_search', input, room: ROOM_A });
    const wrong = await api('/v2/memory/search', { method: 'POST', body: JSON.stringify({ ...input, contextToken: wrongToken }) });
    assert.equal(wrong.response.status, 200);
    assert.deepEqual(wrong.body.data.items, [], 'Room-A token must not read a Room-B record');
    const rightToken = contextTokenFor({ purpose: input.purpose, operation: 'memory_search', input, room: ROOM_B });
    const right = await api('/v2/memory/search', { method: 'POST', body: JSON.stringify({ ...input, contextToken: rightToken }) });
    assert.deepEqual(right.body.data.items.map(item => item.id), [roomRecord.id]);

    const personWithoutContext = await api('/v2/memory/search', { method: 'POST', body: JSON.stringify({ query: 'appointment', scopes: ['person:alice'], purpose: 'operator_review' }) });
    assert.equal(personWithoutContext.response.status, 403);
    assert.equal(personWithoutContext.body.error.code, 'context_required');
  }, { canonicalStore });
});

test('sensitive PAM routing fails closed for missing, malformed and wrong context across REST, MCP and v1 search/read', async () => {
  const definitions = [
    ['room', 'room:team', 'missing'],
    ['person', 'person:alice', 'malformed'],
    ['relationship', 'relationship:team', 'wrong']
  ];
  const records = definitions.map(([type, scope], index) => {
    const value = canonicalRecord(`Sensitive ${type}`, 'main-lab');
    value.id = `mem_sensitive_${index}0000000`; value.scope = { type, id: scope }; value.visibility = 'shared'; value.claim.aadSha256 = aadSha256For(value);
    return value;
  });
  const routing = new Map([
    [records[0].id, null],
    [records[1].id, { person: ['literal-person'] }],
    [records[2].id, { conversation: [ROOM_B], relationship: [ROOM_B] }]
  ]);
  const canonicalStore = {
    configured: true,
    routingContext(id) { return routing.get(id) || null; },
    async search({ scopes }) { return { items: records.filter(record => scopes.includes(record.scope.id)), nextCursor: null }; },
    async read({ id }) { const value = records.find(record => record.id === id); if (!value) throw Object.assign(new Error('memory_not_found'), { status: 404 }); return value; }
  };
  const tagsFor = (type, value = ROOM_A) => ({ conversation: [value], [type]: [value] });
  await withServer(async ({ api }) => {
    const initialized = await api('/mcp/test-client/sensitive', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }) });
    const mcpSession = initialized.response.headers.get('mcp-session-id');
    const mcpCall = (name, args, id) => api('/mcp/test-client/sensitive', { method: 'POST', headers: { 'mcp-session-id': mcpSession }, body: JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }) });

    const roomSearch = { query: 'sensitive', scopes: ['room:team'], purpose: 'conversation_recall' };
    roomSearch.contextToken = contextTokenFor({ purpose: roomSearch.purpose, operation: 'memory_search', input: roomSearch, contextTags: tagsFor('room') });
    const missingRest = await api('/v2/memory/search', { method: 'POST', body: JSON.stringify(roomSearch) });
    assert.deepEqual(missingRest.body.data.items, []);
    const roomReadToken = contextTokenFor({ purpose: 'conversation_recall', operation: 'memory_read', input: { id: records[0].id }, contextTags: tagsFor('room') });
    assert.equal((await api(`/v2/memory/${records[0].id}?purpose=conversation_recall&contextToken=${encodeURIComponent(roomReadToken)}`)).response.status, 404);

    const personSearch = { query: 'sensitive', scopes: ['person:alice'], purpose: 'conversation_recall' };
    personSearch.contextToken = contextTokenFor({ purpose: personSearch.purpose, operation: 'memory_search', input: personSearch, contextTags: tagsFor('person') });
    const malformedMcp = await mcpCall('memory_search', personSearch, 2);
    assert.deepEqual(JSON.parse(malformedMcp.body.result.content[0].text).items, []);
    const personRead = { id: records[1].id, purpose: 'conversation_recall' };
    personRead.contextToken = contextTokenFor({ purpose: personRead.purpose, operation: 'memory_read', input: personRead, contextTags: tagsFor('person') });
    assert.equal((await mcpCall('memory_read', personRead, 3)).body.error.message, 'memory_not_found');

    const relationshipSearch = { query: 'sensitive', scopes: ['relationship:team'], purpose: 'conversation_recall' };
    relationshipSearch.contextToken = contextTokenFor({ purpose: relationshipSearch.purpose, operation: 'memory_search', input: relationshipSearch, contextTags: tagsFor('relationship') });
    assert.deepEqual((await api('/v1/memory/search', { method: 'POST', body: JSON.stringify(relationshipSearch) })).body.items, []);
    const relationshipRead = { id: records[2].id, purpose: 'conversation_recall' };
    relationshipRead.contextToken = contextTokenFor({ purpose: relationshipRead.purpose, operation: 'memory_read', input: relationshipRead, contextTags: tagsFor('relationship') });
    assert.equal((await api('/v1/memory/read', { method: 'POST', body: JSON.stringify(relationshipRead) })).response.status, 404);

    for (const [index, [type]] of definitions.entries()) routing.set(records[index].id, tagsFor(type));
    const restAllowed = await api('/v2/memory/search', { method: 'POST', body: JSON.stringify({ ...roomSearch, contextToken: contextTokenFor({ purpose: roomSearch.purpose, operation: 'memory_search', input: roomSearch, contextTags: tagsFor('room') }) }) });
    assert.deepEqual(restAllowed.body.data.items.map(item => item.id), [records[0].id]);
    const mcpAllowed = await mcpCall('memory_read', { ...personRead, contextToken: contextTokenFor({ purpose: personRead.purpose, operation: 'memory_read', input: personRead, contextTags: tagsFor('person') }) }, 4);
    assert.equal(JSON.parse(mcpAllowed.body.result.content[0].text).record.id, records[1].id);
    const v1Allowed = await api('/v1/memory/read', { method: 'POST', body: JSON.stringify({ ...relationshipRead, contextToken: contextTokenFor({ purpose: relationshipRead.purpose, operation: 'memory_read', input: relationshipRead, contextTags: tagsFor('relationship') }) }) });
    assert.equal(v1Allowed.body.record.id, records[2].id);
  }, { canonicalStore });
});

test('session context and purpose permission cannot be bypassed by caller-selected purpose or another room token', async () => {
  const canonicalStore = { configured: true, async search() { return { items: [], nextCursor: null }; }, async read() { throw Object.assign(new Error('memory_not_found'), { status: 404 }); } };
  await withServer(async ({ api }) => {
    const input = { query: 'Session', purpose: 'continuity_resume' };
    const wrongToken = contextTokenFor({ purpose: input.purpose, operation: 'sessions_search', input, room: ROOM_B });
    const wrong = await api('/v2/sessions/search', { method: 'POST', body: JSON.stringify({ ...input, contextToken: wrongToken }) });
    assert.equal(wrong.response.status, 403); assert.equal(wrong.body.error.code, 'scope_forbidden');
    const rightToken = contextTokenFor({ purpose: input.purpose, operation: 'sessions_search', input, room: ROOM_A });
    const right = await api('/v2/sessions/search', { method: 'POST', body: JSON.stringify({ ...input, contextToken: rightToken }) });
    assert.deepEqual(right.body.data.items.map(item => item.id), ['session-1']);
    const missing = await api('/v2/sessions/search', { method: 'POST', body: JSON.stringify(input) });
    assert.equal(missing.response.status, 403); assert.equal(missing.body.error.code, 'context_required');
    const purposeBypass = await api('/v2/memory/search', { method: 'POST', headers: { authorization: 'Bearer limited-token' }, body: JSON.stringify({ query: 'x', scopes: ['main-lab'], purpose: 'memory_curation' }) });
    assert.equal(purposeBypass.response.status, 403); assert.equal(purposeBypass.body.error.code, 'forbidden');
  }, { canonicalStore });
});

test('session route manifest rejects unsafe parents and parent-swap races', async t => {
  const canonicalStore = { configured: true, async search() { return { items: [], nextCursor: null }; },
    async read() { throw Object.assign(new Error('memory_not_found'), { status: 404 }); } };
  const assertRejected = async api => {
    const input = { query: 'Session', purpose: 'continuity_resume' };
    const token = contextTokenFor({ purpose: input.purpose, operation: 'sessions_search', input });
    const result = await api('/v2/sessions/search', { method: 'POST',
      body: JSON.stringify({ ...input, contextToken: token }) });
    assert.equal(result.response.status, 500); assert.equal(result.body.error.code, 'internal_error');
  };
  await t.test('world-writable parent', async () => withServer(async ({ api }) => assertRejected(api), {
    canonicalStore, routeManifestSetup({ dir }) { fs.chmodSync(dir, 0o777); }
  }));
  await t.test('symlink parent', async () => withServer(async ({ api }) => assertRejected(api), {
    canonicalStore, routeManifestSetup({ dir, routeManifestPath }) {
      const real = path.join(dir, 'real-routes'); const link = path.join(dir, 'linked-routes');
      fs.mkdirSync(real, { mode: 0o700 });
      fs.copyFileSync(routeManifestPath, path.join(real, 'session-routes.json'));
      fs.chmodSync(path.join(real, 'session-routes.json'), 0o600); fs.symlinkSync(real, link);
      return path.join(link, 'session-routes.json');
    }
  }));
  await t.test('parent directory swap', async () => withServer(async ({ api, routeManifestPath }) => {
    await api('/v2/status');
    const directory = path.dirname(routeManifestPath); const displaced = `${directory}-displaced`;
    const originalOpen = fs.openSync; let swapped = false;
    fs.openSync = function swappedOpen(filePath, flags, ...args) {
      if (!swapped && path.resolve(String(filePath)) === path.resolve(directory)
        && typeof flags === 'number' && (flags & fs.constants.O_DIRECTORY)) {
        swapped = true; fs.renameSync(directory, displaced); fs.mkdirSync(directory, { mode: 0o700 });
      }
      return originalOpen.call(fs, filePath, flags, ...args);
    };
    try { await assertRejected(api); }
    finally {
      fs.openSync = originalOpen;
      if (swapped) { fs.rmSync(directory, { recursive: true, force: true }); fs.renameSync(displaced, directory); }
    }
  }, { canonicalStore }));
});

test('internal identity and retention APIs enforce the existing auth, ACL and audit envelope', async () => {
  await withServer(async ({ api, fabricStore }) => {
    const evidence = { type: 'operator_attestation', issuer: 'test', observedAt: '2026-07-11T12:00:00.000Z', claims: { ticketId: 'T-1', assertion: 'same person' } };
    const created = await api('/v2/internal/identities', {
      method: 'POST', headers: { 'idempotency-key': 'identity-api-1' },
      body: JSON.stringify({ kind: 'person', externalKey: 'opaque-me', scope: 'main-lab', evidence })
    });
    assert.equal(created.response.status, 201);
    assert.equal(created.body.ok, true);
    assert.equal(created.body.data.revision, 1);
    const denied = await api('/v2/internal/identities', {
      method: 'POST', headers: { authorization: 'Bearer limited-token', 'idempotency-key': 'identity-denied' },
      body: JSON.stringify({ kind: 'person', externalKey: 'denied', scope: 'main-lab', evidence })
    });
    assert.equal(denied.response.status, 403);
    assert.ok(fabricStore.catalog.auditEvents.some(event => event.action === 'identity_create' && event.outcome === 'denied'));
    const injected = await api('/v2/internal/identities', {
      method: 'POST', headers: { 'idempotency-key': 'identity-injected' },
      body: JSON.stringify({ actor: 'forged', kind: 'person', externalKey: 'injected', scope: 'main-lab', evidence })
    });
    assert.equal(injected.response.status, 400);
    const read = await api(`/v2/internal/identities/${created.body.data.id}`);
    assert.equal(read.response.status, 200);
    assert.equal(read.body.data.kind, 'person');

    const proposal = await fabricStore.propose({ actor: 'test-actor', scope: 'main-lab', text: 'old', metadata: { originalTimestamp: '2020-01-01T00:00:00.000Z' }, idempotencyKey: 'old-api' });
    const plan = await api('/v2/internal/retention/plan', { method: 'POST', body: JSON.stringify({ asOf: new Date().toISOString(), scope: 'main-lab', limit: 10 }) });
    assert.equal(plan.response.status, 200);
    assert.deepEqual(plan.body.data.candidates.map(row => row.contentId), [proposal.contentId]);
    const apply = await api('/v2/internal/retention/apply', { method: 'POST', headers: { 'idempotency-key': 'retention-api-1' }, body: JSON.stringify({ candidateIds: [proposal.contentId], expectedPlanAsOf: plan.body.data.asOf, reason: 'retention_expired' }) });
    assert.equal(apply.response.status, 200);
    assert.equal(apply.body.data.physicalDeletionPerformed, false);
    const applyReplay = await api('/v2/internal/retention/apply', { method: 'POST', headers: { 'idempotency-key': 'retention-api-1' }, body: JSON.stringify({ candidateIds: [proposal.contentId], expectedPlanAsOf: plan.body.data.asOf, reason: 'retention_expired' }) });
    assert.deepEqual(applyReplay.body.data, apply.body.data);
    const deniedRetention = await api('/v2/internal/retention/plan', { method: 'POST', headers: { authorization: 'Bearer limited-token' }, body: JSON.stringify({ asOf: new Date().toISOString(), scope: 'main-lab', limit: 10 }) });
    assert.equal(deniedRetention.response.status, 403);
    assert.ok(fabricStore.catalog.auditEvents.some(event => event.action === 'retention_plan' && event.outcome === 'denied'));
  });
});

test('legacy memory add queues without a direct canonical-memory write', async () => {
  await withServer(async ({ api }) => {
    const queued = await api('/v1/memory/add', {
      method: 'POST',
      headers: { 'idempotency-key': 'legacy-event-1' },
      body: JSON.stringify({ scope: 'main-lab', text: 'Legacy client fact' })
    });
    assert.equal(queued.response.status, 200);
    assert.equal(queued.body.ok, true);
    assert.equal(queued.body.accepted, true);
    assert.equal(queued.body.queued, true);
    assert.equal(queued.body.status, 'queued');
    assert.equal(queued.body.state, 'queued');
    assert.equal(queued.body.promoted, false);
    assert.equal(queued.body.proposalId, queued.body.proposal.id);
    assert.deepEqual(queued.body.result, {
      status: 'queued',
      proposalId: queued.body.proposalId,
      canonical: false
    });
    assert.equal(queued.body.actor, 'test-actor');
    assert.equal(queued.body.scope, 'main-lab');
    assert.equal(queued.response.headers.get('deprecation'), 'true');
    assert.match(queued.response.headers.get('cache-control'), /no-store/);

    const duplicate = await api('/v1/memory/add', {
      method: 'POST',
      headers: { 'idempotency-key': 'legacy-event-1' },
      body: JSON.stringify({ scope: 'main-lab', text: 'Legacy client fact' })
    });
    assert.equal(duplicate.response.status, 200);
    assert.equal(duplicate.body.proposalId, queued.body.proposalId);
    assert.equal(duplicate.body.proposal.duplicate, true);

    const derivedFirst = await api('/v1/memory/add', { method: 'POST', body: JSON.stringify({ scope: 'main-lab', text: 'Stable legacy retry' }) });
    const derivedRetry = await api('/v1/memory/add', { method: 'POST', body: JSON.stringify({ scope: 'main-lab', text: 'Stable legacy retry' }) });
    assert.equal(derivedRetry.body.proposalId, derivedFirst.body.proposalId);
    assert.equal(derivedRetry.body.proposal.duplicate, true);
  });
});

test('legacy v1 search and MCP SSE endpoint remain available', async () => {
  const canonical = canonicalRecord('appointment', 'main-lab'); canonical.visibility = 'shared'; canonical.claim.aadSha256 = aadSha256For(canonical);
  const canonicalStore = { configured: true, async search() { return { items: [canonical], nextCursor: null }; }, async read() { return canonical; } };
  await withServer(async ({ api, baseUrl }) => {
    const search = await api('/v1/memory/search', {
      method: 'POST',
      body: JSON.stringify({ scope: 'domain:main-lab', query: 'appointment', purpose: 'operator_review' })
    });
    assert.equal(search.response.status, 200);
    assert.equal(search.body.items[0].id, canonical.id);

    const controller = new AbortController();
    const response = await fetch(`${baseUrl}/mcp/test-client/sse/test-identity`, {
      headers: { authorization: 'Bearer test-token' },
      signal: controller.signal
    });
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type'), /^text\/event-stream/);
    const { value } = await response.body.getReader().read();
    const firstEvent = new TextDecoder().decode(value);
    assert.match(firstEvent, /event: endpoint/);
    assert.match(firstEvent, /\/mcp\/messages\/\?session_id=/);
    controller.abort();
  }, { canonicalStore });
});

test('REST, MCP and v1 canonical search share scopes, pagination shape and durable audit semantics', async () => {
  const canonical = canonicalRecord('Cross transport', 'main-lab'); canonical.visibility = 'shared'; canonical.claim.aadSha256 = aadSha256For(canonical);
  const canonicalStore = { configured: true, async search() { return { items: [canonical], nextCursor: null }; }, async read() { return canonical; } };
  await withServer(async ({ api, fabricStore }) => {
    const input = { query: 'cross', scopes: ['domain:main-lab'], purpose: 'operator_review', limit: 20, cursor: null, from: null, to: null };
    const rest = await api('/v2/memory/search', { method: 'POST', body: JSON.stringify(input) });
    const legacy = await api('/v1/memory/search', { method: 'POST', body: JSON.stringify(input) });
    const initialized = await api('/mcp/test-client/cross', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }) });
    const mcp = await api('/mcp/test-client/cross', { method: 'POST', headers: { 'mcp-session-id': initialized.response.headers.get('mcp-session-id') }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'memory_search', arguments: input } }) });
    const mcpData = JSON.parse(mcp.body.result.content[0].text);
    assert.deepEqual(rest.body.data.items.map(item => item.id), [canonical.id]);
    assert.deepEqual(legacy.body.items.map(item => item.id), [canonical.id]);
    assert.deepEqual(mcpData.items.map(item => item.id), [canonical.id]);
    assert.deepEqual(rest.body.data.scopes, legacy.body.scopes);
    assert.deepEqual(rest.body.data.scopes, mcpData.scopes);
    assert.equal(rest.body.data.nextCursor, null); assert.equal(legacy.body.nextCursor, null); assert.equal(mcpData.nextCursor, null);
    assert.ok(fabricStore.catalog.auditEvents.filter(event => event.action === 'memory_search').length >= 2);
  }, { canonicalStore });
});

test('v2 validates idempotency and query limits with stable error envelopes', async () => {
  await withServer(async ({ api }) => {
    const missingKey = await api('/v2/memory/proposals', {
      method: 'POST',
      body: JSON.stringify(canonicalProposal('No key'))
    });
    assert.equal(missingKey.response.status, 400);
    assert.equal(missingKey.body.ok, false);
    assert.equal(missingKey.body.error.code, 'idempotency_key_required');

    const nonCanonicalBody = await api('/v2/memory/proposals', {
      method: 'POST',
      headers: { 'idempotency-key': 'unexpected-body-key' },
      body: JSON.stringify({ ...canonicalProposal('Unexpected field'), idempotencyKey: 'must-be-a-header' })
    });
    assert.equal(nonCanonicalBody.response.status, 400);
    assert.equal(nonCanonicalBody.body.error.code, 'invalid_request');

    const invalidRecords = [];
    const missingConfidence = canonicalRecord('Missing confidence');
    delete missingConfidence.confidence;
    invalidRecords.push(['missing-confidence', missingConfidence]);
    const nanConfidence = canonicalRecord('NaN confidence');
    nanConfidence.confidence.score = Number.NaN;
    invalidRecords.push(['nan-confidence', nanConfidence]);
    const outOfRangeConfidence = canonicalRecord('Out of range confidence');
    outOfRangeConfidence.confidence.score = 1.1;
    invalidRecords.push(['range-confidence', outOfRangeConfidence]);
    const unknownConfidence = canonicalRecord('Unknown confidence field');
    unknownConfidence.confidence.legacy = true;
    invalidRecords.push(['unknown-confidence', unknownConfidence]);
    const restrictedPlain = canonicalRecord('Restricted plaintext');
    restrictedPlain.claim = { encoding: 'plain', text: 'must be sealed' };
    invalidRecords.push(['restricted-plain', restrictedPlain]);
    for (const [idempotencyKey, record] of invalidRecords) {
      const rejected = await api('/v2/memory/proposals', {
        method: 'POST', headers: { 'idempotency-key': idempotencyKey },
        body: JSON.stringify({ record, rationale: 'invalid_contract_regression', expectedRevision: 0 })
      });
      assert.equal(rejected.response.status, 400, `${idempotencyKey} was accepted`);
      assert.equal(rejected.body.error.code, 'canonical_record_invalid');
      if (idempotencyKey === 'missing-confidence') {
        assert.deepEqual(rejected.body.error.details, {
          fields: ['confidence'],
          action: 'Use the published amf-memory/v1 record template and supply every required field.'
        });
      }
    }

    const oversizedRecord = canonicalRecord('x'.repeat(32768));
    const oversized = await api('/v2/memory/proposals', {
      method: 'POST', headers: { 'idempotency-key': 'oversized-canonical-record' },
      body: JSON.stringify({ record: oversizedRecord, rationale: 'oversized contract regression', expectedRevision: 0 })
    });
    assert.equal(oversized.response.status, 413);
    assert.equal(oversized.body.error.code, 'proposal_too_large');
    assert.equal(oversized.body.error.details.maxChars, 32768);
    assert.ok(oversized.body.error.details.observedChars > 32768);
    assert.equal(oversized.body.error.details.strategy, 'summary_plus_pointer');
    assert.match(oversized.body.error.details.action, /Store the full document durably/);

    const forbidden = await api('/v2/memory/proposals', {
      method: 'POST',
      headers: { authorization: 'Bearer limited-token', 'idempotency-key': 'limited-event-1' },
      body: JSON.stringify(canonicalProposal('Cannot propose without permission'))
    });
    assert.equal(forbidden.response.status, 403);
    assert.equal(forbidden.body.error.code, 'scope_forbidden');

    const tooLarge = await api('/v2/memory/search', {
      method: 'POST',
      body: JSON.stringify({ scope: 'main-lab', query: 'x'.repeat(4097), purpose: 'operator_review' })
    });
    assert.equal(tooLarge.response.status, 413);
    assert.equal(tooLarge.body.error.code, 'query_too_large');
  });
});

test('MCP v2 advertises the full tool contract while preserving streamable HTTP', async () => {
  await withServer(async ({ api }) => {
    const listed = await api('/mcp/test-client/test-identity', {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })
    });
    assert.equal(listed.response.status, 200);
    assert.match(listed.response.headers.get('cache-control'), /no-store/);
    assert.ok(listed.response.headers.get('mcp-session-id'));
    const names = listed.body.result.tools.map(tool => tool.name);
    for (const name of ['memory_search', 'memory_read', 'memory_propose', 'memory_proposal_status', 'sessions_search', 'session_get', 'session_transcript', 'memory_status']) {
      assert.ok(names.includes(name), `${name} missing from MCP tools`);
    }
    assert.ok(names.includes('list_scopes'));
    assert.ok(names.includes('gateway_health'));

    const proposed = await api('/mcp/test-client/test-identity', {
      method: 'POST',
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'memory_propose',
          arguments: { ...canonicalProposal('MCP proposal'), idempotencyKey: 'mcp-event-1' }
        }
      })
    });
    assert.equal(proposed.response.status, 200);
    assert.equal(proposed.body.result.content[0].type, 'text');
    const proposedAck = JSON.parse(proposed.body.result.content[0].text);
    assert.equal(proposedAck.status, 'queued');
    assert.equal(proposedAck.idempotencyKey, 'mcp-event-1');

    const candidate = await api('/mcp/test-client/test-identity', {
      method: 'POST',
      body: JSON.stringify({
        jsonrpc: '2.0', id: 21, method: 'tools/call', params: {
          name: 'memory_propose',
          arguments: { scope: 'person:alice', text: 'MCP personal candidate', metadata: { source: 'mcp-test' }, idempotencyKey: 'mcp-person-candidate' }
        }
      })
    });
    assert.equal(candidate.response.status, 200);
    const candidateAck = JSON.parse(candidate.body.result.content[0].text);
    assert.equal(candidateAck.status, 'queued');
    assert.equal(candidateAck.idempotencyKey, 'mcp-person-candidate');

    const derivedRequest = {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'memory_propose', arguments: canonicalProposal('MCP derived retry') } })
    };
    const derived = await api('/mcp/test-client/test-identity', derivedRequest);
    const derivedRetry = await api('/mcp/test-client/test-identity', derivedRequest);
    const derivedAck = JSON.parse(derived.body.result.content[0].text);
    const derivedRetryAck = JSON.parse(derivedRetry.body.result.content[0].text);
    assert.match(derivedAck.idempotencyKey, /^mcp-[a-f0-9]{64}$/);
    assert.equal(derivedRetryAck.idempotencyKey, derivedAck.idempotencyKey);
    assert.equal(derivedRetryAck.proposalId, derivedAck.proposalId);
    assert.equal(derivedRetryAck.duplicate, true);
  });
});

test('MCP sessions enforce caps, TTL, and token revocation with policy revalidation', async () => {
  await withServer(async ({ api, registry, writeRegistry }) => {
    const opened = await api('/mcp/test-client/test-identity', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
    registry.rows[0].permissions = 'memory:search';
    writeRegistry();
    const rechecked = await api('/mcp/test-client/test-identity', {
      method: 'POST', headers: { 'mcp-session-id': opened.response.headers.get('mcp-session-id') },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'memory_status', arguments: {} } })
    });
    assert.equal(rechecked.response.status, 200);
    assert.equal(rechecked.body.error.message, 'forbidden');
  });

  await withServer(async ({ api, registry, writeRegistry }) => {
    const opened = await api('/mcp/test-client/test-identity', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
    const sessionId = opened.response.headers.get('mcp-session-id');
    registry.rows[0].active = false;
    writeRegistry();
    const revoked = await api('/mcp/test-client/test-identity', { method: 'POST', headers: { 'mcp-session-id': sessionId }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) });
    assert.equal(revoked.response.status, 401);
    assert.equal(revoked.body.error, 'session_revoked');
    assert.match(revoked.response.headers.get('cache-control'), /no-store/);
  });

  await withServer(async ({ api }) => {
    const first = await api('/mcp/test-client/one', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
    assert.equal(first.response.status, 200);
    const capped = await api('/mcp/test-client/two', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) });
    assert.equal(capped.response.status, 429);
    assert.equal(capped.body.error, 'session_capacity_exceeded');
  }, { sessionOptions: { ttlMs: 60000, maxGlobal: 1, maxPerActor: 5 } });

  await withServer(async ({ api }) => {
    await api('/mcp/test-client/one', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
    const actorCapped = await api('/mcp/test-client/two', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) });
    assert.equal(actorCapped.response.status, 429);
    assert.equal(actorCapped.body.error, 'session_capacity_exceeded');
  }, { sessionOptions: { ttlMs: 60000, maxGlobal: 5, maxPerActor: 1 } });

  let now = 1000;
  await withServer(async ({ api }) => {
    const opened = await api('/mcp/test-client/test-identity', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
    now += 11;
    const expired = await api('/mcp/test-client/test-identity', { method: 'POST', headers: { 'mcp-session-id': opened.response.headers.get('mcp-session-id') }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) });
    assert.equal(expired.response.status, 401);
    assert.equal(expired.body.error, 'session_expired');
  }, { sessionOptions: { ttlMs: 10, maxGlobal: 5, maxPerActor: 5 }, clock: () => now });
});

test('session reader capability is explicit and unconfigured access returns 503', async () => {
  await withServer(async ({ api }) => {
    const initialized = await api('/mcp/test-client/test-identity', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }) });
    const experimental = initialized.body.result.capabilities.experimental;
    assert.equal(experimental.sessionReader.configured, false);
    assert.ok(Object.values(experimental).every(value => value && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype));
    assert.equal('streamableHttpGet' in experimental, false);
    const input = { query: 'x', purpose: 'continuity_resume' };
    const contextToken = contextTokenFor({ purpose: input.purpose, operation: 'sessions_search', input });
    const unavailable = await api('/v2/sessions/search', { method: 'POST', body: JSON.stringify({ ...input, contextToken }) });
    assert.equal(unavailable.response.status, 503);
    assert.equal(unavailable.body.error.code, 'session_reader_unconfigured');
  }, { configuredSessionReader: false });
});

test('public and internal session routes use separate composed readers', async () => {
  let legacySearches = 0;
  let conversationSearches = 0;
  let extractorSearches = 0;
  const legacyReader = {
    configured: true, kind: 'legacy-spy',
    async search() { legacySearches += 1; return { items: [{ id: 'legacy-session' }] }; },
    async get() { return { id: 'legacy-session' }; },
    async transcript() { return { id: 'legacy-session', view: 'redacted', items: [] }; }
  };
  const conversationReader = {
    configured: true, kind: 'conversation-spy',
    runtimeStatus() { return { mode: 'shadow', pending: 0, compared: 3, matched: 3, mismatched: 0, unavailable: 0, inconclusive: 0, skipped: 0 }; },
    async search() { conversationSearches += 1; return { items: [{ id: 'ccon_servercompat01', title: '', scope: '', ownerSelf: true, conversationKind: 'group', contextTags: { conversation: [ROOM_A], room: [ROOM_A] } }], nextCursor: null }; },
    async get({ id }) { return { id, title: '', scope: '', ownerSelf: true, conversationKind: 'group', contextTags: { conversation: [ROOM_A], room: [ROOM_A] } }; },
    async transcript({ id }) { return { id, view: 'redacted', items: [], nextCursor: null }; }
  };
  const extractorReader = {
    configured: true, kind: 'extractor-v3-spy',
    async search() { extractorSearches += 1; return { items: [{ id: 'ccon_extractroute01', extractionIdentity: `ses_${'a'.repeat(64)}` }], nextCursor: null }; },
    async get({ id }) { return { id, extractionIdentity: `ses_${'a'.repeat(64)}` }; },
    async transcript({ id }) { return { id, view: 'redacted', items: [], nextCursor: null }; }
  };
  await withServer(async ({ api, registry, writeRegistry }) => {
    registry.rows.push({ token: 'compat-extractor-token', active: true, actor: 'service:compat-extractor', mode: 'scoped', allowedScopes: ['shared:global'], sessionOwnerActors: ['test-actor'], permissions: ['raw:extract', 'purpose:memory_curation'] });
    writeRegistry();
    const input = { query: 'synthetic', purpose: 'continuity_resume' };
    const contextToken = contextTokenFor({ purpose: input.purpose, operation: 'sessions_search', input });
    const rest = await api('/v2/sessions/search', { method: 'POST', body: JSON.stringify({ ...input, contextToken }) });
    assert.equal(rest.response.status, 200);
    assert.equal(conversationSearches, 1);
    assert.equal(legacySearches, 0);

    const v1 = await api('/v1/sessions/search', { method: 'POST', body: JSON.stringify({ ...input, contextToken }) });
    assert.equal(v1.response.status, 200);
    assert.equal(conversationSearches, 2);
    assert.equal(legacySearches, 0);

    const initialized = await api('/mcp/test-client/compat', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) });
    const mcp = await api('/mcp/test-client/compat', { method: 'POST', headers: { 'mcp-session-id': initialized.response.headers.get('mcp-session-id') }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'sessions_search', arguments: { ...input, contextToken } } }) });
    assert.equal(mcp.response.status, 200);
    assert.equal(conversationSearches, 3);
    assert.equal(legacySearches, 0);

    const status = await api('/v2/status');
    assert.equal(status.body.data.sessionReader.kind, 'conversation-spy');
    assert.deepEqual(status.body.data.sessionReader.runtime, { mode: 'shadow', pending: 0, compared: 3, matched: 3, mismatched: 0, unavailable: 0, inconclusive: 0, skipped: 0 });
    const mcpStatus = await api('/mcp/test-client/compat', { method: 'POST', headers: { 'mcp-session-id': initialized.response.headers.get('mcp-session-id') }, body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'memory_status', arguments: {} } }) });
    assert.deepEqual(JSON.parse(mcpStatus.body.result.content[0].text).sessionReader, status.body.data.sessionReader);

    const extractor = await api('/v2/internal/extractor/sessions?limit=1', { headers: { authorization: 'Bearer compat-extractor-token' } });
    assert.equal(extractor.response.status, 200);
    assert.equal(extractor.body.data.items[0].id, 'ccon_extractroute01'); assert.equal(extractorSearches, 1); assert.equal(legacySearches, 0);
  }, { sessionReader: legacyReader, conversationSessionReader: conversationReader, extractorSessionReader: extractorReader });

  await withServer(async ({ api }) => {
    const input = { query: 'synthetic', purpose: 'continuity_resume' };
    const contextToken = contextTokenFor({ purpose: input.purpose, operation: 'sessions_search', input });
    const unavailable = await api('/v2/sessions/search', { method: 'POST', body: JSON.stringify({ ...input, contextToken }) });
    assert.equal(unavailable.response.status, 503);
    assert.equal(unavailable.body.error.code, 'session_reader_unconfigured');
    assert.equal(legacySearches, 0);
  }, { sessionReader: legacyReader, conversationSessionReaderConfigured: false });
});

test('v3 compatibility transcript defaults redacted and rejects original before RAW access', async () => {
  await withServer(async ({ api }) => {
    const redactedToken = contextTokenFor({ purpose: 'continuity_resume', operation: 'session_transcript', input: { sessionId: 'session-1', view: 'redacted' } });
    const transcript = await api(`/v2/sessions/session-1/transcript?purpose=continuity_resume&contextToken=${encodeURIComponent(redactedToken)}`);
    assert.equal(transcript.response.status, 200);
    assert.equal(transcript.body.data.view, 'redacted');
    assert.match(transcript.response.headers.get('cache-control'), /no-store/);

    const limitedToken = contextTokenFor({ actor: 'limited-actor', purpose: 'incident_debug', operation: 'session_transcript', input: { sessionId: 'session-1', view: 'original' } });
    const forbidden = await api(`/v2/sessions/session-1/transcript?view=original&purpose=incident_debug&contextToken=${encodeURIComponent(limitedToken)}`, {
      headers: { authorization: 'Bearer limited-token' }
    });
    assert.equal(forbidden.response.status, 410);
    assert.equal(forbidden.body.error.code, 'session_original_unavailable');

    const tirreniaContext = contextTokenFor({ actor: 'tirrenia-actor', purpose: 'operator_review', operation: 'session_get',
      input: { sessionId: 'session-1' }, conversationKind: 'session', canonicalScopes: ['tirrenia'] });
    const hidden = await api(`/v2/sessions/session-1?purpose=operator_review&contextToken=${encodeURIComponent(tirreniaContext)}`, {
      headers: { authorization: 'Bearer tirrenia-token' }
    });
    assert.equal(hidden.response.status, 404);
    assert.equal(hidden.body.error.code, 'session_not_found');

    const missingPurpose = await api('/v2/sessions/session-1');
    assert.equal(missingPurpose.response.status, 400);
    assert.equal(missingPurpose.body.error.code, 'purpose_required');
  });
});

test('original view is 410 before every reader or RAW decrypt-intent call', async () => {
  const fabricStore = makeStore();
  const originalAudit = fabricStore.audit.bind(fabricStore);
  let decryptIntentCalls = 0;
  fabricStore.audit = async event => { if (event.action === 'raw_decrypt_intent') { decryptIntentCalls += 1; throw new Error('audit offline'); } return originalAudit(event); };
  let getCalls = 0;
  let transcriptCalls = 0;
  const sessionReader = {
    configured: true, kind: 'decrypt-spy',
    async search() { return { items: [] }; },
    async get({ id }) { getCalls += 1; return { id, scope: 'main-lab', ownerActor: 'test-actor', conversationKind: 'group', contextTags: { conversation: [ROOM_A], room: [ROOM_A] } }; },
    async transcript() { transcriptCalls += 1; return { id: 'session-1', view: 'original', items: [], nextCursor: null }; }
  };
  await withServer(async ({ api }) => {
    const input = { sessionId: 'session-1', view: 'original', query: 'still unavailable' };
    const contextToken = contextTokenFor({ purpose: 'incident_debug', operation: 'session_transcript', input });
    const v2 = await api(`/v2/sessions/session-1/transcript?view=original&query=${encodeURIComponent(input.query)}&purpose=incident_debug&contextToken=${encodeURIComponent(contextToken)}`);
    assert.equal(v2.response.status, 410); assert.equal(v2.body.error.code, 'session_original_unavailable');
    const v1 = await api('/v1/sessions/session-1/transcript?view=original&query=still%20unavailable&purpose=incident_debug&contextToken=' + encodeURIComponent(contextToken));
    assert.equal(v1.response.status, 410); assert.equal(v1.body.error, 'session_original_unavailable');
    const initialized = await api('/mcp/test-client/original', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) });
    const mcp = await api('/mcp/test-client/original', { method: 'POST', headers: { 'mcp-session-id': initialized.response.headers.get('mcp-session-id') }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'session_transcript', arguments: { ...input, purpose: 'incident_debug', contextToken } } }) });
    assert.equal(mcp.response.status, 200); assert.equal(mcp.body.error.message, 'session_original_unavailable');
    assert.equal(getCalls, 0); assert.equal(transcriptCalls, 0); assert.equal(decryptIntentCalls, 0);
  }, { fabricStore, sessionReader });
});

test('v2 authentication failures and unknown routes retain the v2 envelope', async () => {
  await withServer(async ({ api }) => {
    const unauthorized = await api('/v2/status', { headers: { authorization: 'Bearer wrong-token' } });
    assert.equal(unauthorized.response.status, 401);
    assert.equal(unauthorized.body.ok, false);
    assert.equal(unauthorized.body.error.code, 'invalid_token');

    const missing = await api('/v2/unknown');
    assert.equal(missing.response.status, 404);
    assert.equal(missing.body.ok, false);
    assert.equal(missing.body.error.code, 'not_found');
    assert.equal(JSON.stringify(missing.body).includes('/v2/unknown'), false);

    const retired = await api('/v2/memory/candidates/search', { method: 'POST', body: JSON.stringify({ scope: 'main-lab', query: 'anything', purpose: 'memory_curation' }) });
    assert.equal(retired.response.status, 404);
    assert.equal(retired.body.error.code, 'not_found');
    assert.equal(JSON.stringify(retired.body).includes('provider'), false);
  });
});

test('audit and catalog outages return controlled 503 responses for auth and status', async () => {
  const auditDown = makeStore();
  auditDown.audit = async () => { throw new Error('database offline'); };
  await withServer(async ({ api }) => {
    const auth = await api('/v2/status', { headers: { authorization: 'Bearer wrong-token' } });
    assert.equal(auth.response.status, 503);
    assert.equal(auth.body.error.code, 'audit_unavailable');

  }, { fabricStore: auditDown });

  const catalogDown = makeStore();
  catalogDown.health = async () => { throw new Error('pool exhausted'); };
  await withServer(async ({ api }) => {
    const status = await api('/v2/status');
    assert.equal(status.response.status, 503);
    assert.equal(status.body.error.code, 'catalog_unavailable');
  }, { fabricStore: catalogDown });
});

test('memory read and proposal status apply current policy before ownership without an existence oracle', async () => {
  await withServer(async ({ api, fabricStore, registry, writeRegistry }) => {
    const proposed = await api('/v2/memory/proposals', {
      method: 'POST',
      headers: { 'idempotency-key': 'oracle-event-1' },
      body: JSON.stringify(canonicalProposal('Secret proposal'))
    });
    const id = proposed.body.data.proposalId;
    let decryptions = 0;
    const originalGet = fabricStore.rawStore.get.bind(fabricStore.rawStore);
    fabricStore.rawStore.get = async (...args) => { decryptions += 1; return originalGet(...args); };

    const deniedExisting = await api(`/v2/memory/proposals/${id}`, { headers: { authorization: 'Bearer search-token' } });
    const deniedMissing = await api('/v2/memory/proposals/00000000-0000-0000-0000-000000000000', { headers: { authorization: 'Bearer search-token' } });
    const deniedScope = await api(`/v2/memory/proposals/${id}`, { headers: { authorization: 'Bearer tirrenia-token' } });
    assert.equal(deniedExisting.response.status, 404);
    assert.equal(deniedMissing.response.status, 404);
    assert.equal(deniedScope.response.status, 404);
    assert.equal(deniedExisting.body.error.code, 'memory_not_found');
    assert.equal(deniedMissing.body.error.code, 'memory_not_found');
    assert.equal(deniedScope.body.error.code, 'memory_not_found');
    assert.equal(decryptions, 0);
    assert.match(deniedExisting.response.headers.get('cache-control'), /no-store/);

    const ownerPolicy = registry.rows.find(row => row.token === 'test-token');
    const assertHiddenByCurrentPolicy = async () => {
      const paths = [
        `/v2/memory/proposals/${id}`,
        '/v2/memory/proposals/00000000-0000-0000-0000-000000000000',
        `/v2/memory/${id}?purpose=operator_review`,
        '/v2/memory/00000000-0000-0000-0000-000000000000?purpose=operator_review'
      ];
      const results = await Promise.all(paths.map(pathname => api(pathname)));
      for (const result of results) {
        assert.equal(result.response.status, 404);
        assert.equal(result.body.error.code, 'memory_not_found');
        assert.deepEqual(result.body.error, results[0].body.error);
      }
    };

    ownerPolicy.mode = 'scoped';
    ownerPolicy.allowedScopes = 'tirrenia';
    writeRegistry();
    await assertHiddenByCurrentPolicy();
    assert.equal(decryptions, 0, 'scope revocation must deny before decrypting RAW');

    ownerPolicy.mode = 'deny';
    ownerPolicy.allowedScopes = 'main-lab';
    writeRegistry();
    await assertHiddenByCurrentPolicy();
    assert.equal(decryptions, 0, 'deny mode must deny before decrypting RAW');
  }, { canonicalStore: { configured: true, async read() { throw Object.assign(new Error('memory_not_found'), { status: 404 }); }, async search() { return { items: [], nextCursor: null }; } } });
});

test('v2 rejects unregistered scopes and malformed or oversized JSON with envelopes', async () => {
  await withServer(async ({ api }) => {
    const unknownScope = await api('/v2/memory/proposals', {
      method: 'POST',
      headers: { 'idempotency-key': 'unknown-scope-1' },
      body: JSON.stringify(canonicalProposal('No routing target', 'not-registered'))
    });
    assert.equal(unknownScope.response.status, 400);
    assert.equal(unknownScope.body.error.code, 'scope_unregistered');

    const invalid = await api('/v2/memory/proposals', {
      method: 'POST',
      body: '{bad json'
    });
    assert.equal(invalid.response.status, 400);
    assert.equal(invalid.body.error.code, 'invalid_json');

    const oversized = await api('/v2/memory/proposals', {
      method: 'POST',
      body: JSON.stringify({ scope: 'main-lab', text: 'x'.repeat(270000) })
    });
    assert.equal(oversized.response.status, 413);
    assert.equal(oversized.body.error.code, 'body_too_large');
  });
});

test('health is minimal, status is privileged, and query tokens work only on legacy SSE', async () => {
  await withServer(async ({ api, baseUrl }) => {
    const healthResponse = await fetch(`${baseUrl}/health`);
    const health = await healthResponse.json();
    assert.deepEqual(Object.keys(health).sort(), ['ok', 'service', 'version']);

    const status = await api('/v2/status');
    assert.equal(status.response.status, 200);
    assert.equal(status.body.data.fabricStore.configured, true);
    const statusDenied = await api('/v2/status', { headers: { authorization: 'Bearer limited-token' } });
    assert.equal(statusDenied.response.status, 403);

    const queryRejected = await fetch(`${baseUrl}/v2/status?access_token=test-token`);
    assert.equal(queryRejected.status, 401);

    const controller = new AbortController();
    const legacy = await fetch(`${baseUrl}/mcp/test-client/sse/test-identity?access_token=test-token`, { signal: controller.signal });
    assert.equal(legacy.status, 200);
    await legacy.body.cancel();
    controller.abort();

    const streamableGet = await fetch(`${baseUrl}/mcp/test-client/test-identity`, { headers: { authorization: 'Bearer test-token' } });
    assert.equal(streamableGet.status, 405);
    assert.equal(streamableGet.headers.get('allow'), 'POST, DELETE');
  });
});


test('REST and MCP status preserve unknown catalog counts after live readiness', async () => {
  const store = makeStore();
  const originalStatus = store.catalog.status.bind(store.catalog);
  store.catalog.status = () => ({ ...originalStatus(), healthy: true, backend: 'postgres', rawObjects: null, queuedProposals: null, auditEvents: null });
  let probes = 0;
  store.catalog.health = async () => { probes += 1; return store.catalog.status(); };
  await withServer(async ({ api }) => {
    const rest = await api('/v2/status');
    assert.equal(rest.response.status, 200);
    const initialized = await api('/mcp/test-client/readiness', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) });
    const callStatus = () => api('/mcp/test-client/readiness', { method: 'POST', headers: { 'mcp-session-id': initialized.response.headers.get('mcp-session-id') }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'memory_status', arguments: {} } }) });
    const mcp = await callStatus();
    assert.equal(mcp.response.status, 200);
    const mcpStatus = JSON.parse(mcp.body.result.content[0].text);
    for (const status of [rest.body.data, mcpStatus]) {
      assert.equal(status.fabricStore.healthy, true);
      for (const key of ['rawObjects', 'queuedProposals', 'auditEvents']) assert.equal(status.fabricStore[key], null);
    }
    assert.equal(probes, 2);
    store.catalog.health = async () => { throw Object.assign(new Error('unavailable'), { code: 'catalog_postgres_query_timeout' }); };
    const restFailure = await api('/v2/status');
    assert.equal(restFailure.response.status, 503);
    assert.equal(restFailure.body.error.code, 'catalog_unavailable');
    const mcpFailure = await callStatus();
    assert.equal(mcpFailure.body.error.message, 'catalog_unavailable');
  }, { fabricStore: store });
});

test('temporary proposal reader can read scoped payloads and cannot reach any other operation', async () => {
  await withServer(async ({ api, fabricStore, registry, writeRegistry }) => {
    registry.rows.push({ token: 'proposal-reader-test', actor: 'proposal-reader-test', active: true,
      mode: 'proposal_read_only_scoped', allowedScopes: ['domain:main-lab'],
      permissions: ['memory:proposal-read'], expiresAt: new Date(Date.now() + 60_000).toISOString() });
    writeRegistry();
    const proposal = await fabricStore.propose({ actor: 'fixture', scope: 'domain:main-lab',
      text: 'Synthetic proposal for review', source: 'test', idempotencyKey: 'reader-fixture' });
    const other = await fabricStore.propose({ actor: 'fixture', scope: 'domain:other',
      text: 'Other synthetic scope', source: 'test', idempotencyKey: 'reader-other-fixture' });
    const headers = { authorization: 'Bearer proposal-reader-test' };
    const list = await api('/v2/internal/curation/proposals', { headers });
    assert.equal(list.response.status, 200);
    assert.equal(JSON.stringify(list.body).includes(other.id), false);
    const read = await api(`/v2/internal/curation/proposals/${proposal.id}`, { headers });
    assert.equal(read.response.status, 200);
    assert.equal(read.body.data.payload.text, 'Synthetic proposal for review');
    assert.equal(read.response.headers.get('cache-control').includes('no-store'), true);
    assert.equal((await api(`/v2/internal/curation/proposals/${other.id}`, { headers })).response.status, 404);
    for (const [method, pathname] of [
      ['POST', '/v2/internal/curation/receipts'], ['POST', '/v2/internal/curation/reconcile'],
      ['POST', '/v2/internal/retention/apply'], ['POST', '/v2/internal/identities'],
      ['POST', '/v2/memory/proposals'], ['POST', '/v2/documents'],
      ['GET', '/v2/memory/search?query=fixture&scope=domain:main-lab'],
      ['GET', '/v1/policies/resolve'], ['GET', '/v2/status'],
      ['POST', '/mcp/test-client/test-identity'], ['PUT', '/v2/internal/curation/proposals']
    ]) {
      const result = await api(pathname, { method, headers, ...(method === 'GET' ? {} : { body: '{}' }) });
      assert.equal(result.response.status, 403, `${method} ${pathname}`);
    }
    // Keep the registry bytes and mtime unchanged while time passes beyond the deadline.
    const originalNow = Date.now;
    const deadline = Date.parse(registry.rows.at(-1).expiresAt);
    try {
      Date.now = () => deadline;
      assert.equal((await api(`/v2/internal/curation/proposals/${proposal.id}`, { headers })).response.status, 401);
      assert.equal((await api('/v2/internal/curation/proposals', { headers })).response.status, 401);
    } finally { Date.now = originalNow; }
  });
});

test('proposal reader registry rejects missing deadlines and broader grants', async () => {
  await withServer(async ({ api, registry, writeRegistry }) => {
    const row = { token: 'proposal-reader-test', actor: 'proposal-reader-test', active: true,
      mode: 'proposal_read_only_scoped', allowedScopes: ['domain:main-lab'],
      permissions: ['memory:proposal-read'], expiresAt: new Date(Date.now() + 60_000).toISOString() };
    for (const patch of [{ expiresAt: undefined }, { expiresAt: 'invalid' }, { expiresAt: '2030-01-01' },
      { permissions: ['*'] }, { permissions: ['memory:proposal-read', 'memory:curate'] },
      { permissions: ['memory:apply-receipt'] }, { allowedScopes: ['*'] }, { allowedScopes: [] },
      { readScopes: ['*'], proposeScopes: [] }, { allowedVaults: ['example'] }, { tools: ['memory_add'] }]) {
      registry.rows = [{ ...row, ...patch }];
      writeRegistry();
      const result = await api('/v2/internal/curation/proposals', { headers: { authorization: 'Bearer proposal-reader-test' } });
      assert.equal(result.response.status, 401, JSON.stringify(patch));
      await assert.rejects(loadAuthRegistry({ forceRefresh: true }), /auth_registry_invalid_row/);
    }
  });
});
