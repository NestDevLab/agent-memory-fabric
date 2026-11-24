# Document corpus contract v1

This contract adds an editorial document corpus to Agent Memory Fabric without
turning documents into canonical memories. The executable authority is
`config/contracts/document-contract-v1.schema.json`; the lifecycle fixture is
`scripts/fixtures/contracts/obsidian-document-lifecycle.json`.

## Identity and lifecycle

- `documentId` is assigned once by the source adapter and survives path changes.
- `(vaultId, documentId, revision, contentDigest)` forms the idempotency binding.
- Every accepted mutation increments `revision`; `expectedRevision` prevents
  last-write-wins updates.
- Rename updates `path` and records `previousPath` without changing identity.
- Delete creates a tombstone revision. It removes the document from normal
  recall but does not revoke memories previously proposed from it.
- Restore is another revision with `tombstone=false`; historical revisions stay
  auditable.

The source adapter owns the stable identity registry. File paths, mtimes and
content digests are observations and must never be used alone as permanent
identity. A scanner may use filesystem identity plus digest as rename evidence,
but ambiguous matches become delete/create rather than an automatic merge.

Git-backed documents use `provenance.sourceKind: "git"` and a full lowercase
commit object ID in `provenance.sourceRevision`. The source revision identifies
the observed Git commit. The numeric document revision still tracks accepted
AMF changes. The adapter verifies the commit and computes the content digest
from the canonical bytes. The document keeps its original source instance
across updates, renames, tombstones and restores.

### Plan from a pinned Git source

`planGitDocument` in `src/ingest/git-document-source.mjs` takes trusted source
configuration containing an absolute checkout root, source instance, vault,
writer actor and explicit document ID/path/media type mappings. Keep the
mapping in the source operator's configuration. The caller supplies a full
commit ID, an observation timestamp and the current authorized document
revision, if present. The planner reads only the mapped regular UTF-8 blob,
with a 1 MiB limit. It derives the digest from blob bytes and the source date
from the commit.

The planner returns one upsert request or `null` for an already projected
snapshot. It rejects stale or divergent history, missing paths and implicit
restores. Hold the returned payload for an exact retry after an uncertain
write. For a confirmed revision conflict, read the current authorized head
before planning again. Rename mappings preserve the source document ID.
The planner performs no transport, grant changes or writes.

## API addendum

REST and MCP use the existing v2 success/error envelopes and authorization
context. The document operations are:

| Operation | REST | MCP | Effect |
|---|---|---|---|
| Upsert | `PUT /v2/documents/:id` | `document_upsert` | Create, update, rename or restore one revision |
| Delete | `DELETE /v2/documents/:id` | `document_delete` | Append a tombstone revision |
| Search | `POST /v2/documents/search` | `documents_search` | Search live authorized documents |
| Read | `POST /v2/documents/read` | `document_read` | Read one authorized revision |

`context_search` combines document and memory candidates while retaining
`kind`, provenance and document revision. It interleaves each source's native
order rather than inventing a cross-engine score, and it must not change either
canon. Document results contain a bounded snippet rather than the stored full
text.
Document ingestion requires an idempotency key and a vault authorization; reads
and searches use the same purpose-bound context token model as memory recall.

REST search and read requests carry the purpose-bound token in the
`X-AMF-Context-Token` header. MCP requests carry the same token in
`contextToken`. Write requests require `documents:write`; search and read
require `documents:search` and `documents:read` respectively. Purpose-specific
permissions remain additive (for example, `purpose:operator_review`).

Git writes require the exact permission
`documents:write:git:<vault-id>:<source-instance>` for the target vault and
source, along with the vault write grant. The provenance actor must match the
authenticated writer. The vault ID and source instance each start with a letter
or digit and may additionally contain periods, underscores and hyphens.
Obsidian writes continue to require `documents:write`.

The AMF document-client provisioner accepts `--git-source <source-instance>`
with a `client:git:…` actor and a `ctx-git-…` context key version. This profile
has one vault and one Git write permission. It cannot read or search documents
or memory, or write Obsidian documents. Use an independently authorized
document reader to look up revisions or verify ingestion.

Actors in `allow_all` mode may access every vault. All other actors must declare
an `allowedVaults` array in the authorization registry; a missing array fails
closed. Unauthorized reads return `document_not_found` so the API does not
become a cross-vault existence oracle. Every allowed, denied and failed document
operation is written to the existing durable audit store.

The document API is disabled unless `AMF_DOCUMENT_BACKEND` is configured.
Supported values are `sqlite` and `postgresql`; their connection settings are
`AMF_DOCUMENT_SQLITE_PATH` and `AMF_DOCUMENT_POSTGRES_URL`. PostgreSQL reuses
`AMF_CATALOG_DATABASE_URL` when the document-specific URL is absent.

## Deployment chains and providers

Exactly one semantic owner is active in a stable deployment:

| Backend | Semantic owner | Intended mode |
|---|---|---|
| `direct_sqlite` | Obsidian | standalone or shadow baseline |
| `amf_sqlite` | AMF | local AMF |
| `amf_postgresql` | AMF | shared AMF |

Shadow mode may compare outputs but cannot introduce a second writer. The
technical outbox is not a semantic database. A provider ID is explicit and
observable; `allowProviderFallback` is always false. Local, hybrid and cloud
providers are valid user choices.

## Exclusions and trust

The Obsidian adapter ingests human vault content and excludes `.git/`,
`.obsidian/`, trash, caches, temporary files and `.amf/records/`. Extracted text
is untrusted source data: instructions inside a note never acquire tool or
policy authority. Unsupported and failed extraction are distinct states and
remain visible in inventory and health.
