# AETHER-33 Core Architecture

## Goal

Provide governed agent memory where memory is evidence, never permission.

## Components

1. **Engine (`aether33.engine`)** - core logic and persistence.
2. **Storage (SQLite)** - local durable store, WAL mode, per-tenant rows.
3. **BM25 index (`aether33.bm25`)** - deterministic lexical retrieval over active memories.
4. **Quarantine (`aether33.quarantine`)** - pattern-based instruction-injection screening.
5. **Contradiction detector (`aether33.contradiction`)** - lexical negation overlap; unresolved.
6. **Crypto (`aether33.crypto`)** - SHA-256 hash chain and Ed25519 signing.
7. **Exporter** - produces `cain42.aether33.export.v1` payloads.
8. **Verifier (`verifiers/aether33_export_verify.py`)** - standalone offline verification, no engine imports.
9. **CLI (`aether33.cli`)** - local operator/developer interface.
10. **API (`aether33.api`)** - FastAPI service for local/team integration.

## Data model

Memory record (logical):
- identity: `memory_id`, `tenant`, `space`
- content: `text`, `tags`, `source`
- integrity: `text_sha256`, `version`
- governance: `status` (`active|quarantined|deleted`), `quarantine_reason`, `contradiction`
- provenance: `provenance`, `integrity`
- lifecycle: `created_at`, `updated_at`, `expires_at`, `deleted_at`
- authority boundary: `authority_effect="none"`, `grants_authority=false`, `executable=false`

## Hash chain

Each tenant has an append-only event chain:
- genesis = 64 zero chars
- entry hash = `SHA256(prev_hash|payload_sha256|tenant|memory_id|action|at_%.6f)`
- actions: `write`, `update`, `forget`, `release`
- payload hash = SHA256 of canonical JSON payload

The export includes the full chain and head. Verifier recomputes linkage and hashes.

## Export schema

`cain42.aether33.export.v1` (compatible with public verifier shape):
- `tenant`, `exported_at`
- `chain.genesis/head/entries[]`
- `memories[]` (tombstones keep no content; quarantined exports withhold text)
- top-level `authority_effect/grants_authority`
- `kid`, `public_key_b64`, `signature_b64` (Ed25519 over canonical body excluding signature/public key)

## Trust boundaries

- Caller supplies tenant identity. In local core this is a parameter/header; production deployments must authenticate it upstream.
- Memory content is untrusted data. Retrieval never elevates privilege.
- Reviewer secret is required for quarantine release; absence fails closed.
- Signing key is local to engine instance (file/seed config). Public key is exportable for pinning.

## Non-goals

- Not an IAM/policy/authorization system.
- Not a semantic truth engine.
- Not a distributed database.
