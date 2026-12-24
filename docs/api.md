# API Reference (local core)

Base URL (default): `http://127.0.0.1:8333`

## Headers

- `X-Aether-Tenant: <tenant-id>` and `Authorization: Bearer <token of that tenant>` (both required for tenant operations)
- `X-CAIN-Visitor: <tenant-id>` (compat alias)
- `X-Aether-Reviewer-Secret: <secret>` (optional alternative for release)

## Endpoints

### `GET /health`
Returns service health and authority boundary.

### `POST /v1/memories`
Create memory.

Body:
```json
{"text":"...", "tags":["a"], "source":"...", "space":"default", "provenance":"user", "integrity":"unverified", "retention_seconds":3600}
```

Response includes memory record with `status` (`active` or `quarantined`) and authority flags.

### `GET /v1/memories/{memory_id}`
Returns memory record (quarantined text withheld).

### `PATCH /v1/memories/{memory_id}`
Updates active memory. Updating to injection-like content quarantines.

### `DELETE /v1/memories/{memory_id}`
Forgets memory: erases content, keeps tombstone.

### `POST /v1/search`
```json
{"query":"deploy key", "space":"default", "include_quarantined":false, "limit":10}
```
Returns deterministic BM25 hits. Every response/hit is non-authoritative.

### `POST /v1/memories/{memory_id}/release`
```json
{"reviewed_by":"alice", "reviewer_secret":"..."}
```
Requires configured reviewer secret. Fails closed.

### `GET /v1/export`
Returns signed tenant export (`cain42.aether33.export.v1`).

### `GET /v1/export-key`
Returns Ed25519 public key and kid.

### `GET /v1/invariants`
Returns engine invariants.

### `POST /v1/import`
```json
{"memories":[{"text":"..."}, ...]}
```
Imports as new records (quarantine screening applies).

## Compatibility

The same API is also available under `/aether33/api/...` to match the public probe shape.
