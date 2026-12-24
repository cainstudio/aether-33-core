# Changelog

## 0.3.0 - 2026-12-24

Security fixes for TI-02, TI-03 and HC-03 of the second Grokbot audit. Tested by CAIN only; nobody outside CAIN has checked them.

- The REST service requires a bearer token for each tenant (`AETHER33_TENANT_TOKENS_SHA256`). With none configured, every tenant request is refused. The tenant header alone used to be enough. **This breaks existing clients.**
- Tenant names are matched exactly; names with surrounding spaces or non-ASCII characters are refused.
- Export verification needs the expected chain head. Without it, `--allow-unpinned-head` is required and the result says freshness was NOT CHECKED, because an old signed export is otherwise indistinguishable from the newest one.

## 0.1.0 - 2026-12-19

Initial open-core release of AETHER-33 Core.

### Added
- Local SQLite-backed governed memory engine.
- Tenant-scoped memory CRUD, search (BM25), import.
- Prompt-injection quarantine on write with reviewer-secret release.
- Lexical contradiction detection (unresolved).
- Forgetting with tombstones (content erasure).
- Hash-chained event log per tenant.
- Ed25519-signed tenant exports (`cain42.aether33.export.v1`).
- Standalone offline verifier (no AETHER-33 imports).
- CLI (`aether33`).
- FastAPI REST API with compatibility routes.
- Dockerfile and docker-compose.
- Tests for engine, API, CLI, and verifier.
