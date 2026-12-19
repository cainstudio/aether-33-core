# Changelog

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
