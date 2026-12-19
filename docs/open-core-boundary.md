# Open-Core Boundary

## Open source (this repo, Apache-2.0)

- AETHER-33 engine (local SQLite)
- BM25 retrieval, quarantine, contradiction detection
- Hash chain + Ed25519 export signing
- Standalone offline verifier
- CLI, Python SDK, local FastAPI API
- Docker/dev deployment
- Tests and documentation

This core is useful on its own without CAIN credentials or proprietary services.

## Not included (proprietary / commercial / separate)

- CAIN-hosted preview/production infrastructure
- MCPGate, ClawX, CAIN Studio platform integrations
- Managed multi-tenant cloud hosting
- Enterprise admin UI, SSO/SCIM, KMS/HSM integrations
- Managed backups, fleet operations, SLAs, premium support
- Internal CAIN trust fabric / superorganism systems

## Boundary rule

No open-core feature should require proprietary CAIN infrastructure. Commercial extensions must be additive and separately packaged/licensed.
