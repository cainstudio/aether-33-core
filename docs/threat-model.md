# AETHER-33 Core Threat Model

## Assets

- Tenant memory records and metadata
- Quarantined malicious content
- Hash-chain integrity
- Signing key (private) and public verification key
- Export files
- Reviewer secret

## Trust assumptions

- Host filesystem and Python runtime are trusted unless compromised.
- Caller identity/tenant authentication is enforced by the integrating application or deployment layer (local header/parameter is not strong auth by itself).
- Ed25519/cryptography primitives are correct.
- SQLite provides local transactional durability as configured.

## Threats and mitigations

| Threat | Mitigation | Residual risk |
|---|---|---|
| Cross-tenant read/write/delete/export | Tenant-scoped queries and tenant+memory_id primary key; 404 on wrong tenant | Upstream auth may map wrong tenant |
| Prompt injection stored as memory | Pattern-based quarantine on write; hidden from default search; text withheld; reviewer-secret release | Paraphrase/obfuscation bypass |
| Memory treated as authority | Explicit `grants_authority=false`, `executable=false`, `authority_effect=none` in records/search/export | Downstream agent may ignore contract |
| Contradictory poisoning | Contradiction flagged unresolved; both records retained | No semantic truth resolution |
| Export tampering | Ed25519 signature + hash chain + standalone verifier | Wrong key pinning / key compromise |
| Chain truncation/reorder | prev_hash linkage and head check; expected_head option | If verifier not used, tamper unnoticed |
| Unauthorized quarantine release | Reviewer secret required; fail closed when unset | Weak secret management |
| Malformed input | Input validation (size, types, tags) | More fuzzing needed |
| Replay of old export | the verifier refuses unless expected_head is given or the caller accepts `NOT CHECKED` | Consumer must track heads |
| Key rotation mistakes | New key can be configured; exports include kid/pubkey | No built-in KMS/rotation workflow |
| Data remanence outside engine | Forget erases engine content | Backups/logs/external copies not controlled |

## Security tests included

- Cross-tenant search/get/update/delete/export isolation.
- Injection quarantine, hidden recall, withheld text, release authorization.
- Contradiction unresolved behavior.
- Export signature verification, tamper detection, tombstone-content detection.
- Standalone verifier CLI checks.

## Not covered (honest)

- Formal verification, third-party audit.
- Semantic injection detection.
- Encryption at rest / KMS.
- Distributed consensus / multi-node replication.
- Full fuzz/security campaign.
