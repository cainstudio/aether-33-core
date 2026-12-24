from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, Optional


@dataclass
class Aether33Config:
    """Configuration for an AETHER-33 engine instance.

    All settings have safe local defaults. No proprietary credentials are required.
    """

    db_path: str = "aether33.db"
    # Ed25519 private key seed (32 bytes hex) for signing exports. If None, a new
    # key is generated and stored alongside the DB on first use.
    signing_key_seed_hex: Optional[str] = None
    signing_key_path: Optional[str] = None  # path to store/load seed (0600)
    # Reviewer secret required to release quarantined memories. If None, release
    # is disabled until configured (fail closed).
    reviewer_secret: Optional[str] = None
    # tenant name -> SHA-256 hex of that tenant's bearer token. The REST API refuses every tenant that is not listed.
    tenant_token_sha256: Dict[str, str] = field(default_factory=dict)
    # BM25 parameters
    bm25_k1: float = 1.5
    bm25_b: float = 0.75
    # Default space name
    default_space: str = "default"
    # Max text size (bytes, UTF-8)
    max_text_bytes: int = 64 * 1024
    # Max tags per memory
    max_tags: int = 32
    # Retention in seconds; None means no automatic expiry
    default_retention_seconds: Optional[int] = None

    @classmethod
    def from_env(cls) -> "Aether33Config":
        return cls(
            db_path=os.environ.get("AETHER33_DB_PATH", "aether33.db"),
            signing_key_seed_hex=os.environ.get("AETHER33_SIGNING_KEY_SEED_HEX"),
            signing_key_path=os.environ.get("AETHER33_SIGNING_KEY_PATH"),
            reviewer_secret=os.environ.get("AETHER33_REVIEWER_SECRET"),
            tenant_token_sha256=json.loads(os.environ.get("AETHER33_TENANT_TOKENS_SHA256", "{}")),
            default_space=os.environ.get("AETHER33_DEFAULT_SPACE", "default"),
            max_text_bytes=int(os.environ.get("AETHER33_MAX_TEXT_BYTES", str(64 * 1024))),
        )
