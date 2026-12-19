from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any, Dict, Optional

GENESIS = "0" * 64


def canon(obj: Any) -> bytes:
    """Canonical JSON encoding used for signing and payload hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def payload_sha256(payload: Dict[str, Any]) -> str:
    return sha256_hex(canon(payload))


def entry_hash(prev: str, payload_sha: str, owner: str, memory_id: str, action: str, at: float) -> str:
    # Format matches the public AETHER-33 export verifier: %.6f
    return hashlib.sha256(
        "|".join((prev, payload_sha, owner, memory_id, action, "%.6f" % float(at))).encode("utf-8")
    ).hexdigest()


def kid_for_public_key(pub_bytes: bytes) -> str:
    return "SHA256:" + sha256_hex(pub_bytes)


@dataclass
class SigningKey:
    seed: bytes  # 32 bytes
    public_key_b64: str
    kid: str

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls.from_seed(os.urandom(32))

    @classmethod
    def from_seed(cls, seed: bytes) -> "SigningKey":
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        pub = _public_key_raw(seed)
        pub_b64 = base64.b64encode(pub).decode("ascii")
        return cls(seed=seed, public_key_b64=pub_b64, kid=kid_for_public_key(pub))

    @classmethod
    def from_seed_hex(cls, hex_seed: str) -> "SigningKey":
        return cls.from_seed(bytes.fromhex(hex_seed))

    def sign(self, body: Dict[str, Any]) -> str:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv = Ed25519PrivateKey.from_private_bytes(self.seed)
        sig = priv.sign(canon(body))
        return base64.b64encode(sig).decode("ascii")

    def export_public(self) -> Dict[str, str]:
        return {"public_key_b64": self.public_key_b64, "kid": self.kid, "algorithm": "Ed25519"}


def _public_key_raw(seed: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key()
    from cryptography.hazmat.primitives import serialization

    return pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def verify_signature(body: Dict[str, Any], signature_b64: str, public_key_b64: str) -> None:
    """Raise ValueError if signature does not verify."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
    pub.verify(base64.b64decode(signature_b64), canon(body))
