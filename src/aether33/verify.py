from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, List, Optional

SCHEMA = "cain42.aether33.export.v1"
GENESIS = "0" * 64


def canon(o: Any) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(prev: str, payload_sha: str, owner: str, memory_id: str, action: str, at: float) -> str:
    return hashlib.sha256("|".join((prev, payload_sha, owner, memory_id, action, "%.6f" % float(at))).encode("utf-8")).hexdigest()


def verify_export(d: Dict[str, Any], *, pinned_pub: str, expected_head: Optional[str] = None, allow_unpinned_head: bool = False) -> Dict[str, Any]:
    """A signature cannot show that an export is the newest one. Pass the head you recorded, or say plainly that you accept
    not knowing (allow_unpinned_head=True); the result then reports freshness NOT CHECKED."""
    problems: List[str] = []
    if not isinstance(d, dict) or d.get("schema") != SCHEMA:
        return {"valid": False, "problems": ["not an AETHER-33 export (schema %r)" % (d.get("schema") if isinstance(d, dict) else None)]}

    body = {k: v for k, v in d.items() if k not in ("signature_b64", "public_key_b64")}
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        Ed25519PublicKey.from_public_bytes(base64.b64decode(pinned_pub)).verify(
            base64.b64decode(d["signature_b64"]), canon(body)
        )
    except Exception:
        problems.append("signature does not verify against the key you pinned")

    owner = d.get("tenant")
    chain = d.get("chain") or {}
    prev = GENESIS
    written = set()
    for i, e in enumerate(chain.get("entries") or []):
        if e.get("prev_hash") != prev:
            problems.append("chain entry %d does not link to the previous entry" % (i + 1))
        try:
            h = entry_hash(prev, e["payload_sha256"], owner, e["memory_id"], e["action"], float(e["at"]))
        except (KeyError, TypeError, ValueError):
            problems.append("chain entry %d is malformed" % (i + 1))
            break
        if h != e.get("entry_hash"):
            problems.append("chain entry %d does not match its hash (edited)" % (i + 1))
        if e.get("action") in ("write",):
            written.add(e.get("memory_id"))
        prev = e.get("entry_hash", prev)
    if chain.get("head") != prev:
        problems.append("the export's head is not the last chain entry")
    if not expected_head and not allow_unpinned_head:
        problems.append("no expected head given: an older signed export cannot be ruled out")
    if expected_head and prev != expected_head:
        problems.append("chain head differs from the head you recorded (entries removed or replaced)")

    for m in d.get("memories") or []:
        mid = m.get("memory_id")
        if mid not in written:
            problems.append("memory %s is not written anywhere in the chain" % mid)
        if m.get("grants_authority") is not False or m.get("executable") is not False:
            problems.append("memory %s claims authority" % mid)
        if m.get("authority_effect") not in (None, "none"):
            problems.append("memory %s has non-none authority_effect" % mid)
        if m.get("status") == "deleted":
            if m.get("text") or m.get("tags") or m.get("source") or m.get("text_sha256"):
                problems.append("forgotten memory %s still carries content" % mid)
        if m.get("status") == "quarantined":
            # quarantined content must not be exposed in export
            if m.get("text") is not None:
                problems.append("quarantined memory %s exposes text in export" % mid)

    # top-level authority markers
    if d.get("grants_authority") is not False or d.get("authority_effect") != "none":
        problems.append("export claims authority")

    return {
        "valid": len(problems) == 0,
        "problems": problems,
        "freshness": "MATCHES EXPECTED HEAD" if expected_head and prev == expected_head else "NOT CHECKED" if not expected_head else "FAILED",
        "memories": len(d.get("memories") or []),
        "chain_entries": len((d.get("chain") or {}).get("entries") or []),
        "head": (d.get("chain") or {}).get("head"),
        "tenant": d.get("tenant"),
    }


def verify_export_file(path: str, *, pinned_pub: str, expected_head: Optional[str] = None, allow_unpinned_head: bool = False) -> Dict[str, Any]:
    d = json.load(open(path, "r", encoding="utf-8"))
    return verify_export(d, pinned_pub=pinned_pub, expected_head=expected_head, allow_unpinned_head=allow_unpinned_head)
