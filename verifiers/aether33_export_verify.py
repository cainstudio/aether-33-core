#!/usr/bin/env python3
"""Standalone offline verifier for AETHER-33 tenant exports.

This verifier intentionally imports NOTHING from the AETHER-33 implementation.
It checks an export file using only the Python standard library plus
`cryptography` (for Ed25519 signature verification).

Usage:
  python3 verifiers/aether33_export_verify.py export.json --pinned-pub <BASE64_ED25519_PUBKEY>
  python3 verifiers/aether33_export_verify.py export.json --pinned-pub <KEY> --expected-head <HEX>

Exit code 0 means all checks passed. Non-zero means the export is NOT VALID.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys

SCHEMA = "cain42.aether33.export.v1"
GENESIS = "0" * 64


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(prev, payload_sha, owner, memory_id, action, at):
    return hashlib.sha256("|".join((prev, payload_sha, owner, memory_id, action, "%.6f" % float(at))).encode("utf-8")).hexdigest()


def verify(d, pinned_b64, expected_head=None, allow_unpinned_head=False):
    problems = []
    if not isinstance(d, dict) or d.get("schema") != SCHEMA:
        return ["not an AETHER-33 export (schema %r)" % (d.get("schema") if isinstance(d, dict) else None)]

    body = {k: v for k, v in d.items() if k not in ("signature_b64", "public_key_b64")}
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        Ed25519PublicKey.from_public_bytes(base64.b64decode(pinned_b64)).verify(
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
        if e.get("action") == "write":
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
        if m.get("status") == "quarantined" and m.get("text") is not None:
            problems.append("quarantined memory %s exposes text in export" % mid)

    if d.get("grants_authority") is not False or d.get("authority_effect") != "none":
        problems.append("export claims authority")
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("export")
    ap.add_argument("--pinned-pub", required=True, help="Ed25519 public key (base64), fetched/pinned by you")
    ap.add_argument("--expected-head", help="chain head you recorded earlier")
    ap.add_argument("--allow-unpinned-head", action="store_true", help="accept that freshness is not checked")
    args = ap.parse_args()
    d = json.load(open(args.export, "r", encoding="utf-8"))
    problems = verify(d, args.pinned_pub, args.expected_head, args.allow_unpinned_head)
    if problems:
        for p in problems:
            print("BROKEN  " + p)
        print("RESULT: NOT VALID")
        sys.exit(1)
    n = len(d.get("memories") or [])
    print("VALID   %d chain entries from genesis, head %s..." % (len((d.get("chain") or {}).get("entries") or []), ((d.get("chain") or {}).get("head", "")[:16])))
    print("VALID   %d memories, all written in the chain, none claims authority, forgotten ones are empty" % n)
    print("VALID   signed by the key you pinned, exported %s" % d.get("exported_at"))
    print("FRESHNESS: %s" % ("matches the head you recorded" if args.expected_head else "NOT CHECKED, this may be an older export"))
    print("RESULT: this is the tenant's memory exactly as exported")


if __name__ == "__main__":
    main()
