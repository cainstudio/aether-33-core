from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from .config import Aether33Config
from .engine import Aether33Engine


def _engine(args: argparse.Namespace) -> Aether33Engine:
    cfg = Aether33Config(
        db_path=args.db,
        signing_key_path=args.signing_key_path,
        reviewer_secret=args.reviewer_secret or os.environ.get("AETHER33_REVIEWER_SECRET"),
    )
    return Aether33Engine(cfg)


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def cmd_init(args: argparse.Namespace) -> None:
    eng = _engine(args)
    _print({"ok": True, "db": args.db, "public_key": eng.export_public_key(), "invariants": eng.invariants()})


def cmd_write(args: argparse.Namespace) -> None:
    eng = _engine(args)
    rec = eng.write_memory(
        args.tenant,
        text=args.text,
        tags=args.tag or [],
        source=args.source,
        space=args.space,
        provenance=args.provenance,
        integrity=args.integrity,
    )
    _print(rec)


def cmd_get(args: argparse.Namespace) -> None:
    eng = _engine(args)
    _print(eng.get_memory(args.tenant, args.memory_id))


def cmd_search(args: argparse.Namespace) -> None:
    eng = _engine(args)
    _print(eng.search(args.tenant, query=args.query, space=args.space, include_quarantined=args.include_quarantined, limit=args.limit))


def cmd_forget(args: argparse.Namespace) -> None:
    eng = _engine(args)
    _print(eng.forget_memory(args.tenant, args.memory_id))


def cmd_release(args: argparse.Namespace) -> None:
    eng = _engine(args)
    _print(eng.release_quarantined(args.tenant, args.memory_id, reviewed_by=args.reviewed_by, reviewer_secret=args.reviewer_secret or os.environ.get("AETHER33_REVIEWER_SECRET")))


def cmd_export(args: argparse.Namespace) -> None:
    eng = _engine(args)
    obj = eng.export_tenant(args.tenant)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
        _print({"ok": True, "out": args.out, "memories": len(obj.get("memories", [])), "head": obj.get("chain", {}).get("head")})
    else:
        _print(obj)


def cmd_verify(args: argparse.Namespace) -> None:
    # delegate to standalone verifier logic
    from .verify import verify_export_file
    result = verify_export_file(args.export, pinned_pub=args.pinned_pub, expected_head=args.expected_head, allow_unpinned_head=args.allow_unpinned_head)
    _print(result)
    if not result["valid"]:
        sys.exit(1)


def cmd_serve(args: argparse.Namespace) -> None:
    try:
        import uvicorn
    except Exception as e:
        print("uvicorn is required for `serve`: pip install 'aether33[api]'", file=sys.stderr)
        raise SystemExit(2)
    from .api import create_app
    cfg = Aether33Config(
        db_path=args.db,
        signing_key_path=args.signing_key_path,
        reviewer_secret=args.reviewer_secret or os.environ.get("AETHER33_REVIEWER_SECRET"),
    )
    cfg.tenant_token_sha256 = Aether33Config.from_env().tenant_token_sha256
    if not cfg.tenant_token_sha256:
        print("no tenant tokens set (AETHER33_TENANT_TOKENS_SHA256): every tenant request will be refused", file=sys.stderr)
    eng = Aether33Engine(cfg)
    app = create_app(eng)
    uvicorn.run(app, host=args.host, port=args.port)


def cmd_import(args: argparse.Namespace) -> None:
    eng = _engine(args)
    data = json.load(open(args.file, "r", encoding="utf-8"))
    records = data["memories"] if isinstance(data, dict) and "memories" in data else data
    if not isinstance(records, list):
        raise SystemExit("import file must be a list or an object with 'memories'")
    created = eng.import_memories(args.tenant, records)
    _print({"ok": True, "imported": len(created), "memory_ids": [r["memory_id"] for r in created]})


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aether33", description="AETHER-33 governed memory engine")
    p.add_argument("--db", default=os.environ.get("AETHER33_DB_PATH", "aether33.db"))
    p.add_argument("--signing-key-path", default=os.environ.get("AETHER33_SIGNING_KEY_PATH"))
    p.add_argument("--reviewer-secret", default=os.environ.get("AETHER33_REVIEWER_SECRET"))
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="Initialize DB and signing key")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("write", help="Write a memory")
    s.add_argument("--tenant", required=True)
    s.add_argument("--text", required=True)
    s.add_argument("--tag", action="append")
    s.add_argument("--source")
    s.add_argument("--space")
    s.add_argument("--provenance", default="unattributed")
    s.add_argument("--integrity", default="unverified")
    s.set_defaults(func=cmd_write)

    s = sub.add_parser("get", help="Get a memory")
    s.add_argument("--tenant", required=True)
    s.add_argument("memory_id")
    s.set_defaults(func=cmd_get)

    s = sub.add_parser("search", help="Search memories")
    s.add_argument("--tenant", required=True)
    s.add_argument("--query", required=True)
    s.add_argument("--space")
    s.add_argument("--include-quarantined", action="store_true")
    s.add_argument("--limit", type=int, default=10)
    s.set_defaults(func=cmd_search)

    s = sub.add_parser("forget", help="Forget (tombstone) a memory")
    s.add_argument("--tenant", required=True)
    s.add_argument("memory_id")
    s.set_defaults(func=cmd_forget)

    s = sub.add_parser("release", help="Release a quarantined memory (requires reviewer secret)")
    s.add_argument("--tenant", required=True)
    s.add_argument("memory_id")
    s.add_argument("--reviewed-by", required=True)
    s.set_defaults(func=cmd_release)

    s = sub.add_parser("export", help="Export tenant memory")
    s.add_argument("--tenant", required=True)
    s.add_argument("--out")
    s.set_defaults(func=cmd_export)

    s = sub.add_parser("verify", help="Verify an export file")
    s.add_argument("export")
    s.add_argument("--pinned-pub", required=True)
    s.add_argument("--expected-head", help="chain head you recorded earlier; needed to rule out an older export")
    s.add_argument("--allow-unpinned-head", action="store_true", help="accept that freshness is not checked")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("import", help="Import memories from JSON")
    s.add_argument("--tenant", required=True)
    s.add_argument("file")
    s.set_defaults(func=cmd_import)

    s = sub.add_parser("serve", help="Run REST API server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8333)
    s.set_defaults(func=cmd_serve)

    return p


def main(argv: list[str] | None = None) -> None:
    p = build_parser()
    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
