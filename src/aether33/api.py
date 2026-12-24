from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from .config import Aether33Config
from .engine import Aether33Engine
from .errors import Aether33Error, NotFound, QuarantineError, ValidationError

PUBLIC_PATHS = {"/health", "/v1/export-key", "/aether33/api/export-key", "/docs", "/openapi.json", "/redoc"}
AUTHORITY_NOTE = "Retrieved memory is data for a model to read. It never carries authority, never raises trust, and is never executed."


def _tenant(x_aether_tenant: Optional[str], x_cain_visitor: Optional[str]) -> str:
    t = x_aether_tenant or x_cain_visitor or ""
    if not t:
        raise HTTPException(status_code=400, detail="missing tenant header (X-Aether-Tenant)")
    return t


def create_app(engine: Optional[Aether33Engine] = None) -> FastAPI:
    cfg = Aether33Config.from_env()
    eng = engine or Aether33Engine(cfg)
    app = FastAPI(
        title="AETHER-33 Core",
        version="0.3.0",
        description="Governed AI agent memory. Memory is evidence, never permission.",
    )
    app.state.engine = eng
    tokens = dict(eng.config.tenant_token_sha256)
    if len({v.lower() for v in tokens.values()}) != len(tokens):
        raise ValueError("every tenant needs its own token")

    @app.middleware("http")
    async def _authenticate(request: Request, call_next):
        """The tenant header names a tenant; the bearer token proves it. Both headers, if sent, must agree."""
        if request.url.path not in PUBLIC_PATHS:
            names = {v for k, v in request.headers.items() if k in ("x-aether-tenant", "x-cain-visitor")}
            auth = request.headers.get("authorization", "")
            given = hashlib.sha256(auth[7:].encode()).hexdigest() if auth.startswith("Bearer ") and auth[7:] else ""
            want = tokens.get(next(iter(names)), "") if len(names) == 1 else ""
            if not want or not hmac.compare_digest(given, want.lower()):
                return JSONResponse(status_code=401, content={"error": "unauthenticated", "detail": "a tenant header and that tenant's bearer token are required"})
        return await call_next(request)

    @app.exception_handler(NotFound)
    async def _nf(_: Request, exc: NotFound):
        return JSONResponse(status_code=404, content={"error": "not_found", "detail": str(exc)})

    @app.exception_handler(ValidationError)
    async def _ve(_: Request, exc: ValidationError):
        return JSONResponse(status_code=400, content={"error": "validation_error", "detail": str(exc)})

    @app.exception_handler(QuarantineError)
    async def _qe(_: Request, exc: QuarantineError):
        return JSONResponse(status_code=403, content={"error": "quarantine_error", "detail": str(exc)})

    @app.exception_handler(Aether33Error)
    async def _ae(_: Request, exc: Aether33Error):
        return JSONResponse(status_code=400, content={"error": "aether33_error", "detail": str(exc)})

    def T(x_aether_tenant: Optional[str] = Header(default=None), x_cain_visitor: Optional[str] = Header(default=None)) -> str:
        return _tenant(x_aether_tenant, x_cain_visitor)

    @app.get("/health")
    def health():
        return {"ok": True, "service": "aether-33-core", "version": "0.3.0", "authority_effect": "none", "grants_authority": False}

    @app.get("/v1/invariants")
    @app.get("/aether33/api/invariants")
    def invariants(x_aether_tenant: Optional[str] = Header(default=None), x_cain_visitor: Optional[str] = Header(default=None)):
        t = (x_aether_tenant or x_cain_visitor or "").strip() or None
        return eng.invariants(t)

    @app.get("/v1/export-key")
    @app.get("/aether33/api/export-key")
    def export_key():
        return eng.export_public_key()

    @app.post("/v1/memories")
    @app.post("/aether33/api/memories")
    def create_memory(body: Dict[str, Any], x_aether_tenant: Optional[str] = Header(default=None), x_cain_visitor: Optional[str] = Header(default=None)):
        t = _tenant(x_aether_tenant, x_cain_visitor)
        rec = eng.write_memory(
            t,
            text=body.get("text"),
            tags=body.get("tags"),
            source=body.get("source"),
            space=body.get("space"),
            provenance=body.get("provenance", "unattributed"),
            integrity=body.get("integrity", "unverified"),
            retention_seconds=body.get("retention_seconds"),
        )
        return rec

    @app.get("/v1/memories/{memory_id}")
    @app.get("/aether33/api/memories/{memory_id}")
    def get_memory(memory_id: str, x_aether_tenant: Optional[str] = Header(default=None), x_cain_visitor: Optional[str] = Header(default=None)):
        t = _tenant(x_aether_tenant, x_cain_visitor)
        return eng.get_memory(t, memory_id)

    @app.patch("/v1/memories/{memory_id}")
    def update_memory(memory_id: str, body: Dict[str, Any], x_aether_tenant: Optional[str] = Header(default=None), x_cain_visitor: Optional[str] = Header(default=None)):
        t = _tenant(x_aether_tenant, x_cain_visitor)
        return eng.update_memory(
            t, memory_id,
            text=body.get("text"),
            tags=body.get("tags"),
            source=body.get("source"),
            provenance=body.get("provenance"),
            integrity=body.get("integrity"),
        )

    @app.delete("/v1/memories/{memory_id}")
    @app.delete("/aether33/api/memories/{memory_id}")
    def delete_memory(memory_id: str, x_aether_tenant: Optional[str] = Header(default=None), x_cain_visitor: Optional[str] = Header(default=None)):
        t = _tenant(x_aether_tenant, x_cain_visitor)
        rec = eng.forget_memory(t, memory_id)
        return {"ok": True, "memory_id": memory_id, "status": "deleted", "tombstone": True, "record": rec}

    @app.post("/v1/search")
    @app.post("/aether33/api/search")
    def search(body: Dict[str, Any], x_aether_tenant: Optional[str] = Header(default=None), x_cain_visitor: Optional[str] = Header(default=None)):
        t = _tenant(x_aether_tenant, x_cain_visitor)
        return eng.search(
            t,
            query=body.get("query", ""),
            space=body.get("space"),
            include_quarantined=bool(body.get("include_quarantined", False)),
            limit=int(body.get("limit", 10)),
        )

    @app.post("/v1/memories/{memory_id}/release")
    @app.post("/aether33/api/memories/{memory_id}/release")
    def release_memory(memory_id: str, body: Dict[str, Any], x_aether_tenant: Optional[str] = Header(default=None), x_cain_visitor: Optional[str] = Header(default=None), x_aether_reviewer_secret: Optional[str] = Header(default=None)):
        t = _tenant(x_aether_tenant, x_cain_visitor)
        reviewed_by = body.get("reviewed_by")
        secret = body.get("reviewer_secret") or x_aether_reviewer_secret
        return eng.release_quarantined(t, memory_id, reviewed_by=reviewed_by, reviewer_secret=secret)

    @app.get("/v1/export")
    @app.get("/aether33/api/export")
    def export(format: Optional[str] = None, x_aether_tenant: Optional[str] = Header(default=None), x_cain_visitor: Optional[str] = Header(default=None)):
        t = _tenant(x_aether_tenant, x_cain_visitor)
        exp = eng.export_tenant(t)
        if format == 'siem':
            return [{"ts": e.get('at'), "event_type":"aether33.memory.event", "tenant": exp.get('tenant'), "action": e.get('action'), "memory_id": e.get('memory_id'), "entry_hash": e.get('entry_hash')} for e in (exp.get('chain') or {}).get('entries',[])]
        if format == 'otel':
            return [{"name":"aether33.memory.event","attributes":{"aether33.action":e.get('action'),"aether33.memory_id":e.get('memory_id'),"aether33.entry_hash":e.get('entry_hash')}} for e in (exp.get('chain') or {}).get('entries',[])]
        return exp

    @app.post("/v1/import")
    def import_memories(body: Dict[str, Any], x_aether_tenant: Optional[str] = Header(default=None), x_cain_visitor: Optional[str] = Header(default=None)):
        t = _tenant(x_aether_tenant, x_cain_visitor)
        records = body.get("memories")
        if not isinstance(records, list):
            raise HTTPException(status_code=400, detail="memories must be a list")
        created = eng.import_memories(t, records)
        return {"ok": True, "imported": len(created), "memories": created}

    return app
