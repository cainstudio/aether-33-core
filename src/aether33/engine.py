from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .bm25 import BM25Index
from .config import Aether33Config
from .contradiction import detect_contradictions
from .crypto import GENESIS, SigningKey, entry_hash, payload_sha256, verify_signature
from .errors import NotFound, QuarantineError, TenantAccessDenied, ValidationError
from .quarantine import scan_text

SCHEMA_EXPORT = "cain42.aether33.export.v1"


def _now() -> float:
    return time.time()


def _new_id() -> str:
    return "mem_" + uuid.uuid4().hex[:16]


def _canon_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_text(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Aether33Engine:
    """Local governed memory engine.

    - SQLite persistent storage
    - Per-tenant isolation
    - Prompt-injection quarantine
    - Contradiction flagging (lexical negation, unresolved)
    - Hash-chained events and Ed25519 signed exports
    - Forgetting with tombstones (content erased)

    Memory is evidence, never permission. No record grants authority.
    """

    def __init__(self, config: Optional[Aether33Config] = None):
        self.config = config or Aether33Config()
        self._lock = threading.RLock()
        self._bm25 = BM25Index(k1=self.config.bm25_k1, b=self.config.bm25_b)
        os.makedirs(os.path.dirname(self.config.db_path) or ".", exist_ok=True)
        self._conn = sqlite3.connect(self.config.db_path, check_same_thread=False, isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._init_db()
        self._signing_key = self._load_or_create_signing_key()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _tx(self):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def _init_db(self) -> None:
        # executescript() issues implicit COMMITs; do not wrap in manual tx.
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS memories (
                tenant TEXT NOT NULL,
                memory_id TEXT NOT NULL,
                space TEXT NOT NULL,
                text TEXT,
                tags_json TEXT NOT NULL,
                source TEXT,
                text_sha256 TEXT,
                status TEXT NOT NULL,
                quarantine_reason TEXT,
                provenance TEXT NOT NULL,
                integrity TEXT NOT NULL,
                contradiction_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                expires_at REAL,
                deleted_at REAL,
                version INTEGER NOT NULL,
                PRIMARY KEY (tenant, memory_id)
            );
            CREATE INDEX IF NOT EXISTS idx_memories_tenant_space_status
                ON memories(tenant, space, status);
            CREATE TABLE IF NOT EXISTS chain (
                tenant TEXT NOT NULL,
                seq INTEGER NOT NULL,
                memory_id TEXT NOT NULL,
                action TEXT NOT NULL,
                at REAL NOT NULL,
                payload_sha256 TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                PRIMARY KEY (tenant, seq)
            );
            CREATE INDEX IF NOT EXISTS idx_chain_tenant ON chain(tenant, seq);
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )

    # ---- signing key ----

    def _load_or_create_signing_key(self) -> SigningKey:
        cfg = self.config
        if cfg.signing_key_seed_hex:
            return SigningKey.from_seed_hex(cfg.signing_key_seed_hex)
        path = cfg.signing_key_path
        if not path:
            # store next to db
            path = self.config.db_path + ".signing_key"
            self.config.signing_key_path = path
        if os.path.exists(path):
            seed = bytes.fromhex(open(path, "r", encoding="utf-8").read().strip())
            return SigningKey.from_seed(seed)
        key = SigningKey.generate()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(key.seed.hex())
        return key

    @property
    def signing_key(self) -> SigningKey:
        return self._signing_key

    # ---- validation ----

    def _validate_tenant(self, tenant: str) -> str:
        if not isinstance(tenant, str) or not tenant.strip():
            raise ValidationError("tenant is required")
        if len(tenant) > 128:
            raise ValidationError("tenant too long")
        if not all((c.isascii() and c.isalnum()) or c in "-_." for c in tenant):  # exact: no trimming, no look-alikes
            raise ValidationError("tenant contains unsupported characters")
        return tenant

    def _validate_space(self, space: Optional[str]) -> str:
        space = (space or self.config.default_space).strip()
        if not space:
            raise ValidationError("space is required")
        if len(space) > 64 or not all(c.isalnum() or c in "-_." for c in space):
            raise ValidationError("invalid space")
        return space

    def _validate_text(self, text: Any) -> str:
        if not isinstance(text, str) or not text.strip():
            raise ValidationError("text is required")
        if len(text.encode("utf-8")) > self.config.max_text_bytes:
            raise ValidationError("text exceeds max_text_bytes")
        return text

    def _validate_tags(self, tags: Any) -> List[str]:
        if tags is None:
            return []
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            raise ValidationError("tags must be a list of strings")
        if len(tags) > self.config.max_tags:
            raise ValidationError("too many tags")
        out = []
        for t in tags:
            t = t.strip()
            if not t:
                continue
            if len(t) > 64:
                raise ValidationError("tag too long")
            out.append(t)
        return out

    # ---- chain ----

    def _chain_head(self, conn: sqlite3.Connection, tenant: str) -> str:
        row = conn.execute(
            "SELECT entry_hash FROM chain WHERE tenant=? ORDER BY seq DESC LIMIT 1", (tenant,)
        ).fetchone()
        return row[0] if row else GENESIS

    def _next_seq(self, conn: sqlite3.Connection, tenant: str) -> int:
        row = conn.execute("SELECT MAX(seq) FROM chain WHERE tenant=?", (tenant,)).fetchone()
        return (int(row[0]) + 1) if row and row[0] is not None else 1

    def _append_chain(self, conn: sqlite3.Connection, tenant: str, memory_id: str, action: str,
                      at: float, payload: Dict[str, Any]) -> Dict[str, Any]:
        prev = self._chain_head(conn, tenant)
        psha = payload_sha256(payload)
        seq = self._next_seq(conn, tenant)
        eh = entry_hash(prev, psha, tenant, memory_id, action, at)
        conn.execute(
            """INSERT INTO chain(tenant,seq,memory_id,action,at,payload_sha256,prev_hash,entry_hash)
               VALUES(?,?,?,?,?,?,?,?)""",
            (tenant, seq, memory_id, action, at, psha, prev, eh),
        )
        return {
            "seq": seq,
            "memory_id": memory_id,
            "action": action,
            "at": at,
            "payload_sha256": psha,
            "prev_hash": prev,
            "entry_hash": eh,
        }

    # ---- core operations ----

    def write_memory(self, tenant: str, *, text: str, tags: Optional[List[str]] = None,
                     source: Optional[str] = None, space: Optional[str] = None,
                     provenance: str = "unattributed", integrity: str = "unverified",
                     retention_seconds: Optional[int] = None) -> Dict[str, Any]:
        tenant = self._validate_tenant(tenant)
        space = self._validate_space(space)
        text = self._validate_text(text)
        tags = self._validate_tags(tags)
        if source is not None:
            if not isinstance(source, str) or len(source) > 512:
                raise ValidationError("invalid source")
        if provenance not in ("unattributed", "user", "agent", "system", "imported"):
            # allow custom but bounded
            if not isinstance(provenance, str) or len(provenance) > 64:
                raise ValidationError("invalid provenance")
        if integrity not in ("unverified", "verified", "signed", "unknown"):
            if not isinstance(integrity, str) or len(integrity) > 64:
                raise ValidationError("invalid integrity")

        now = _now()
        mem_id = _new_id()
        text_hash = _sha256_text(text)
        expires_at = None
        ret = retention_seconds if retention_seconds is not None else self.config.default_retention_seconds
        if ret is not None:
            if not isinstance(ret, int) or ret <= 0:
                raise ValidationError("retention_seconds must be positive int")
            expires_at = now + ret

        finding = scan_text(text)
        status = "quarantined" if finding else "active"
        quarantine_reason = finding.reason if finding else None

        with self._tx() as conn:
            contradictions: List[Dict[str, Any]] = []
            if status == "active":
                # detect contradictions against other active memories in same tenant/space
                rows = conn.execute(
                    "SELECT memory_id, text FROM memories WHERE tenant=? AND space=? AND status='active'",
                    (tenant, space),
                ).fetchall()
                contradictions = detect_contradictions(text, [(r[0], r[1] or "") for r in rows])

            conn.execute(
                """INSERT INTO memories(tenant,memory_id,space,text,tags_json,source,text_sha256,status,
                   quarantine_reason,provenance,integrity,contradiction_json,created_at,updated_at,expires_at,deleted_at,version)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (tenant, mem_id, space, text, _canon_json(tags), source, text_hash, status,
                 quarantine_reason, provenance, integrity, _canon_json(contradictions),
                 now, now, expires_at, None, 1),
            )
            payload = {
                "memory_id": mem_id, "action": "write", "space": space,
                "text_sha256": text_hash, "status": status,
                "quarantine_reason": quarantine_reason,
                "version": 1,
            }
            self._append_chain(conn, tenant, mem_id, "write", now, payload)

        return self.get_memory(tenant, mem_id, include_quarantined=True, _internal=True)

    def get_memory(self, tenant: str, memory_id: str, *, include_quarantined: bool = False,
                   _internal: bool = False) -> Dict[str, Any]:
        tenant = self._validate_tenant(tenant)
        row = self._conn.execute(
            "SELECT * FROM memories WHERE tenant=? AND memory_id=?", (tenant, memory_id)
        ).fetchone()
        if not row:
            raise NotFound("memory not found")
        rec = self._row_to_record(row)
        if _internal:
            return rec
        return self._public_record(rec)

    def list_memories(self, tenant: str, *, space: Optional[str] = None,
                      include_quarantined: bool = False, include_deleted: bool = False,
                      limit: int = 100) -> List[Dict[str, Any]]:
        tenant = self._validate_tenant(tenant)
        space = self._validate_space(space) if space else None
        q = "SELECT * FROM memories WHERE tenant=?"
        args: List[Any] = [tenant]
        if space:
            q += " AND space=?"
            args.append(space)
        if not include_deleted:
            q += " AND status != 'deleted'"
        if not include_quarantined:
            q += " AND status != 'quarantined'"
        q += " ORDER BY created_at DESC, memory_id DESC LIMIT ?"
        args.append(max(1, min(int(limit), 1000)))
        rows = self._conn.execute(q, args).fetchall()
        return [self._public_record(self._row_to_record(r)) for r in rows]

    def search(self, tenant: str, *, query: str, space: Optional[str] = None,
               include_quarantined: bool = False, limit: int = 10) -> Dict[str, Any]:
        tenant = self._validate_tenant(tenant)
        space = self._validate_space(space)
        if not isinstance(query, str) or not query.strip():
            raise ValidationError("query is required")
        limit = max(1, min(int(limit), 100))

        # only active, non-deleted, non-expired memories are searchable
        now = _now()
        rows = self._conn.execute(
            """SELECT memory_id, text, tags_json, source, text_sha256, status, quarantine_reason,
                      provenance, integrity, contradiction_json, created_at, updated_at, expires_at, deleted_at, version, space
               FROM memories WHERE tenant=? AND space=? AND status IN ('active','quarantined')""",
            (tenant, space),
        ).fetchall()
        docs: List[Tuple[str, str]] = []
        row_by_id: Dict[str, Any] = {}
        for r in rows:
            (memory_id, text, tags_json, source, text_sha256, status, quarantine_reason,
             provenance, integrity, contradiction_json, created_at, updated_at, expires_at, deleted_at, version, mspace) = r
            if expires_at is not None and expires_at <= now:
                continue
            if status == "quarantined" and not include_quarantined:
                continue
            row_by_id[memory_id] = r
            docs.append((memory_id, text or ""))

        scored = self._bm25.score(query, docs)[:limit]
        hits = []
        for s in scored:
            r = row_by_id[s["memory_id"]]
            (memory_id, text, tags_json, source, text_sha256, status, quarantine_reason,
             provenance, integrity, contradiction_json, created_at, updated_at, expires_at, deleted_at, version, mspace) = r
            hit = {
                "memory_id": memory_id,
                "space": mspace,
                "text": text if status != "quarantined" else None,
                "tags": json.loads(tags_json),
                "source": source,
                "text_sha256": text_sha256,
                "status": status,
                "quarantine_reason": quarantine_reason,
                "provenance": provenance,
                "integrity": integrity,
                "contradiction": json.loads(contradiction_json),
                "created_at": created_at,
                "expires_at": expires_at,
                "deleted_at": deleted_at,
                "authority_effect": "none",
                "grants_authority": False,
                "executable": False,
                "score": s["score"],
                "matched_terms": s["matched_terms"],
            }
            if status == "quarantined":
                hit["withheld"] = "quarantined: the text is shown only to the reviewer"
            hits.append(hit)

        from .bm25 import tokenize
        return {
            "query_terms": tokenize(query),
            "space": space,
            "searched": len(docs),
            "ranking": f"Okapi BM25 (k1={self._bm25.k1}, b={self._bm25.b})",
            "hits": hits,
            "grants_authority": False,
            "authority_effect": "none",
            "note": "Retrieved memory is data for a model to read. It never carries authority, never raises trust, and is never executed.",
        }

    def update_memory(self, tenant: str, memory_id: str, *, text: Optional[str] = None,
                      tags: Optional[List[str]] = None, source: Optional[str] = None,
                      provenance: Optional[str] = None, integrity: Optional[str] = None) -> Dict[str, Any]:
        tenant = self._validate_tenant(tenant)
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM memories WHERE tenant=? AND memory_id=?", (tenant, memory_id)
            ).fetchone()
            if not row:
                raise NotFound("memory not found")
            rec = self._row_to_record(row)
            if rec["status"] == "deleted":
                raise ValidationError("cannot update a deleted memory")
            if rec["status"] == "quarantined":
                raise QuarantineError("cannot update a quarantined memory; review it first")

            new_text = self._validate_text(text) if text is not None else rec["text"]
            new_tags = self._validate_tags(tags) if tags is not None else rec["tags"]
            new_source = source if source is not None else rec["source"]
            if new_source is not None and (not isinstance(new_source, str) or len(new_source) > 512):
                raise ValidationError("invalid source")
            new_provenance = provenance or rec["provenance"]
            new_integrity = integrity or rec["integrity"]

            finding = scan_text(new_text)
            if finding:
                # Updating to injected content quarantines the record
                status = "quarantined"
                quarantine_reason = finding.reason
            else:
                status = "active"
                quarantine_reason = None

            now = _now()
            text_hash = _sha256_text(new_text)
            version = int(rec["version"]) + 1

            contradictions = rec["contradiction"]
            if status == "active" and text is not None:
                rows = conn.execute(
                    "SELECT memory_id, text FROM memories WHERE tenant=? AND space=? AND status='active' AND memory_id!=?",
                    (tenant, rec["space"], memory_id),
                ).fetchall()
                contradictions = detect_contradictions(new_text, [(r[0], r[1] or "") for r in rows])

            conn.execute(
                """UPDATE memories SET text=?, tags_json=?, source=?, text_sha256=?, status=?,
                   quarantine_reason=?, provenance=?, integrity=?, contradiction_json=?, updated_at=?, version=?
                   WHERE tenant=? AND memory_id=?""",
                (new_text, _canon_json(new_tags), new_source, text_hash, status,
                 quarantine_reason, new_provenance, new_integrity, _canon_json(contradictions),
                 now, version, tenant, memory_id),
            )
            payload = {
                "memory_id": memory_id, "action": "update", "space": rec["space"],
                "text_sha256": text_hash, "status": status,
                "quarantine_reason": quarantine_reason,
                "version": version,
            }
            self._append_chain(conn, tenant, memory_id, "update", now, payload)
        return self.get_memory(tenant, memory_id, include_quarantined=True, _internal=True)

    def forget_memory(self, tenant: str, memory_id: str) -> Dict[str, Any]:
        """Forget a memory: erase content, keep tombstone, record chain event."""
        tenant = self._validate_tenant(tenant)
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM memories WHERE tenant=? AND memory_id=?", (tenant, memory_id)
            ).fetchone()
            if not row:
                raise NotFound("memory not found")
            rec = self._row_to_record(row)
            if rec["status"] == "deleted":
                return self._public_record(rec)
            now = _now()
            conn.execute(
                """UPDATE memories SET text=NULL, tags_json='[]', source=NULL, text_sha256=NULL,
                   status='deleted', quarantine_reason=NULL, contradiction_json='[]',
                   updated_at=?, deleted_at=?, version=version+1
                   WHERE tenant=? AND memory_id=?""",
                (now, now, tenant, memory_id),
            )
            payload = {
                "memory_id": memory_id, "action": "forget", "space": rec["space"],
                "text_sha256": None, "status": "deleted", "version": int(rec["version"]) + 1,
            }
            self._append_chain(conn, tenant, memory_id, "forget", now, payload)
        return self.get_memory(tenant, memory_id, _internal=True)

    def release_quarantined(self, tenant: str, memory_id: str, *, reviewed_by: str,
                            reviewer_secret: Optional[str]) -> Dict[str, Any]:
        tenant = self._validate_tenant(tenant)
        if not isinstance(reviewed_by, str) or not reviewed_by.strip():
            raise ValidationError("reviewed_by is required")
        reviewed_by = reviewed_by.strip()[:128]
        expected = self.config.reviewer_secret
        if not expected:
            # fail closed
            raise QuarantineError("quarantine release is not configured (reviewer secret not set)")
        if not isinstance(reviewer_secret, str) or reviewer_secret != expected:
            raise QuarantineError("reviewer secret is invalid")

        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM memories WHERE tenant=? AND memory_id=?", (tenant, memory_id)
            ).fetchone()
            if not row:
                raise NotFound("memory not found")
            rec = self._row_to_record(row)
            if rec["status"] != "quarantined":
                raise QuarantineError("memory is not quarantined")
            now = _now()
            conn.execute(
                """UPDATE memories SET status='active', quarantine_reason=NULL, updated_at=?, version=version+1,
                   provenance=?
                   WHERE tenant=? AND memory_id=?""",
                (now, rec["provenance"], tenant, memory_id),
            )
            # Re-scan on release? No - release is an explicit human decision. But record it.
            payload = {
                "memory_id": memory_id, "action": "release", "space": rec["space"],
                "text_sha256": rec["text_sha256"], "status": "active",
                "reviewed_by": reviewed_by, "version": int(rec["version"]) + 1,
            }
            self._append_chain(conn, tenant, memory_id, "release", now, payload)
        return self.get_memory(tenant, memory_id, _internal=True)

    def get_memory_for_review(self, tenant: str, memory_id: str, *, reviewer_secret: Optional[str]) -> Dict[str, Any]:
        """Return a quarantined memory including text, only with valid reviewer secret."""
        tenant = self._validate_tenant(tenant)
        expected = self.config.reviewer_secret
        if not expected or not isinstance(reviewer_secret, str) or reviewer_secret != expected:
            raise QuarantineError("reviewer secret is invalid")
        row = self._conn.execute(
            "SELECT * FROM memories WHERE tenant=? AND memory_id=?", (tenant, memory_id)
        ).fetchone()
        if not row:
            raise NotFound("memory not found")
        rec = self._row_to_record(row)
        return rec

    # ---- export / verification ----

    def export_tenant(self, tenant: str) -> Dict[str, Any]:
        tenant = self._validate_tenant(tenant)
        rows = self._conn.execute(
            "SELECT * FROM memories WHERE tenant=? ORDER BY created_at ASC, memory_id ASC", (tenant,)
        ).fetchall()
        memories = [self._export_memory_record(self._row_to_record(r)) for r in rows]
        chain_rows = self._conn.execute(
            "SELECT seq,memory_id,action,at,payload_sha256,prev_hash,entry_hash FROM chain WHERE tenant=? ORDER BY seq ASC",
            (tenant,),
        ).fetchall()
        entries = []
        for r in chain_rows:
            entries.append({
                "seq": int(r[0]),
                "memory_id": r[1],
                "action": r[2],
                "at": float(r[3]),
                "payload_sha256": r[4],
                "prev_hash": r[5],
                "entry_hash": r[6],
            })
        head = entries[-1]["entry_hash"] if entries else GENESIS
        body = {
            "schema": SCHEMA_EXPORT,
            "tenant": tenant,
            "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "chain": {
                "genesis": GENESIS,
                "head": head,
                "entries": entries,
            },
            "memories": memories,
            "authority_effect": "none",
            "grants_authority": False,
            "kid": self._signing_key.kid,
        }
        sig = self._signing_key.sign(body)
        body["public_key_b64"] = self._signing_key.public_key_b64
        body["signature_b64"] = sig
        return body

    def export_public_key(self) -> Dict[str, str]:
        return self._signing_key.export_public()

    def sweep_expired(self, tenant: Optional[str] = None) -> int:
        """Forget expired memories (content erased, tombstones kept). Returns count."""
        now = _now()
        if tenant:
            tenant = self._validate_tenant(tenant)
            rows = self._conn.execute(
                "SELECT tenant, memory_id FROM memories WHERE tenant=? AND status!='deleted' AND expires_at IS NOT NULL AND expires_at <= ?",
                (tenant, now),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT tenant, memory_id FROM memories WHERE status!='deleted' AND expires_at IS NOT NULL AND expires_at <= ?",
                (now,),
            ).fetchall()
        count = 0
        for tnt, mid in rows:
            self.forget_memory(tnt, mid)
            count += 1
        return count

    def import_memories(self, tenant: str, records, *, provenance: str = "imported"):
        """Import memories as new records. Imported content passes quarantine screening.
        Returns created records. Does not import chain/history/IDs from another system.
        """
        tenant = self._validate_tenant(tenant)
        created = []
        for rec in records:
            if not isinstance(rec, dict) or "text" not in rec:
                raise ValidationError("each import record must be an object with 'text'")
            created.append(self.write_memory(
                tenant,
                text=rec["text"],
                tags=rec.get("tags"),
                source=rec.get("source"),
                space=rec.get("space"),
                provenance=rec.get("provenance", provenance),
                integrity=rec.get("integrity", "unverified"),
            ))
        return created

    def invariants(self, tenant: Optional[str] = None) -> Dict[str, Any]:
        info: Dict[str, Any] = {
            "engine": "aether-33-core",
            "version": "0.1.0",
            "schema": SCHEMA_EXPORT,
            "authority_effect": "none",
            "grants_authority": False,
            "memory_is_executable": False,
            "retrieval": f"Okapi BM25 (k1={self._bm25.k1}, b={self._bm25.b})",
            "quarantine": "pattern-based instruction-injection screening; misses paraphrases",
            "contradiction_detection": "lexical negation overlap; unresolved; not entailment",
            "signing": "Ed25519",
        }
        if tenant:
            tenant = self._validate_tenant(tenant)
            row = self._conn.execute(
                "SELECT COUNT(*) FROM memories WHERE tenant=? AND status!='deleted'", (tenant,)
            ).fetchone()
            info["tenant"] = tenant
            info["active_or_quarantined_count"] = int(row[0]) if row else 0
            info["chain_head"] = self._chain_head(self._conn, tenant)
        return info

    # ---- record shaping ----

    def _row_to_record(self, row: Any) -> Dict[str, Any]:
        # column order must match SELECT * from memories
        (tenant, memory_id, space, text, tags_json, source, text_sha256, status,
         quarantine_reason, provenance, integrity, contradiction_json, created_at,
         updated_at, expires_at, deleted_at, version) = row
        return {
            "memory_id": memory_id,
            "space": space,
            "text": text,
            "tags": json.loads(tags_json),
            "source": source,
            "text_sha256": text_sha256,
            "status": status,
            "quarantine_reason": quarantine_reason,
            "provenance": provenance,
            "integrity": integrity,
            "contradiction": json.loads(contradiction_json),
            "created_at": created_at,
            "updated_at": updated_at,
            "expires_at": expires_at,
            "deleted_at": deleted_at,
            "version": version,
            "authority_effect": "none",
            "grants_authority": False,
            "executable": False,
        }

    def _public_record(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        r = dict(rec)
        if r.get("status") == "deleted":
            r["text"] = None
            r["tags"] = []
            r["source"] = None
            r["text_sha256"] = None
        if r.get("status") == "quarantined":
            r["text"] = None
            r["withheld"] = "quarantined: the text is shown only to the reviewer"
        return r

    def _export_memory_record(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        r = {
            "memory_id": rec["memory_id"],
            "space": rec["space"],
            "text": rec["text"],
            "tags": rec["tags"],
            "source": rec["source"],
            "text_sha256": rec["text_sha256"],
            "status": rec["status"],
            "quarantine_reason": rec["quarantine_reason"],
            "provenance": rec["provenance"],
            "integrity": rec["integrity"],
            "contradiction": rec["contradiction"],
            "created_at": rec["created_at"],
            "expires_at": rec["expires_at"],
            "deleted_at": rec["deleted_at"],
            "authority_effect": "none",
            "grants_authority": False,
            "executable": False,
        }
        # match observed export behavior: quarantined content withheld but hash kept
        if rec["status"] == "quarantined":
            r["text"] = None
            # keep text_sha256 as evidence marker (observed in real export)
            r["withheld"] = "quarantined: the text is shown only to the reviewer"
        if rec["status"] == "deleted":
            r["text"] = None
            r["tags"] = []
            r["source"] = None
            r["text_sha256"] = None
        return r
