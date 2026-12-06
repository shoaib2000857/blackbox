"""Tamper-evident, content-addressed run store with a SQLite index.

Layout under <root>:
    runs/<run_id>.jsonl     append-only, hash-chained events (the source of truth)
    runs/<run_id>.sig       optional Ed25519 signature over (head, merkle_root)
    blobs/<aa>/<sha256>     large payloads, deduplicated by content hash
    index.sqlite            derived index of runs for listing and search (rebuildable)

Each event carries `prev` and `hash = sha256(prev ‖ canonical_json(event))`.
Editing, deleting or reordering any line breaks every later hash, so `verify()`
names the first bad event. At run end the Merkle root over all event hashes is
stored, which enables O(log n) inclusion proofs for single events.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterator

from . import merkle

GENESIS = "0" * 64
INLINE_LIMIT = 512  # bytes; larger payloads go to the blob store

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY, name TEXT, mode TEXT, source TEXT, started REAL, ended REAL,
  status TEXT, calls INTEGER DEFAULT 0, tokens INTEGER DEFAULT 0, cost_usd REAL DEFAULT 0,
  latency_ms REAL DEFAULT 0, alerts INTEGER DEFAULT 0, max_severity TEXT, blocked INTEGER DEFAULT 0,
  head TEXT, merkle_root TEXT, tags TEXT
);
CREATE INDEX IF NOT EXISTS runs_started ON runs(started DESC);
CREATE INDEX IF NOT EXISTS runs_name ON runs(name);
"""


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Store:
    def __init__(self, root: str | os.PathLike = ".blackbox") -> None:
        self.root = Path(root)
        (self.root / "runs").mkdir(parents=True, exist_ok=True)
        (self.root / "blobs").mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._db() as db:
            db.executescript(SCHEMA)

    def _db(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.root / "index.sqlite", timeout=10)
        db.row_factory = sqlite3.Row
        return db

    # ------------------------------------------------------------------ blobs
    def put(self, value: Any) -> dict:
        raw = canonical(value)
        h = sha256(raw)
        if len(raw) <= INLINE_LIMIT:
            return {"h": h, "inline": value}
        p = self._blob_path(h)
        if not p.exists():
            p.parent.mkdir(exist_ok=True)
            tmp = p.with_suffix(".tmp")
            tmp.write_bytes(raw)
            os.replace(tmp, p)                       # atomic: readers never see partial blobs
        return {"h": h, "size": len(raw)}

    def get(self, ref: dict | None) -> Any:
        if ref is None:
            return None
        if "inline" in ref:
            return ref["inline"]
        raw = self._blob_path(ref["h"]).read_bytes()
        if sha256(raw) != ref["h"]:
            raise ValueError(f"blob {ref['h'][:12]} corrupted")
        return json.loads(raw)

    def _blob_path(self, h: str) -> Path:
        return self.root / "blobs" / h[:2] / h

    # ------------------------------------------------------------------- runs
    def run_path(self, run_id: str) -> Path:
        if "/" in run_id or "\\" in run_id or ".." in run_id:
            raise ValueError("bad run id")
        return self.root / "runs" / f"{run_id}.jsonl"

    def append(self, run_id: str, prev: str, event: dict) -> str:
        body = dict(event, prev=prev)
        h = sha256(prev.encode() + canonical(body))
        body["hash"] = h
        line = json.dumps(body, ensure_ascii=False, default=str) + "\n"
        with self._lock, self.run_path(run_id).open("a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
        return h

    def events(self, run_id: str) -> Iterator[dict]:
        with self.run_path(run_id).open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)

    def index_run(self, run_id: str, **fields) -> None:
        cols = ", ".join(fields)
        qs = ", ".join("?" for _ in fields)
        upd = ", ".join(f"{k}=excluded.{k}" for k in fields)
        with self._lock, self._db() as db:
            db.execute(f"INSERT INTO runs (run_id, {cols}) VALUES (?, {qs}) ON CONFLICT(run_id) DO UPDATE SET {upd}",
                       [run_id, *fields.values()])

    def runs(self, q: str | None = None, limit: int = 200, flagged: bool = False) -> list[dict]:
        sql, args = "SELECT * FROM runs", []
        where = []
        if q:
            where.append("(name LIKE ? OR run_id LIKE ? OR tags LIKE ?)"); args += [f"%{q}%"] * 3
        if flagged:
            where.append("alerts > 0")
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY started DESC LIMIT ?"
        args.append(limit)
        with self._db() as db:
            return [dict(r) for r in db.execute(sql, args)]

    def reindex(self) -> int:
        """Rebuild the SQLite index from the JSONL logs (the logs are the source of truth)."""
        n = 0
        for p in (self.root / "runs").glob("*.jsonl"):
            evs = list(self.events(p.stem))
            if not evs:
                continue
            st = next((e for e in evs if e["type"] == "run_start"), evs[0])
            en = next((e for e in evs if e["type"] == "run_end"), None)
            t = (en or {}).get("totals", {})
            self.index_run(p.stem, name=st.get("name"), mode=st.get("mode"), source=st.get("source"), started=st["t"],
                           ended=en["t"] if en else None, status=(en or {}).get("status", "running"),
                           calls=t.get("calls", 0), tokens=t.get("tokens", 0), cost_usd=t.get("cost_usd", 0),
                           latency_ms=t.get("latency_ms", 0), alerts=(en or {}).get("alerts", 0),
                           max_severity=(en or {}).get("max_severity"), blocked=(en or {}).get("blocked", 0),
                           head=evs[-1]["hash"], merkle_root=(en or {}).get("merkle_root"), tags=json.dumps(st.get("tags", [])))
            n += 1
        return n

    # ------------------------------------------------------------ integrity
    def verify(self, run_id: str) -> dict:
        prev, hashes = GENESIS, []
        n = 0
        root_claimed = None
        for n, ev in enumerate(self.events(run_id), 1):
            claimed = ev.pop("hash", None)
            if ev.get("prev") != prev:
                return {"ok": False, "first_bad": n, "reason": "chain break (event removed or reordered)"}
            if sha256(prev.encode() + canonical(ev)) != claimed:
                return {"ok": False, "first_bad": n, "reason": "content modified"}
            if ev.get("type") == "run_end":
                root_claimed = ev.get("merkle_root")
            hashes.append(claimed)
            prev = claimed
        # the run_end event commits to the root of all events *before* it
        root_ok = None
        if root_claimed is not None:
            root_ok = merkle.root(hashes[:-1]) == root_claimed
        sig = self.root / "runs" / f"{run_id}.sig"
        return {"ok": root_ok is not False, "events": n, "head": prev, "merkle_root": root_claimed,
                "merkle_ok": root_ok, "signature": _verify_sig(sig, prev) if sig.exists() else None}

    def inclusion_proof(self, run_id: str, seq: int) -> dict:
        evs = list(self.events(run_id))
        end = next((e for e in evs if e["type"] == "run_end"), None)
        if end is None:
            raise ValueError("run not finished")
        hashes = [e["hash"] for e in evs if e["seq"] < end["seq"]]
        ev = next(e for e in evs if e["seq"] == seq)
        return {"event": ev, "proof": merkle.proof(hashes, seq - 1), "root": end["merkle_root"]}

    def sign(self, run_id: str, private_key_pem: bytes) -> dict:
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_private_key(private_key_pem, password=None)
        v = self.verify(run_id)
        msg = f"{v['head']}:{v['merkle_root']}".encode()
        pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        d = {"head": v["head"], "merkle_root": v["merkle_root"], "sig": key.sign(msg).hex(), "pub": pub.decode()}
        (self.root / "runs" / f"{run_id}.sig").write_text(json.dumps(d), encoding="utf-8")
        return d


def _verify_sig(path: Path, head: str) -> bool:
    try:
        from cryptography.hazmat.primitives import serialization
        d = json.loads(path.read_text(encoding="utf-8"))
        pub = serialization.load_pem_public_key(d["pub"].encode())
        pub.verify(bytes.fromhex(d["sig"]), f"{d['head']}:{d['merkle_root']}".encode())
        return d["head"] == head
    except Exception:
        return False


def generate_keypair() -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, pub
