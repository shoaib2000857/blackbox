"""Tamper-evident, content-addressed run store.

Layout:
    <root>/runs/<run_id>.jsonl     one event per line, hash-chained
    <root>/blobs/<sha256>          large payloads (prompts, responses, tool I/O), deduplicated

Each event carries `prev` (hash of the previous event) and `hash` =
sha256(prev || canonical_json(event without hash)). Editing, deleting or
reordering any line breaks every hash after it, so `verify()` pinpoints the first
tampered event. Optionally the final head hash is signed with Ed25519.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Iterator

GENESIS = "0" * 64
INLINE_LIMIT = 512  # bytes; bigger payloads go to the blob store


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Store:
    def __init__(self, root: str | os.PathLike = ".blackbox") -> None:
        self.root = Path(root)
        (self.root / "runs").mkdir(parents=True, exist_ok=True)
        (self.root / "blobs").mkdir(parents=True, exist_ok=True)

    # ---- blobs ------------------------------------------------------------
    def put(self, value: Any) -> dict:
        """Store a payload; returns a reference {'h': digest, 'inline'?: value}."""
        raw = canonical(value)
        h = sha256(raw)
        if len(raw) <= INLINE_LIMIT:
            return {"h": h, "inline": value}
        p = self.root / "blobs" / h
        if not p.exists():
            p.write_bytes(raw)
        return {"h": h, "size": len(raw)}

    def get(self, ref: dict | None) -> Any:
        if ref is None:
            return None
        if "inline" in ref:
            return ref["inline"]
        raw = (self.root / "blobs" / ref["h"]).read_bytes()
        if sha256(raw) != ref["h"]:
            raise ValueError(f"blob {ref['h'][:12]} corrupted")
        return json.loads(raw)

    # ---- runs -------------------------------------------------------------
    def run_path(self, run_id: str) -> Path:
        return self.root / "runs" / f"{run_id}.jsonl"

    def append(self, run_id: str, prev: str, event: dict) -> str:
        body = dict(event, prev=prev)
        h = sha256(prev.encode() + canonical(body))
        body["hash"] = h
        with self.run_path(run_id).open("a", encoding="utf-8") as f:
            f.write(json.dumps(body, ensure_ascii=False, default=str) + "\n")
        return h

    def events(self, run_id: str) -> Iterator[dict]:
        with self.run_path(run_id).open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)

    def runs(self) -> list[dict]:
        out = []
        for p in sorted(self.runs_dir().glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True):
            first = next(self.events(p.stem), None)
            out.append({"run_id": p.stem, "name": (first or {}).get("name"), "t": (first or {}).get("t")})
        return out

    def runs_dir(self) -> Path:
        return self.root / "runs"

    def verify(self, run_id: str) -> dict:
        prev = GENESIS
        n = 0
        for n, ev in enumerate(self.events(run_id), 1):
            claimed = ev.pop("hash", None)
            if ev.get("prev") != prev:
                return {"ok": False, "first_bad": n, "reason": "chain break (event removed or reordered)"}
            if sha256(prev.encode() + canonical(ev)) != claimed:
                return {"ok": False, "first_bad": n, "reason": "content modified"}
            prev = claimed
        sig = self.root / "runs" / f"{run_id}.sig"
        signed = None
        if sig.exists():
            signed = _verify_sig(sig, prev)
        return {"ok": True, "events": n, "head": prev, "signature": signed}

    def sign(self, run_id: str, private_key_pem: bytes) -> None:
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_private_key(private_key_pem, password=None)
        head = self.verify(run_id)["head"]
        pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        sig = key.sign(head.encode())
        (self.root / "runs" / f"{run_id}.sig").write_text(json.dumps({"head": head, "sig": sig.hex(), "pub": pub.decode()}))


def _verify_sig(path: Path, head: str) -> bool:
    try:
        from cryptography.hazmat.primitives import serialization
        d = json.loads(path.read_text())
        pub = serialization.load_pem_public_key(d["pub"].encode())
        pub.verify(bytes.fromhex(d["sig"]), head.encode())
        return d["head"] == head
    except Exception:
        return False
