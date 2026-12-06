"""Merkle tree over a run's event hashes.

The hash chain already makes tampering *detectable*. The Merkle root adds
*selective disclosure*: you can prove that one event (say, the tool call an
incident is about) belongs to a signed run by revealing O(log n) sibling hashes,
without handing over the rest of the transcript.

Leaves and inner nodes are domain-separated (0x00 / 0x01 prefixes, as in
RFC 6962) so a leaf can never be passed off as an inner node.
"""
from __future__ import annotations

import hashlib


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def leaf(event_hash_hex: str) -> bytes:
    return _h(b"\x00" + bytes.fromhex(event_hash_hex))


def node(a: bytes, b: bytes) -> bytes:
    return _h(b"\x01" + a + b)


def _levels(hashes: list[str]) -> list[list[bytes]]:
    level = [leaf(h) for h in hashes]
    levels = [level]
    while len(level) > 1:
        if len(level) % 2:
            level = level + [level[-1]]          # duplicate last on odd levels
        level = [node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


def root(hashes: list[str]) -> str:
    if not hashes:
        return _h(b"").hex()
    return _levels(hashes)[-1][0].hex()


def proof(hashes: list[str], index: int) -> list[tuple[str, str]]:
    """Inclusion proof for hashes[index]: list of (sibling_hex, 'L'|'R')."""
    out = []
    for level in _levels(hashes)[:-1]:
        lv = level + [level[-1]] if len(level) % 2 else level
        sib = index ^ 1
        out.append((lv[sib].hex(), "L" if sib < index else "R"))
        index //= 2
    return out


def verify(event_hash_hex: str, proof_: list[tuple[str, str]], root_hex: str) -> bool:
    h = leaf(event_hash_hex)
    for sib_hex, side in proof_:
        sib = bytes.fromhex(sib_hex)
        h = node(sib, h) if side == "L" else node(h, sib)
    return h.hex() == root_hex
