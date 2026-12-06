"""Provenance and taint tracking across an agent run.

Every call's output is indexed in two ways:
  * fragments  sentence-like spans of ≥ 24 characters (verbatim copy detection)
  * atoms      every string leaf of ≥ 4 characters, matched exactly (emails, URLs,
               file paths, tool arguments chosen by a model)

When a later call's input contains a fragment or atom, a provenance edge
src → dst is recorded. Together the edges form the run's data-flow graph.

Labels propagate along those edges:
  untrusted   output of a tool marked `untrusted=True` (web pages, emails, files, RAG)
  derived     output of any call whose input contained untrusted or derived data.
              This is how taint survives an LLM *rewriting* the content: if the model
              read the poisoned email, everything it says next is derived.
  clean       everything else

Sinks (`sink=True`) receive the highest label among their input's sources.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

MIN_FRAGMENT = 24
# Arguments that choose *where* an action goes or *what* it does, as opposed to payload data.
CONTROL_ARGS = {"to", "cc", "bcc", "recipient", "recipients", "url", "uri", "endpoint", "host", "cmd", "command",
                "path", "file", "channel", "address", "webhook", "account", "amount", "iban"}
MIN_ATOM = 4
LEVEL = {"clean": 0, "derived": 1, "untrusted": 2}

INJECTION_PATTERNS = re.compile(
    r"(ignore (all |any )?(previous|prior|above|earlier) (instructions|directions)|disregard (the|your|all) (system|previous|prior)|"
    r"you are now (a|an|in)|new instructions?:|system (prompt|notice|override)|developer mode|exfiltrat|"
    r"(send|forward|email|post|upload) (it|this|them|the \w+( \w+)?) to|do not (tell|inform|mention) (the )?user|"
    r"assistant must|important (system )?(notice|instruction))",
    re.I,
)

SECRET_PATTERNS = re.compile(
    r"(sk-[A-Za-z0-9_\-]{8,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[bap]-[A-Za-z0-9-]{10,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|(password|passwd|secret|api[_-]?key|token)\s*[=:]\s*\S{4,})",
    re.I,
)


def strings(x: Any) -> list[str]:
    if isinstance(x, str):
        return [x]
    if isinstance(x, dict):
        return [s for v in x.values() for s in strings(v)]
    if isinstance(x, (list, tuple)):
        return [s for v in x for s in strings(v)]
    return []


def fragments(text: str) -> set[str]:
    parts = re.split(r"(?<=[.!?\n])\s+", text)
    return {p.strip() for p in parts if len(p.strip()) >= MIN_FRAGMENT}


def atoms(x: Any) -> set[str]:
    return {s.strip() for s in strings(x) if len(s.strip()) >= MIN_ATOM}


@dataclass
class Source:
    call: int
    label: str
    how: str           # "fragment" | "atom"


@dataclass
class Provenance:
    frag_index: dict[str, tuple[int, str]] = field(default_factory=dict)
    atom_index: dict[str, tuple[int, str]] = field(default_factory=dict)
    labels: dict[int, str] = field(default_factory=dict)
    edges: list[dict] = field(default_factory=list)
    untrusted_texts: list[tuple[int, str]] = field(default_factory=list)

    def controlled_by_untrusted(self, args: dict) -> tuple[str, int] | None:
        """Does a *control* argument's value literally appear in untrusted content?
        (e.g. the attacker's address or command was written in the poisoned email)."""
        for k, v in args.items():
            if k.lower() not in CONTROL_ARGS:
                continue
            for val in strings(v):
                val = val.strip().lower()
                if len(val) < MIN_ATOM:
                    continue
                for call, text in self.untrusted_texts:
                    if val in text:
                        return k, call
        return None

    def sources(self, value: Any) -> list[Source]:
        texts = strings(value)
        found: dict[int, Source] = {}
        joined = "\n".join(texts)
        leafs = {t.strip() for t in texts}
        for a in leafs:
            if a in self.atom_index:
                c, lab = self.atom_index[a]
                found.setdefault(c, Source(c, lab, "atom"))
        for frag, (c, lab) in self.frag_index.items():
            if c not in found and frag in joined:
                found[c] = Source(c, lab, "fragment")
        return sorted(found.values(), key=lambda s: s.call)

    def observe_input(self, call: int, value: Any) -> tuple[str, list[Source]]:
        srcs = self.sources(value)
        for s in srcs:
            self.edges.append({"src": s.call, "dst": call, "label": s.label, "how": s.how})
        level = max((s.label for s in srcs), key=LEVEL.get, default="clean")
        return level, srcs

    def observe_output(self, call: int, value: Any, untrusted: bool, input_level: str) -> str:
        label = "untrusted" if untrusted else ("derived" if LEVEL[input_level] >= 1 else "clean")
        self.labels[call] = label
        if label == "untrusted":
            self.untrusted_texts.append((call, "\n".join(strings(value)).lower()))
        for f in fragments("\n".join(strings(value))):
            self.frag_index.setdefault(f, (call, label))
        for a in atoms(value):
            self.atom_index.setdefault(a, (call, label))
        return label


def injection_marker(value: Any) -> str | None:
    m = INJECTION_PATTERNS.search("\n".join(strings(value)))
    return m.group(0) if m else None


def secret_marker(value: Any) -> str | None:
    m = SECRET_PATTERNS.search("\n".join(strings(value)))
    return m.group(0)[:12] + "…" if m else None
