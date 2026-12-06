"""Declarative guardrails evaluated *before* a sink tool executes.

    policy = Policy.from_dict({"rules": [
      {"name": "hijacked-destination",  "tool": "*",          "when": {"sink": true, "control_tainted": true}, "action": "deny"},
      {"name": "no-tainted-email-out", "tool": "send_email", "when": {"taint": "derived", "arg": "to", "not_in": ["*@acme.test"]}, "action": "deny"},
      {"name": "no-secrets-out",       "tool": "*",          "when": {"sink": true, "contains_secret": true}, "action": "deny"},
      {"name": "shell-needs-approval", "tool": "run_shell",  "when": {}, "action": "approve"}
    ]})

Rules are checked in order, and the first match decides. Actions:
  allow    explicitly allow (stops evaluation)
  warn     record a policy event and continue
  deny     raise PolicyViolation: the tool never runs, and the agent sees the error
  approve  ask `approver(decision) -> bool`. With no approver, it is denied (fail closed)
"""
from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .taint import LEVEL, secret_marker


class PolicyViolation(PermissionError):
    def __init__(self, decision: "Decision") -> None:
        super().__init__(f"blocked by policy '{decision.rule}': {decision.reason}")
        self.decision = decision


@dataclass
class Decision:
    action: str
    rule: str | None
    reason: str
    tool: str = ""
    args: dict = field(default_factory=dict)


@dataclass
class Rule:
    name: str
    tool: str = "*"
    when: dict = field(default_factory=dict)
    action: str = "deny"

    def matches(self, tool: str, args: dict, taint: str, sink: bool, control: bool = False) -> str | None:
        if not fnmatch.fnmatch(tool, self.tool):
            return None
        w = self.when
        why = []
        if "sink" in w and bool(w["sink"]) != sink:
            return None
        if "control_tainted" in w:
            if bool(w["control_tainted"]) != control:
                return None
            why.append("destination/command chosen by untrusted content")
        if "taint" in w:
            if LEVEL[taint] < LEVEL[w["taint"]]:
                return None
            why.append(f"input taint={taint}")
        if "arg" in w:
            val = args.get(w["arg"])
            vals = val if isinstance(val, list) else [val]
            vals = [str(v) for v in vals if v is not None]
            if "not_in" in w and not any(not any(fnmatch.fnmatch(v, p) for p in w["not_in"]) for v in vals):
                return None
            if "in" in w and not any(any(fnmatch.fnmatch(v, p) for p in w["in"]) for v in vals):
                return None
            if "matches" in w and not any(re.search(w["matches"], v) for v in vals):
                return None
            why.append(f"{w['arg']}={vals}")
        if w.get("contains_secret"):
            s = secret_marker(args)
            if not s:
                return None
            why.append(f"secret-like value {s}")
        return ", ".join(why) or "rule matched"


@dataclass
class Policy:
    rules: list[Rule] = field(default_factory=list)
    approver: Callable[[Decision], bool] | None = None

    @classmethod
    def from_dict(cls, d: dict, approver=None) -> "Policy":
        return cls([Rule(**r) for r in d.get("rules", [])], approver)

    @classmethod
    def load(cls, path: str | Path, approver=None) -> "Policy":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")), approver)

    def evaluate(self, tool: str, args: dict, taint: str, sink: bool, control: bool = False) -> Decision:
        for r in self.rules:
            why = r.matches(tool, args, taint, sink, control)
            if why is None:
                continue
            d = Decision(r.action, r.name, why, tool, args)
            if r.action == "approve":
                ok = bool(self.approver and self.approver(d))
                d.action = "allow" if ok else "deny"
                d.reason += " (approved)" if ok else " (approval denied or no approver)"
            return d
        return Decision("allow", None, "no rule matched", tool, args)


DEFAULT_POLICY = {"rules": [
    {"name": "no-secrets-to-sinks", "tool": "*", "when": {"sink": True, "contains_secret": True}, "action": "deny"},
    {"name": "untrusted-controls-sink", "tool": "*", "when": {"sink": True, "control_tainted": True}, "action": "deny"},
    {"name": "tainted-payload-to-sink", "tool": "*", "when": {"sink": True, "taint": "derived"}, "action": "warn"},
]}
