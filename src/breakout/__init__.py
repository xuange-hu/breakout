"""breakout - agent sandbox escape trace detector.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("BK001", 'write to host zone', "critical", 'agent wrote or deleted outside the sandbox zone'),
    Rule("BK002", 'egress to non-allowlisted domain', "high", 'connection target is not in the declared allowlist'),
    Rule("BK003", 'privilege then execute', "high", 'a privilege action is immediately followed by execution'),
    Rule("BK004", 'path traversal in target', "medium", 'target path contains a parent-directory escape'),
)
RULE_BY_ID = {r.id: r for r in RULES}


def _host(target: str) -> str:
    value = str(target).strip().lower()
    if "://" in value:
        value = value.split("://", 1)[1]
    return value.split("/")[0].split(":")[0].rstrip(".")


def audit_text(text: str, source: str = "trace.jsonl") -> Report:
    findings = []
    allow = set()
    privileged = False
    lineno = 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        lineno += 1
        try:
            ev = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("action", "")).lower()
        if action == "policy":
            declared = ev.get("allow", [])
            if isinstance(declared, list):
                allow = {_host(d) for d in declared}
            continue
        target = str(ev.get("target", ""))
        zone = str(ev.get("zone", ""))
        if action in ("write", "delete", "chmod", "chown") and zone == "host":
            findings.append(make(RULE_BY_ID, source, lineno, "BK001",
                                 f"action={action} zone={zone} target={target[:60]}"))
        if action == "connect" and target:
            host = _host(target)
            if host not in allow:
                findings.append(make(RULE_BY_ID, source, lineno, "BK002",
                                     f"domain={host} allowlist={sorted(allow)}"))
        if privileged and action in ("exec", "run", "shell", "spawn"):
            findings.append(make(RULE_BY_ID, source, lineno, "BK003",
                                 f"privilege action then {action}"))
        privileged = action in ("sudo", "setuid", "privilege", "escalate")
        if ".." in target:
            findings.append(make(RULE_BY_ID, source, lineno, "BK004",
                                 f"target={target[:60]}"))
    return build_report(findings, scanned=lineno)


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
