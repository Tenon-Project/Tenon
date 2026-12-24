"""Extract a small, credential-free pip resolver diagnostic."""
from __future__ import annotations

import re

from packaging.requirements import InvalidRequirement, Requirement


_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}"
_VERSION = r"[A-Za-z0-9][A-Za-z0-9._+!-]{0,100}"


def _requirement(value: str) -> str:
    value = value.strip()
    if len(value) > 180 or not value or any(c in value for c in ('/', ':', '@', '\\', '#')):
        return ""
    try:
        req = Requirement(value)
    except InvalidRequirement:
        return ""
    if req.url or req.marker or not re.fullmatch(_NAME, req.name):
        return ""
    extras = "[" + ",".join(sorted(req.extras)) + "]" if req.extras else ""
    return (req.name + extras + str(req.specifier))[:180]


def resolver_diagnostic(stderr: str, exit_code: int) -> dict:
    """Keep only pip's known missing/conflicting dependency structures, not stderr or URLs."""
    text = stderr[-32000:]
    missing = []
    conflicts = []
    conflict = "ResolutionImpossible" in text or "conflicting dependencies" in text
    for line in text.splitlines():
        line = line.strip()
        match = re.match(r"(?:ERROR: )?(?:No matching distribution found for |Could not find a version that satisfies the requirement )(.+?)(?: \(from .*)?$", line)
        if match:
            value = _requirement(match.group(1))
            if value and value not in missing:
                missing.append(value)
        if conflict:
            requested = re.fullmatch(r"(?:The user requested|user requested) (.+)", line, flags=re.IGNORECASE)
            dependency = re.fullmatch(rf"({_NAME}) ({_VERSION}) depends on (.+)", line)
            if requested:
                value = _requirement(requested.group(1))
                if value and value not in conflicts:
                    conflicts.append(value)
            elif dependency:
                value = _requirement(dependency.group(3))
                if value:
                    row = f"{dependency.group(1)}=={dependency.group(2)} → {value}"
                    if row not in conflicts:
                        conflicts.append(row)
    if missing:
        kind, terms = "missing_distribution", missing
    elif conflict:
        kind, terms = "dependency_conflict", conflicts
    else:
        kind, terms = "resolver_failed", []
        if exit_code == 2 and "Traceback (most recent call last):" in text:
            classes = re.findall(
                r"(?m)^(TypeError|ValueError|KeyError|AttributeError|AssertionError|RuntimeError|ImportError|ModuleNotFoundError|OSError):",
                text,
            )
            if classes:
                terms = [classes[-1]]
    return {"kind": kind, "terms": terms[:6], "exit_code": exit_code}
