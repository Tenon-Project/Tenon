from __future__ import annotations

import os
from pathlib import Path

from src.apps.core.validation.errors import ValidationIssue


def resolve_allowed_path(root: str | Path, user_path: str) -> tuple[Path | None, list[ValidationIssue]]:
    if not isinstance(user_path, str) or "\x00" in user_path:
        return None, [ValidationIssue(code="INVALID_PATH", message="路径不合法", field="path")]
    if os.path.isabs(user_path) or ".." in Path(user_path).parts:
        return None, [ValidationIssue(code="PATH_TRAVERSAL", message="路径不能逃逸根目录", field="path")]
    root_path = Path(root).resolve()
    candidate = (root_path / user_path).resolve()
    try:
        candidate.relative_to(root_path)
    except ValueError:
        return None, [ValidationIssue(code="PATH_TRAVERSAL", message="路径不能逃逸根目录", field="path")]
    return candidate, []

