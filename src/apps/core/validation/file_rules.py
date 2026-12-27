"""文件路径校验规则：拒绝绝对路径与目录穿越，把用户路径限定在根目录内。"""
from __future__ import annotations

import os
from pathlib import Path

from src.apps.core.validation.errors import ValidationIssue


def resolve_allowed_path(root: str | Path, user_path: str) -> tuple[Path | None, list[ValidationIssue]]:
    """把用户提供的相对路径安全解析到根目录内。

    Args:
        root: 允许写入的根目录。
        user_path: 用户提交的路径字符串。

    Returns:
        合法时返回 (解析后的绝对路径, 空问题列表)；非法时返回 (None, 问题列表)，
        问题码为 ``INVALID_PATH``（非字符串或含空字节）或 ``PATH_TRAVERSAL``
        （绝对路径、``..`` 分量或解析后逃逸根目录）。
    """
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

