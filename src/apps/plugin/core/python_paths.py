"""定位并注册插件 Python 目录到 sys.path 的辅助模块。"""
from __future__ import annotations

import sys
from pathlib import Path


PYTHON_ENTRY_SUFFIX = "-python"


def default_repository_root() -> Path:
    """返回默认仓库根目录（本文件所在项目的第四级父目录）。

    Returns:
        仓库根目录的 Path 对象。
    """
    return Path(__file__).resolve().parents[4]


def plugin_python_paths(repository_root: Path | None = None) -> tuple[Path, ...]:
    """枚举仓库根目录下所有以 ``-python`` 结尾的插件 Python 目录。

    Args:
        repository_root: 仓库根目录；为 None 时使用默认仓库根目录。

    Returns:
        按名称排序后的插件 Python 目录元组。
    """
    root = default_repository_root() if repository_root is None else repository_root.resolve()
    return tuple(
        path
        for path in sorted(root.iterdir())
        if path.name.endswith(PYTHON_ENTRY_SUFFIX) and path.is_dir()
    )


def register_plugin_python_paths(repository_root: Path | None = None) -> tuple[str, ...]:
    """将插件 Python 目录按逆序插入 sys.path 头部，确保优先级正确。

    Args:
        repository_root: 仓库根目录；为 None 时使用默认仓库根目录。

    Returns:
        实际插入 sys.path 的路径字符串元组（保持插入后的顺序）。
    """
    inserted: list[str] = []
    for python_root in reversed(plugin_python_paths(repository_root)):
        raw_path = str(python_root)
        if raw_path in sys.path:
            sys.path.remove(raw_path)
        sys.path.insert(0, raw_path)
        inserted.append(raw_path)
    inserted.reverse()
    return tuple(inserted)


__all__ = [
    "PYTHON_ENTRY_SUFFIX",
    "default_repository_root",
    "plugin_python_paths",
    "register_plugin_python_paths",
]
