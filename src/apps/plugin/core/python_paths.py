from __future__ import annotations

import sys
from pathlib import Path


PYTHON_ENTRY_SUFFIX = "-python"


def default_repository_root() -> Path:
    return Path(__file__).resolve().parents[4]


def plugin_python_paths(repository_root: Path | None = None) -> tuple[Path, ...]:
    root = default_repository_root() if repository_root is None else repository_root.resolve()
    return tuple(
        path
        for path in sorted(root.iterdir())
        if path.name.endswith(PYTHON_ENTRY_SUFFIX) and path.is_dir()
    )


def register_plugin_python_paths(repository_root: Path | None = None) -> tuple[str, ...]:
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
