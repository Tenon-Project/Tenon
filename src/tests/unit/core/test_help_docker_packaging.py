"""系统帮助文档的 Docker 发布内容契约测试。"""

from __future__ import annotations

from pathlib import Path


def test_docker_build_context_includes_system_help_directory() -> None:
    """运行镜像必须包含启动期注册所需的 ``docs/help`` 目录。"""

    repository_root = Path(__file__).resolve().parents[4]
    patterns = tuple(
        line.strip()
        for line in (repository_root / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )

    assert "/docs" not in patterns
    assert "!/docs/help" in patterns
    assert "!/docs/help/**" in patterns
    assert (repository_root / "docs" / "help").is_dir()
