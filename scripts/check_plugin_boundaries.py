#!/usr/bin/env python3
"""检查主仓与伴生仓是否反向依赖具体插件领域。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from src.apps.plugin.core.boundary_policy import (
    find_companion_plugin_boundary_violations,
    find_plugin_boundary_violations,
)


def main() -> int:
    """执行插件边界审计并返回适合 CI 的退出码。

    Returns:
        无边界违规时返回 ``0``，否则返回 ``1``。
    """
    parser = argparse.ArgumentParser(description='检查插件与宿主的双向依赖边界')
    parser.add_argument('--repository-root', default=REPOSITORY_ROOT)
    parser.add_argument(
        '--companion-root',
        action='append',
        default=[],
        help='同时扫描 Node 等伴生仓库；可重复传入',
    )
    arguments = parser.parse_args()
    repository_root = Path(arguments.repository_root).resolve()
    companion_roots = tuple(Path(value).resolve() for value in arguments.companion_root)
    missing_roots = [str(path) for path in companion_roots if not path.is_dir()]
    if missing_roots:
        parser.error(f'伴生仓库不存在: {", ".join(missing_roots)}')
    violations = (
        *find_plugin_boundary_violations(repository_root),
        *find_companion_plugin_boundary_violations(
            repository_root,
            companion_roots=companion_roots,
        ),
    )
    print(json.dumps({
        'valid': not violations,
        'repository_root': str(repository_root),
        'companion_roots': [str(path) for path in companion_roots],
        'violations': [item.to_dict() for item in violations],
    }, ensure_ascii=False, indent=2))
    return 0 if not violations else 1


if __name__ == '__main__':
    raise SystemExit(main())
