"""验收套件注册与发现。

套件来源（全部为**数据文件**，宿主不内置任何插件 ID）：

- 内置宿主域套件（:func:`src.acceptance.suites.host_suite`）；
- 插件双根约定目录（与插件边界检查同一约定）：
  ``src/plugins/**/tests/acceptance-suites.yml``（内置插件根）与
  ``plugins/**/tests/acceptance-suites.yml``（外置插件根）。

发现是显式枚举 + 约定目录扫描（无反射）：``acceptance suites`` 子命令
输出注册表供审阅；``run --suite <id>`` 按 ID 直接引用，无需再传文件
路径（``--suite-file`` 保留给临时/未入库套件）。

校验统一走 :func:`src.acceptance.suites.validate_suite`：套件/点 ID 全局
唯一、requires/produces/depends 未知引用、声明序与参数流方向冲突全部
fail-fast——注册表载入失败即整轮拒绝执行，不静默裁剪。
"""
from __future__ import annotations

from pathlib import Path
from typing import Mapping

import yaml

from src.acceptance.params import ParamRegistry
from src.acceptance.suites import (Suite, SuiteSpec, registry_with_suite,
                                   spec_from_yaml, validate_suite)

#: 插件套件约定文件名（插件目录 tests/ 下）。
SUITE_FILE_NAME = 'acceptance-suites.yml'

#: 内置插件根 / 外置插件根（相对仓库根；与边界检查双根约定一致）。
_PLUGIN_ROOTS: tuple[str, ...] = ('src/plugins', 'plugins')


def discover_suite_files(repo_root: Path) -> list[Path]:
    """枚举双根约定目录下的套件文件（排序稳定，便于审阅）。"""
    found: list[Path] = []
    for root_name in _PLUGIN_ROOTS:
        root = repo_root / root_name
        if not root.is_dir():
            continue
        found.extend(sorted(root.rglob(f'tests/{SUITE_FILE_NAME}')))
    return found


def load_suite_specs(repo_root: Path) -> tuple[SuiteSpec, ...]:
    """载入全部套件声明（内置 host + 约定目录 YAML），未校验。"""
    from src.acceptance.suites import host_suite
    specs: list[SuiteSpec] = [host_suite()]
    for path in discover_suite_files(repo_root):
        payload = yaml.safe_load(path.read_text(encoding='utf-8'))
        if not isinstance(payload, dict):
            raise ValueError(f'套件 YAML 顶层必须是映射：{path}')
        specs.append(spec_from_yaml(payload))
    return tuple(specs)


def build_suite_registry(repo_root: Path,
                         base_registry: ParamRegistry
                         ) -> Mapping[str, tuple[Suite, ParamRegistry]]:
    """构建套件注册表：``suite_id → (执行单元, 合并注册表)``。

    每个套件独立合并注册表（宿主参数 + 套件 param_declarations）；
    校验含跨套件 ID 唯一性。
    :raises ValueError: 声明非法或 ID 冲突。
    """
    specs = load_suite_specs(repo_root)
    seen: set[str] = set()
    for spec in specs:
        if spec.id in seen:
            raise ValueError(f'套件 ID 冲突：{spec.id}（双根约定目录不得重名）')
        seen.add(spec.id)
    out: dict[str, tuple[Suite, ParamRegistry]] = {}
    for spec in specs:
        merged = registry_with_suite(base_registry, spec.param_declarations)
        validate_suite(spec, base_registry)
        out[spec.id] = (Suite(spec.id, spec.title, spec.points, spec.description,
                              params=dict(spec.params),
                              param_declarations=dict(spec.param_declarations)),
                        merged)
    return out
