"""验收套件声明与加载。

套件是**数据**：内置宿主域套件在本模块以显式声明给出；插件域套件（如
training）以 YAML 放在插件目录（``tests/acceptance-suites.yml``），由
``--suite-file`` 载入——宿主代码不内置任何插件 ID 或插件路径。

YAML 形态::

    id: training-core
    title: Training 核心验收
    description: 数据集/任务/CVAT/HPO/IDOR 浏览器验收
    phases:
      - kind: browser            # browser | op
        id: datasets
        title: 数据集上传与版本
        config: src/plugins/training/training-core/tests/frontend_playwright/playwright.config.ts
        grep: "@datasets"
        requires: [node_cpu_uuid]
      - kind: op
        id: s3_degrade
        title: S3 降级演练
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import yaml

from src.acceptance.ops import OPS
from src.acceptance.runner import BrowserPhase, OpPhase, Phase, Suite

__all__ = ['SuiteSpec', 'load_suite', 'host_suite']


@dataclass(frozen=True)
class _PhaseSpec:
    """套件内的单阶段声明（YAML 行 → 类型化对象）。"""

    kind: str  # browser / op
    id: str
    title: str
    config: str = ''
    grep: str | None = None
    op: str = ''
    requires: tuple[str, ...] = ()


@dataclass(frozen=True)
class SuiteSpec:
    """套件的声明式形态（与 runner.Suite 分离：此处是数据，彼处是执行单元）。"""

    id: str
    title: str
    description: str
    phases: tuple[_PhaseSpec, ...]
    params: Mapping[str, Any] = field(default_factory=dict)


def _build_suite(spec: SuiteSpec) -> Suite:
    """把声明转成 runner 可执行的 Suite（op 名按显式注册表解析）。"""
    phases: list[Phase] = []
    for item in spec.phases:
        if item.kind == 'browser':
            if not item.config:
                raise ValueError(f'浏览器阶段缺 config：{item.id}')
            phases.append(BrowserPhase(item.id, item.title, item.config,
                                       grep=item.grep, requires=item.requires))
        elif item.kind == 'op':
            fn = OPS.get(item.op or item.id)
            if fn is None:
                raise ValueError(f'op 阶段未注册：{item.op or item.id} '
                                 f'（可用：{", ".join(sorted(OPS))}）')
            phases.append(OpPhase(item.id, item.title, fn, requires=item.requires))
        else:
            raise ValueError(f'未知阶段类型：{item.kind}（{item.id}）')
    return Suite(spec.id, spec.title, tuple(phases), spec.description,
                 params=dict(spec.params))


def _spec_from_yaml(payload: Mapping[str, Any]) -> SuiteSpec:
    phases: list[_PhaseSpec] = []
    for raw in payload.get('phases') or []:
        if not isinstance(raw, dict) or not raw.get('id'):
            raise ValueError(f'套件阶段缺 id：{raw!r}')
        kind = str(raw.get('kind') or 'browser')
        requires = tuple(str(name) for name in (raw.get('requires') or []))
        grep = raw.get('grep')
        phases.append(_PhaseSpec(
            kind=kind,
            id=str(raw['id']),
            title=str(raw.get('title') or raw['id']),
            config=str(raw.get('config') or ''),
            grep=str(grep) if grep else None,
            op=str(raw.get('op') or ''),
            requires=requires,
        ))
    if not phases:
        raise ValueError('套件无阶段')
    # 套件级参数默认值（顶层 params:，扁平映射，同 profile 规则）。
    # 取值优先级最低（suite < profile < env < cli < run）：
    # 套件自带前置参数（如插件域套件必须启用所属插件），环境/profile/CLI 可覆盖。
    params_raw = payload.get('params') or {}
    if not isinstance(params_raw, dict):
        raise ValueError(f'套件 params 必须是键值映射：{params_raw!r}')
    params: dict[str, Any] = {}
    for key, value in params_raw.items():
        if isinstance(value, dict):
            raise ValueError(f'套件 params 不支持嵌套分组键：{key}（请写扁平参数名）')
        params[str(key)] = value
    return SuiteSpec(
        id=str(payload.get('id') or 'suite'),
        title=str(payload.get('title') or payload.get('id') or 'suite'),
        description=str(payload.get('description') or ''),
        phases=tuple(phases),
        params=params,
    )


def load_suite(path: Path | None, suite_id: str = 'host') -> Suite:
    """载入套件：``path`` 为 YAML 文件；``None`` 时取内置宿主域套件。

    无 YAML 时只接受内置套件 ID，未知 ID 立即报错——静默回落 host 会把
    整轮验收跑错套件且报告名与实际不符（真实事件：``--suite
    training-core`` 被静默执行成 host 套件；插件域套件须经
    ``--suite-file`` 载入，宿主代码不引用插件路径）。
    """
    if path is not None:
        payload = yaml.safe_load(Path(path).read_text(encoding='utf-8'))
        if not isinstance(payload, dict):
            raise ValueError(f'套件 YAML 顶层必须是映射：{path}')
        return _build_suite(_spec_from_yaml(payload))
    if suite_id != 'host':
        raise ValueError(
            f'未知内置套件 ID：{suite_id!r}（内置仅有 "host"；插件域套件'
            f'请用 --suite-file 指定插件目录内的 YAML）')
    return _build_suite(host_suite())


#: 宿主域验收配置（相对仓库根）。宿主页面 spec 位于 web_develop 测试目录。
_HOST_BROWSER_CONFIG = 'web_develop/tests/e2e/acceptance/playwright.config.ts'


def host_suite() -> SuiteSpec:
    """内置宿主域套件：认证/用户/确认中心/节点/插件管理/降级演练。

    阶段与 spec 的对应关系由 ``grep`` 标签维护（spec 内 ``@tag`` 注释）。
    spec 未就位时阶段按「未就位」跳过（runner 记原因），不视为失败。
    """
    return SuiteSpec(
        id='host',
        title='宿主域验收',
        description='认证/2FA、用户、确认中心（guard）、节点、插件管理与降级 UI',
        phases=(
            _PhaseSpec('browser', 'auth', '登录与 2FA',
                       config=_HOST_BROWSER_CONFIG, grep='@auth'),
            _PhaseSpec('browser', 'users', '用户管理 CRUD',
                       config=_HOST_BROWSER_CONFIG, grep='@users',
                       requires=('admin_user_id',)),
            _PhaseSpec('browser', 'guard', '确认中心（guard）',
                       config=_HOST_BROWSER_CONFIG, grep='@guard',
                       requires=('admin_user_id',)),
            _PhaseSpec('op', 'node_health', '节点接线健康检查',
                       op='node_health'),
            _PhaseSpec('browser', 'nodes', '节点管理',
                       config=_HOST_BROWSER_CONFIG, grep='@nodes',
                       requires=('node_cpu_uuid',)),
            _PhaseSpec('browser', 'plugins', '插件管理',
                       config=_HOST_BROWSER_CONFIG, grep='@plugins'),
            _PhaseSpec('op', 's3_degrade', 'S3 降级演练', op='s3_degrade'),
            _PhaseSpec('browser', 'degradation', '降级 UI（S3）',
                       config=_HOST_BROWSER_CONFIG, grep='@degradation'),
            _PhaseSpec('op', 's3_recover', 'S3 恢复', op='s3_recover'),
        ),
    )
