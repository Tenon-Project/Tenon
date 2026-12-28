"""验收套件声明与加载（测试点模型）。

套件是**数据**：内置宿主域套件在本模块以显式声明给出；插件域套件以 YAML
放在插件目录（``tests/acceptance-suites.yml``），由宿主注册表
（``registry.py``）按双根约定发现并载入——宿主代码不内置任何插件 ID
或插件路径。

**测试点（point）是验收的一等单元**：

- 浏览器点 = 一条 Playwright 用例（``spec`` 文件 + ``test_title`` 用例标题；
  运行前以 ``--list`` 输出对账，标题漂移立即报错，防改名静默跳过）；
- op 点 = 一个运维动作（``OPS`` 显式注册表分发）。

依赖与策略（均按测试点配置）::

    requires   需要的参数（缺失→该点 SKIP，环境适配语义）
    produces   产出的参数（自动依赖边：A produces p 且 B requires p ⇒ B 依赖 A）
    depends    显式前置点 ID（非参数流依赖，如降级操作→降级 UI 断言）
    timeout_ms 按点超时（浏览器点映射 Playwright 每测试预算；缺省跟随 base 配置）
    on_failure continue（默认，失败后继续独立点）| abort（立即终止）| skip（跳过剩余）

YAML 形态::

    id: training-core
    title: Training 核心验收
    description: 数据集/提交/IDOR 浏览器验收
    params:                        # 套件级参数默认值（优先级最低）
      plugins_to_enable: training-core
    param_declarations:            # 套件声明的运行期参数（produces/requires 可引用）
      dataset_version_id: {kind: str, description: 数据集版本 UUID（数据集点产出）}
    points:
      - id: datasets_upload
        kind: browser
        title: 数据集创建与 Web 直传
        config: src/plugins/training/training-core/tests/frontend_playwright/acceptance/playwright.config.ts
        spec: src/plugins/training/training-core/tests/frontend_playwright/acceptance/training-datasets-acceptance.spec.ts
        test_title: Web 直传新建数据集闭环（文件 → 上传并提交 → 列表可见）
        requires: [node_cpu_uuid]
        produces: [dataset_version_id]
        on_failure: continue
      - id: s3_degrade
        kind: op
        op: s3_degrade
        title: S3 降级演练
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import yaml

from src.acceptance.ops import OPS
from src.acceptance.params import ParamRegistry, ParamKind

#: 失败处理策略枚举（按测试点配置）。
ON_FAILURE_POLICIES: tuple[str, ...] = ('continue', 'abort', 'skip')

__all__ = ['PointSpec', 'SuiteSpec', 'Suite', 'load_suite', 'load_suite_yaml',
           'host_suite', 'validate_suite', 'ON_FAILURE_POLICIES']


@dataclass(frozen=True)
class PointSpec:
    """套件内单个测试点声明（YAML 行 / 内置声明 → 类型化对象）。

    Args:
        id (str): 点 ID（套件内唯一，小写蛇形）。
        kind (str): ``browser``（Playwright 用例）或 ``op``（运维动作）。
        title (str): 中文标题（报告展示）。
        config (str): 基础 Playwright 配置（相对仓库根；browser 点必填）。
        spec (str): spec 文件（相对仓库根，与 config 同目录；browser 点必填）。
        test_title (str): Playwright 用例标题（``test()`` 的第一个参数；browser 点必填）。
        op (str): 运维动作名（``OPS`` 注册表；op 点必填）。
        requires (tuple[str, ...]): 需要的参数名（缺失→SKIP，环境适配）。
        produces (tuple[str, ...]): 产出的参数名（运行期注入；自动依赖边来源）。
        depends (tuple[str, ...]): 显式前置点 ID（须在声明序上先于本点）。
        timeout_ms (int | None): 按点超时（毫秒）；None 时浏览器点跟随 base 配置默认。
        on_failure (str): 失败处理策略（continue/abort/skip）。
    """

    id: str
    kind: str
    title: str
    config: str = ''
    spec: str = ''
    test_title: str = ''
    op: str = ''
    requires: tuple[str, ...] = ()
    produces: tuple[str, ...] = ()
    depends: tuple[str, ...] = ()
    timeout_ms: int | None = None
    on_failure: str = 'continue'


@dataclass(frozen=True)
class SuiteSpec:
    """套件的声明式形态（数据；执行单元见 ``runner.Suite``）。

    Args:
        param_declarations (Mapping[str, Mapping[str, str]]):
            套件声明的运行期参数（``produces``/``requires``
            可引用）：``参数名 → {'kind': str, 'description': str}``。宿主默认注册表
            之外的参数必须在此声明（插件域参数归属插件套件，宿主不内置）。
    """

    id: str
    title: str
    description: str
    points: tuple[PointSpec, ...]
    params: Mapping[str, Any] = field(default_factory=dict)
    param_declarations: Mapping[str, Mapping[str, str]] = field(default_factory=dict)


@dataclass(frozen=True)
class Suite:
    """验收套件执行单元：有序测试点序列。

    ``params`` 为套件级参数默认值（YAML 顶层 ``params:`` 声明），
    取值优先级**最低**（suite < profile < env < cli < run）：
    套件自带前置参数（如插件域套件必须启用所属插件），
    环境/profile/CLI 仍可按需覆盖。声明与执行合一后，
    ``points`` 直接复用 :class:`PointSpec`。
    """

    id: str
    title: str
    points: tuple[PointSpec, ...]
    description: str = ''
    params: Mapping[str, Any] = field(default_factory=dict)
    param_declarations: Mapping[str, Mapping[str, str]] = field(default_factory=dict)


def _point_from_yaml(raw: Mapping[str, Any], index: int) -> PointSpec:
    """把 YAML 中的单个测试点条目解析为 PointSpec。

    Args:
        raw: 原始条目映射。
        index: 条目序号，用于报错定位。

    Returns:
        测试点声明对象。

    Raises:
        ValueError: 缺 id、类型非法或 timeout_ms/on_failure 不合规时抛出。
    """
    if not isinstance(raw, dict) or not raw.get('id'):
        raise ValueError(f'测试点 #{index} 缺 id：{raw!r}')
    kind = str(raw.get('kind') or 'browser')
    if kind not in {'browser', 'op'}:
        raise ValueError(f'测试点 {raw["id"]} 类型非法：{kind!r}（browser | op）')
    timeout_raw = raw.get('timeout_ms')
    timeout_ms: int | None = None
    if timeout_raw is not None:
        if type(timeout_raw) is not int or timeout_raw <= 0:
            raise ValueError(f'测试点 {raw["id"]} timeout_ms 必须为正整数毫秒')
        timeout_ms = timeout_raw
    on_failure = str(raw.get('on_failure') or 'continue')
    if on_failure not in ON_FAILURE_POLICIES:
        raise ValueError(f'测试点 {raw["id"]} on_failure 非法：{on_failure!r}'
                         f'（{"/".join(ON_FAILURE_POLICIES)}）')
    as_tuple = lambda key: tuple(str(item) for item in (raw.get(key) or ()))  # noqa: E731
    return PointSpec(
        id=str(raw['id']),
        kind=kind,
        title=str(raw.get('title') or raw['id']),
        config=str(raw.get('config') or ''),
        spec=str(raw.get('spec') or ''),
        test_title=str(raw.get('test_title') or ''),
        op=str(raw.get('op') or ''),
        requires=as_tuple('requires'),
        produces=as_tuple('produces'),
        depends=as_tuple('depends'),
        timeout_ms=timeout_ms,
        on_failure=on_failure,
    )


def _param_declarations_from_yaml(payload: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    """解析套件 YAML 中的参数声明段。

    Args:
        payload: 套件 YAML 载荷。

    Returns:
        参数名到声明字段字典的映射。

    Raises:
        ValueError: 结构非映射或 kind 非法时抛出。
    """
    raw = payload.get('param_declarations') or {}
    if not isinstance(raw, dict):
        raise ValueError(f'param_declarations 必须是映射：{raw!r}')
    out: dict[str, dict[str, str]] = {}
    for name, spec in raw.items():
        if not isinstance(spec, dict):
            raise ValueError(f'param_declarations.{name} 必须是映射：{spec!r}')
        kind = str(spec.get('kind') or 'str')
        if kind not in {item.value for item in ParamKind}:
            raise ValueError(f'param_declarations.{name} kind 非法：{kind!r}')
        out[str(name)] = {
            'kind': kind,
            'description': str(spec.get('description') or ''),
        }
    return out


def spec_from_yaml(payload: Mapping[str, Any]) -> SuiteSpec:
    """把套件 YAML 载荷解析为套件声明。

    Args:
        payload: 套件 YAML 载荷。

    Returns:
        套件声明对象。

    Raises:
        ValueError: 含已废弃的 phases、缺测试点或字段非法时抛出。
    """
    if 'phases' in payload:
        raise ValueError(
            '套件 YAML 的 phases 已废弃：测试点模型改用 points（'
            '一个浏览器点 = 一条 Playwright 用例，见 src/acceptance/README.md）')
    points_raw = payload.get('points') or []
    if not points_raw:
        raise ValueError('套件无测试点（points 不能为空）')
    points = tuple(_point_from_yaml(item, index)
                   for index, item in enumerate(points_raw))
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
        points=points,
        params=params,
        param_declarations=_param_declarations_from_yaml(payload),
    )


def validate_suite(spec: SuiteSpec, base_registry: ParamRegistry) -> None:
    """校验套件声明一致性（未知引用/顺序/类型全部 fail-fast）。

    Args:
        base_registry (ParamRegistry): 宿主默认参数注册表（套件 param_declarations
            不得与其重名——重名意味着两套声明竞争同一参数语义）。

    Raises:
        ValueError: 声明非法。
    """
    known_params = set(base_registry.names()) | set(spec.param_declarations)
    if base_registry.names() and set(spec.param_declarations) & set(base_registry.names()):
        conflict = sorted(set(spec.param_declarations) & set(base_registry.names()))
        raise ValueError(f'套件 {spec.id} param_declarations 与宿主注册表重名：{conflict}')
    point_ids = [point.id for point in spec.points]
    if len(set(point_ids)) != len(point_ids):
        dup = sorted({item for item in point_ids if point_ids.count(item) > 1})
        raise ValueError(f'套件 {spec.id} 测试点 ID 重复：{dup}')
    index_of = {item: i for i, item in enumerate(point_ids)}
    for point in spec.points:
        if point.kind == 'browser':
            if not point.config:
                raise ValueError(f'浏览器点缺 config：{point.id}')
            if not point.spec:
                raise ValueError(f'浏览器点缺 spec：{point.id}')
            if not point.test_title:
                raise ValueError(f'浏览器点缺 test_title：{point.id}')
        elif point.kind == 'op':
            if point.op not in OPS:
                raise ValueError(f'op 点未注册：{point.op or point.id}'
                                 f'（可用：{", ".join(sorted(OPS))}）')
        for name in (*point.requires, *point.produces):
            if name not in known_params:
                raise ValueError(
                    f'测试点 {point.id} 引用未注册参数 {name}（requires/produces '
                    f'必须在宿主注册表或套件 param_declarations 中声明）')
        for dep in point.depends:
            if dep not in index_of:
                raise ValueError(f'测试点 {point.id} depends 引用未知点：{dep}')
            if index_of[dep] > index_of[point.id]:
                raise ValueError(
                    f'测试点 {point.id} 的前置 {dep} 声明在后：前置点必须声明在先'
                    f'（声明序 = 执行序，调度器不重排）')
        # 参数流依赖边同样要求方向：A produces p 且 B requires p ⇒ A 在 B 之前
        for other in spec.points:
            if other is point:
                continue
            shared = set(other.produces) & set(point.requires)
            if shared and index_of[other.id] > index_of[point.id]:
                raise ValueError(
                    f'参数流依赖方向非法：{other.id} 产出 {sorted(shared)} 供 '
                    f'{point.id} 使用，但 {other.id} 声明在后')
    for name in spec.params:
        if name not in known_params:
            raise ValueError(f'套件 {spec.id} params 含未注册参数：{name}')


def load_suite_yaml(path: Path, registry: ParamRegistry) -> Suite:
    """载入套件 YAML 文件（插件域套件 / ``--suite-file`` 临时套件）。"""
    payload = yaml.safe_load(Path(path).read_text(encoding='utf-8'))
    if not isinstance(payload, dict):
        raise ValueError(f'套件 YAML 顶层必须是映射：{path}')
    spec = spec_from_yaml(payload)
    validate_suite(spec, registry)
    return Suite(spec.id, spec.title, spec.points, spec.description,
                 params=dict(spec.params),
                 param_declarations=dict(spec.param_declarations))


def load_suite(path: Path | None, suite_id: str = 'host',
               registry: ParamRegistry | None = None) -> Suite:
    """载入套件：``path`` 为 YAML 文件；``None`` 时取内置宿主域套件。

    无 YAML 时只接受内置套件 ID，未知 ID 立即报错——静默回落 host 会把
    整轮验收跑错套件且报告名与实际不符（真实事件：``--suite
    training-core`` 被静默执行成 host 套件）。插件域套件由
    ``registry.discover`` 按双根约定发现。
    """
    from src.acceptance.profiles import build_default_registry
    reg = registry or build_default_registry()
    if path is not None:
        return load_suite_yaml(path, reg)
    if suite_id != 'host':
        raise ValueError(
            f'未知内置套件 ID：{suite_id!r}（内置仅有 "host"；插件域套件'
            f'由 acceptance suites 发现，或 --suite-file 指定插件目录内的 YAML）')
    spec = host_suite()
    validate_suite(spec, reg)
    return Suite(spec.id, spec.title, spec.points, spec.description,
                 params=dict(spec.params),
                 param_declarations=dict(spec.param_declarations))


def registry_with_suite(base_registry: ParamRegistry,
                        param_declarations: Mapping[str, Mapping[str, str]]
                        ) -> ParamRegistry:
    """克隆宿主注册表并注册套件声明的运行期参数（不改动原表）。

    套件域参数（插件 produces/requires 引用的资源 ID 等）只在套件内有效，
    注册表按套件合并；``build_default_registry()`` 每次新建，克隆无共享风险。
    """
    reg = ParamRegistry()
    for spec in base_registry.specs():
        reg.register(spec)
    for name, declaration in param_declarations.items():
        kind = ParamKind(str(declaration.get('kind') or 'str'))
        reg.add(name, kind, str(declaration.get('description') or ''),
                group='suite')
    return reg


#: 宿主域验收配置（相对仓库根）。宿主页面 spec 位于 web_develop 测试目录。
_HOST_BROWSER_CONFIG = 'web_develop/tests/e2e/acceptance/playwright.config.ts'
_HOST_SPEC_DIR = 'web_develop/tests/e2e/acceptance'


def _browser(point_id: str, title: str, spec_file: str, test_title: str,
             **kwargs: Any) -> PointSpec:
    """构造宿主域浏览器测试点（统一 config 与 spec 目录）。

    Args:
        point_id: 测试点 ID。
        title: 测试点标题。
        spec_file: spec 文件名。
        test_title: Playwright 用例标题。
        **kwargs: 透传给 PointSpec 的其他字段。

    Returns:
        浏览器类型测试点声明。
    """
    return PointSpec(id=point_id, kind='browser', title=title,
                     config=_HOST_BROWSER_CONFIG,
                     spec=f'{_HOST_SPEC_DIR}/{spec_file}',
                     test_title=test_title, **kwargs)


def host_suite() -> SuiteSpec:
    """内置宿主域套件：认证/用户/确认中心/节点/插件管理/降级演练。

    测试点与 spec 用例的对应由 ``test_title`` 维护（运行前 ``--list`` 对账）；
    环境缺参数时该点按跳过处理（runner 记原因），不视为失败。
    """
    return SuiteSpec(
        id='host',
        title='宿主域验收',
        description='认证/2FA、用户、确认中心（guard）、节点、插件管理与降级 UI',
        points=(
            _browser('auth_login', '管理员真实登录', 'auth.spec.ts',
                     '管理员真实登录进入面板（已绑定 2FA 时自动完成双因子）'),
            _browser('auth_bad_password', '错误口令拒绝', 'auth.spec.ts',
                     '错误口令被拒绝且停留在登录页'),
            _browser('users_list', '用户列表渲染', 'users.spec.ts',
                     '用户列表渲染且包含管理员',
                     requires=('admin_user_id',)),
            _browser('users_crud', '临时用户创建/删除闭环', 'users.spec.ts',
                     '临时用户创建/删除闭环（含搜索无结果空态）',
                     requires=('admin_user_id',)),
            _browser('users_roles', '角色账号供给（dev1/viewer1）', 'users.spec.ts',
                     '角色账号 dev1/viewer1 供给（幂等）且可登录',
                     requires=('admin_user_id',),
                     # 双账号创建+搜索+两次真实登录是重预算点：全新安装面板
                     # 高负载下创建段实测可达 90s+，默认 120s 预算会被挤占
                     # 到登录段导致误超时
                     timeout_ms=300_000),
            _browser('users_forbidden', '无权限访问用户管理 403', 'users.spec.ts',
                     '无 user.manage 权限的用户访问用户管理得 403',
                     requires=('admin_user_id',)),
            _browser('guard_pages', '确认中心页面渲染', 'guard.spec.ts',
                     '审批与确认页渲染：标题、关键 tab 与列表/空态',
                     requires=('admin_user_id',),
                     # 以一次真实 admin 登录开头：高负载下登录 POST 实测可
                     # 超 60s，base 120s 每测试预算会被登录段挤占（真实事件：
                     # guard_pages 登录 60s 窗口超时，失败快照已是登录后的
                     # admin shell）。四点同口径放宽到 300s
                     timeout_ms=300_000),
            _browser('guard_settings', '确认中心设置页可达', 'guard.spec.ts',
                     '审批与确认设置页对管理员可达（非 403/404）',
                     requires=('admin_user_id',), timeout_ms=300_000),
            _browser('guard_grant_lifecycle', '预授权发放与撤销深流', 'guard.spec.ts',
                     '预授权发放与撤销深流（API 发放 → UI 核验 → UI 撤销 → API 复核）',
                     requires=('admin_user_id', 'node_cpu_uuid'),
                     timeout_ms=300_000),
            _browser('guard_grant_forbidden', '预授权发放权限边界', 'guard.spec.ts',
                     '预授权发放权限边界（非管理员角色被拒 403）',
                     requires=('admin_user_id', 'node_cpu_uuid'),
                     timeout_ms=300_000),
            PointSpec(id='node_health', kind='op', title='节点接线健康检查',
                      op='node_health'),
            _browser('nodes_list', '节点列表与在线状态', 'nodes.spec.ts',
                     '节点列表渲染且 CPU 节点在线',
                     requires=('node_cpu_uuid',), depends=('node_health',)),
            _browser('plugins_list', '插件列表渲染', 'plugins.spec.ts',
                     '插件列表渲染且每行带状态标签'),
            _browser('plugins_search', '插件搜索过滤', 'plugins.spec.ts',
                     '搜索过滤命中与无匹配空态'),
            _browser('plugins_disable_confirm', '插件禁用确认对话框', 'plugins.spec.ts',
                     '禁用确认对话框：打开后取消，状态不变'),
            PointSpec(id='s3_degrade', kind='op', title='S3 降级演练',
                      op='s3_degrade'),
            _browser('s3_ui_available', 'S3 停止后面板可用', 'degradation.spec.ts',
                     'S3 停止后面板仍可用', depends=('s3_degrade',)),
            _browser('s3_degraded_notify', 'S3 降级通知链路', 'degradation.spec.ts',
                     '消息中心收到 S3 降级通知（域事件→通知链路，90s 轮询等待）',
                     depends=('s3_degrade',)),
            PointSpec(id='s3_recover', kind='op', title='S3 恢复', op='s3_recover',
                      depends=('s3_degrade',)),
            PointSpec(id='tdengine_degrade', kind='op', title='TDengine 降级演练',
                      op='tdengine_degrade'),
            _browser('tdengine_degraded_notify', 'TDengine 降级通知链路',
                     'degradation.spec.ts',
                     '消息中心收到 TDengine 降级通知（域事件→通知链路，90s 轮询等待）',
                     depends=('tdengine_degrade',)),
            PointSpec(id='tdengine_recover', kind='op', title='TDengine 恢复',
                      op='tdengine_recover', depends=('tdengine_degrade',)),
        ),
    )
