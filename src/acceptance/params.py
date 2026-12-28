"""统一参数管理：声明式注册表、多源合并、派生联动、严格校验。

设计要点
========

- 每个参数是一个冻结的 :class:`ParamSpec`，集中声明在模块级注册表
  （:func:`build_default_registry`），不使用运行时反射扫描。
- 取值优先级（低→高）：``profile``（profile YAML/内置默认）< ``env``
  （``ACCEPTANCE_*`` 环境变量）< ``cli``（``--param k=v``）< ``run``
  （运行态文件回写的探测值）。显式指定的值永远覆盖探测值。
- ``derive`` 参数由依赖参数计算（联动）：依赖变化时整体重新解析即可，
  解析器按 ``depends_on`` 拓扑序求值，环会在校验期拒绝。
- ``discovery`` 参数只在未被显式指定时通过具名探测器自动填充，
  探测结果带来源标记落运行态文件，便于复核与复用。
- 敏感参数（password/secret）在展示与报告里恒以掩码输出。
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Mapping

import yaml

_NAME_RE = re.compile(r'^[a-z][a-z0-9_]{1,63}$')

#: 派生函数签名：接收当前解析视图，返回该参数取值。
DeriveFunc = Callable[["ResolutionView"], Any]


class ParamKind(str, Enum):
    """参数值类型。"""

    STR = 'str'
    INT = 'int'
    BOOL = 'bool'
    PASSWORD = 'password'
    SECRET = 'secret'


_SENSITIVE = frozenset({ParamKind.PASSWORD, ParamKind.SECRET})


def _coerce(kind: ParamKind, value: Any, name: str) -> Any:
    """按声明类型严格转换取值，拒绝歧义输入。"""
    if kind is ParamKind.STR:
        if type(value) is str:
            return value
        if value is None:
            return None
        raise ParamError(f'参数 {name} 期望字符串，得到 {type(value).__name__}')
    if kind is ParamKind.INT:
        if type(value) is bool:
            raise ParamError(f'参数 {name} 期望整数，得到布尔')
        if type(value) is int:
            return value
        if type(value) is str and re.fullmatch(r'-?\d+', value.strip()):
            return int(value.strip())
        raise ParamError(f'参数 {name} 期望整数，得到 {value!r}')
    if kind is ParamKind.BOOL:
        if type(value) is bool:
            return value
        if type(value) is str:
            lowered = value.strip().lower()
            if lowered in {'1', 'true', 'yes', 'on'}:
                return True
            if lowered in {'0', 'false', 'no', 'off'}:
                return False
        raise ParamError(f'参数 {name} 期望布尔，得到 {value!r}')
    # PASSWORD / SECRET 只接受非空字符串
    if type(value) is str and value:
        return value
    raise ParamError(f'参数 {name} 期望非空敏感字符串')


class ParamError(ValueError):
    """参数声明、取值或校验失败。"""


@dataclass(frozen=True)
class ParamSpec:
    """单个验收参数的声明。

    Args:
        name (str): 参数名（小写蛇形，注册表内唯一）。
        kind (ParamKind): 值类型；password/secret 展示时掩码。
        description (str): 中文说明（用于 ``acceptance env show`` 与文档）。
        default (Any): 内置默认值（profile 可覆盖）。
        required (bool): 解析后必须可用，否则整体报错。
        env_var (str | None): 承载该参数的环境变量名（通常为 ``ACCEPTANCE_*``）。
        choices (tuple[str, ...] | None): 枚举取值约束。
        pattern (re.Pattern[str] | None): 字符串正则约束。
        depends_on (tuple[str, ...]): 联动依赖的参数名；该参数只允许是派生参数。
        derive (DeriveFunc | None): 派生函数（仅当未显式取值时使用）。
        discovery (str | None): 具名探测器（仅当未显式取值且 required 或显式要求时执行）。
        optional_discovery (bool): 探测失败仅告警不阻断（非 required 参数默认 True）。
        group (str): 参数分组（展示用）。
    """

    name: str
    kind: ParamKind
    description: str
    default: Any = None
    required: bool = False
    env_var: str | None = None
    choices: tuple[str, ...] | None = None
    pattern: re.Pattern[str] | None = None
    depends_on: tuple[str, ...] = ()
    derive: DeriveFunc | None = None
    discovery: str | None = None
    optional_discovery: bool = True
    group: str = 'general'

    def __post_init__(self) -> None:
        """校验参数名合法性与默认值类型一致性。

        Raises:
            ParamError: 参数名非法或默认值与声明类型不符时抛出。
        """
        if not _NAME_RE.fullmatch(self.name):
            raise ParamError(f'参数名非法：{self.name!r}')
        if self.default is not None:
            _coerce(self.kind, self.default, self.name)


class ParamRegistry:
    """参数声明的显式注册表（禁止反射式收集）。"""

    def __init__(self) -> None:
        """初始化空注册表。"""
        self._specs: dict[str, ParamSpec] = {}

    def register(self, spec: ParamSpec) -> None:
        """注册一个参数声明。

        Args:
            spec: 参数声明对象。

        Raises:
            ParamError: 同名参数已注册时抛出。
        """
        if spec.name in self._specs:
            raise ParamError(f'参数重复注册：{spec.name}')
        self._specs[spec.name] = spec

    def add(self, name: str, kind: ParamKind = ParamKind.STR,
            description: str = '', **kwargs: Any) -> ParamSpec:
        """构造并注册一个参数声明。

        Args:
            name: 参数名。
            kind: 参数类型。
            description: 参数说明。
            **kwargs: 透传给 ParamSpec 的其他字段。

        Returns:
            已注册的参数声明对象。
        """
        spec = ParamSpec(name=name, kind=kind, description=description, **kwargs)
        self.register(spec)
        return spec

    def spec(self, name: str) -> ParamSpec:
        """按名称取出参数声明。

        Args:
            name: 参数名。

        Returns:
            对应的参数声明对象。

        Raises:
            ParamError: 参数未注册时抛出。
        """
        try:
            return self._specs[name]
        except KeyError as exc:
            raise ParamError(f'未注册的参数：{name}') from exc

    def specs(self) -> tuple[ParamSpec, ...]:
        """返回全部参数声明。

        Returns:
            参数声明元组。
        """
        return tuple(self._specs.values())

    def names(self) -> tuple[str, ...]:
        """返回全部参数名。

        Returns:
            参数名元组。
        """
        return tuple(self._specs)

    def validate(self) -> None:
        """校验声明一致性：依赖存在、无环、choices 与类型兼容。"""
        for spec in self._specs.values():
            for dep in spec.depends_on:
                if dep not in self._specs:
                    raise ParamError(f'参数 {spec.name} 依赖未注册参数 {dep}')
            if spec.choices is not None and spec.kind is not ParamKind.STR:
                raise ParamError(f'参数 {spec.name} 仅字符串类型可用 choices')
        # 拓扑序（Kahn），环即报错
        indegree = {name: len(spec.depends_on) for name, spec in self._specs.items()}
        dependents: dict[str, list[str]] = {name: [] for name in self._specs}
        for name, spec in self._specs.items():
            for dep in spec.depends_on:
                dependents[dep].append(name)
        queue = [name for name, degree in indegree.items() if degree == 0]
        visited = 0
        while queue:
            current = queue.pop()
            visited += 1
            for child in dependents[current]:
                indegree[child] -= 1
                if indegree[child] == 0:
                    queue.append(child)
        if visited != len(self._specs):
            cyclic = sorted(name for name, degree in indegree.items() if degree > 0)
            raise ParamError(f'参数依赖存在环：{cyclic}')


@dataclass(frozen=True)
class SourceStack:
    """五个取值来源，按优先级从低到高排列。"""

    suite: Mapping[str, Any] = field(default_factory=dict)
    profile: Mapping[str, Any] = field(default_factory=dict)
    env: Mapping[str, Any] = field(default_factory=dict)
    cli: Mapping[str, Any] = field(default_factory=dict)
    run: Mapping[str, Any] = field(default_factory=dict)

    def value_for(self, name: str) -> tuple[Any, str | None]:
        """返回 (取值, 来源名)；未在任何来源出现时 (None, None)。"""
        for source_name, source in (
                ('run', self.run), ('cli', self.cli),
                ('env', self.env), ('profile', self.profile),
                ('suite', self.suite)):
            if name in source:
                return source[name], source_name
        return None, None


class ResolutionView:
    """解析过程中的只读视图，供派生函数消费。"""

    def __init__(self, values: dict[str, Any]) -> None:
        """绑定底层取值字典。

        Args:
            values: 当前已解析取值。
        """
        self._values = values

    def get(self, name: str, default: Any = None) -> Any:
        """读取参数值，None 时返回默认值。

        Args:
            name: 参数名。
            default: 缺省返回值。

        Returns:
            参数值或默认值。
        """
        value = self._values.get(name)
        return default if value is None else value

    def has(self, name: str) -> bool:
        """判断参数是否已有非 None 取值。

        Args:
            name: 参数名。

        Returns:
            存在取值返回 True。
        """
        return self._values.get(name) is not None


@dataclass(frozen=True)
class ResolvedParams:
    """一次完整解析的产物：取值 + 来源 + 缺失清单。"""

    values: Mapping[str, Any]
    provenance: Mapping[str, str]
    warnings: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    sensitive: frozenset[str] = frozenset()

    def get(self, name: str, default: Any = None) -> Any:
        """读取参数值。

        Args:
            name: 参数名。
            default: 缺省返回值。

        Returns:
            参数值或默认值。

        Raises:
            KeyError: 参数在缺失清单内（必填未解析）时抛出。
        """
        if name in self.missing:
            raise KeyError(f'必填参数缺失：{name}')
        value = self.values.get(name)
        return default if value is None else value

    def get_int(self, name: str) -> int:
        """读取整数型参数值。

        Args:
            name: 参数名。

        Returns:
            整数值。

        Raises:
            ParamError: 解析结果不是整数时抛出。
        """
        value = self.get(name)
        if type(value) is not int:
            raise ParamError(f'参数 {name} 解析结果不是整数')
        return value

    def get_bool(self, name: str) -> bool:
        """读取布尔型参数值。

        Args:
            name: 参数名。

        Returns:
            布尔值。

        Raises:
            ParamError: 解析结果不是布尔时抛出。
        """
        value = self.get(name)
        if type(value) is not bool:
            raise ParamError(f'参数 {name} 解析结果不是布尔')
        return value

    def masked(self, registry: ParamRegistry) -> dict[str, Any]:
        """展示/报告用的脱敏副本。"""
        result: dict[str, Any] = {}
        for spec in registry.specs():
            name = spec.name
            if name in self.values and name not in self.missing:
                result[name] = '********' if spec.kind in _SENSITIVE else self.values[name]
        return result

    def to_dict(self, include_secrets: bool = True) -> dict[str, Any]:
        """运行态落盘形态；``include_secrets=False`` 时敏感值以掩码替换
        （仅用于可共享的副本，0600 私有文件应传 True）。"""
        result: dict[str, Any] = {}
        for name in sorted(self.values):
            if name in self.missing:
                continue
            value = self.values[name]
            if not include_secrets and name in self.sensitive:
                value = '********'
            result[name] = value
        return result


def inject_produced(params: ResolvedParams, point_id: str,
                    values: Mapping[str, Any],
                    registry: ParamRegistry) -> tuple[ResolvedParams, tuple[str, ...]]:
    """注入测试点运行期产出的参数值（来源 ``produced:<point_id>``）。

    优先级契约：运行期事实只覆盖**派生值/默认值/旧 produced 值**；
    显式来源（suite/profile/env/cli/run）与探测值（discovered:*）恒优先——
    注入冲突时告警并保留原值，防止测试点用产出覆盖环境配置。
    参数名必须在注册表中（未注册即 :class:`ParamError`，fail-fast）。

    Args:
        params (ResolvedParams): 当前解析结果。
        point_id (str): 产出方测试点 ID（记入 provenance 供追溯）。
        values (Mapping[str, Any]): 产出的参数名→值。
        registry (ParamRegistry): 参数注册表。

    Returns:
        (新解析结果, 告警清单)。
    """
    warnings: list[str] = []
    new_values = dict(params.values)
    new_provenance = dict(params.provenance)
    new_missing = set(params.missing)
    sensitive = set(params.sensitive)
    for name, value in values.items():
        spec = registry.spec(name)
        if value is None or (type(value) is str and not value.strip()):
            warnings.append(f'测试点 {point_id} 产出空值：{name}（不注入）')
            continue
        coerced = _coerce(spec.kind, value, name)
        old = new_provenance.get(name)
        if old is not None and not (
                old in {'derived', 'default'} or old.startswith('produced:')):
            warnings.append(
                f'produced 值未生效：参数 {name} 已有更高优先级来源（{old}），'
                f'测试点 {point_id} 的产出被丢弃')
            continue
        new_values[name] = coerced
        new_provenance[name] = f'produced:{point_id}'
        new_missing.discard(name)
        if spec.kind in _SENSITIVE:
            sensitive.add(name)
    return ResolvedParams(new_values, new_provenance, params.warnings,
                          tuple(sorted(new_missing)), frozenset(sensitive)), tuple(warnings)


def run_state_snapshot(params: ResolvedParams) -> dict[str, Any]:
    """可安全回灌 run 层的运行态副本：剔除缺失值与**真派生值**。

    run 层优先级高于 ``derive``；把上一轮派生结果当来源回灌会把联动钉死
    （真实冒烟：端口改绑 28444 后 ``gateway_mtls_local`` 仍是 28443，
    节点连错网关）。剔除以 provenance 为准：只剔除解析器算出来的值
    （``derived``）；派生参数被用户显式指定（cli/env/profile/run）时
    provenance 是显式来源，必须原样回灌——显式值本就应压过 ``derive``，
    按注册表一律剔除会把显式覆盖静默回退成派生值。
    """
    return {name: value for name, value in
            params.to_dict(include_secrets=True).items()
            if name not in params.missing
            and params.provenance.get(name) != 'derived'}


def _iter_topological(specs: Mapping[str, ParamSpec]) -> list[str]:
    """按依赖关系给出拓扑序（入度为 0 起算）。

    Args:
        specs: 参数声明映射。

    Returns:
        拓扑排序后的参数名列表；存在环时长度小于入参数量。
    """
    indegree = {name: len(spec.depends_on) for name, spec in specs.items()}
    dependents: dict[str, list[str]] = {name: [] for name in specs}
    for name, spec in specs.items():
        for dep in spec.depends_on:
            dependents[dep].append(name)
    queue = [name for name, degree in indegree.items() if degree == 0]
    order: list[str] = []
    while queue:
        current = queue.pop(0)
        order.append(current)
        for child in dependents[current]:
            indegree[child] -= 1
            if indegree[child] == 0:
                queue.append(child)
    return order


def resolve(
    registry: ParamRegistry,
    sources: SourceStack,
    probes: Mapping[str, Callable[["ResolutionView"], Any]] | None = None,
    require_discovery: tuple[str, ...] = (),
) -> ResolvedParams:
    """多源合并 + 探测自动填充 + 派生联动，返回完整解析结果。

    Args:
        probes (Mapping[str, Callable[[ResolutionView], Any]] | None):
            具名探测器（discovery 名 → 函数），函数接收当前解析视图。
        require_discovery (tuple[str, ...]): 必须成功探测的参数名（失败即报错，
            其余非 required 探测失败只告警）。
    """
    registry.validate()
    values: dict[str, Any] = {}
    provenance: dict[str, str] = {}
    warnings: list[str] = []
    view = ResolutionView(values)

    for name in _iter_topological({spec.name: spec for spec in registry.specs()}):
        spec = registry.spec(name)
        raw, source = sources.value_for(name)
        if raw is not None:
            values[name] = _coerce(spec.kind, raw, spec.name)
            provenance[name] = source or 'unknown'
            continue
        if spec.default is not None:
            values[name] = spec.default
            provenance[name] = 'default'
            continue
        if spec.derive is not None:
            try:
                values[name] = _coerce(spec.kind, spec.derive(view), spec.name)
            except (ParamError, KeyError, ValueError, TypeError) as exc:
                raise ParamError(f'派生参数 {spec.name} 计算失败：{exc}') from exc
            provenance[name] = 'derived'
            continue
        if spec.discovery is not None:
            probe = (probes or {}).get(spec.discovery)
            if probe is None:
                if spec.required or name in require_discovery:
                    raise ParamError(f'参数 {name} 需要探测器 {spec.discovery}，但未提供')
                continue
            try:
                discovered = probe(view)
            except Exception as exc:  # noqa: BLE001 - 探测失败按 required 语义处置
                if spec.required or name in require_discovery:
                    raise ParamError(f'探测 {name} 失败：{exc}') from exc
                warnings.append(f'探测 {name} 失败（非必需，跳过）：{exc}')
                continue
            if discovered is None:
                if spec.required or name in require_discovery:
                    raise ParamError(f'探测 {name} 未得到值')
                warnings.append(f'探测 {name} 未得到值（非必需，跳过）')
                continue
            values[name] = _coerce(spec.kind, discovered, spec.name)
            provenance[name] = f'discovered:{spec.discovery}'
            continue
        if spec.required or name in require_discovery:
            continue  # 记入 missing，统一报错
        # 非必需且无值：不写入 values

    # 约束校验 + 缺失汇总
    missing: list[str] = []
    missing_set = set()
    for spec in registry.specs():
        if spec.required and (values.get(spec.name) is None or spec.name not in values):
            missing.append(spec.name)
            missing_set.add(spec.name)
            continue
        value = values.get(spec.name)
        if value is None:
            continue
        if spec.choices is not None and value not in spec.choices:
            raise ParamError(f'参数 {spec.name} 取值 {value!r} 不在枚举 {spec.choices} 内')
        if spec.pattern is not None and type(value) is str and spec.pattern.fullmatch(value) is None:
            raise ParamError(f'参数 {spec.name} 取值 {value!r} 不匹配约束')
    sensitive = frozenset(
        spec.name for spec in registry.specs()
        if spec.kind in _SENSITIVE and spec.name in values and spec.name not in missing_set)
    return ResolvedParams(values, provenance, tuple(warnings),
                          tuple(sorted(missing)), sensitive)


def load_profile(path: str | os.PathLike[str]) -> dict[str, Any]:
    """读取 profile YAML（扁平键值或分组键值均可）。"""
    text = os.fspath(path)
    with open(text, 'r', encoding='utf-8') as handle:
        data = yaml.safe_load(handle)
    if data is None:
        return {}
    if type(data) is not dict:
        raise ParamError('profile 顶层必须是键值映射')
    flat: dict[str, Any] = {}
    for key, value in data.items():
        if not _NAME_RE.fullmatch(str(key)):
            raise ParamError(f'profile 键非法：{key!r}')
        if type(value) is dict:
            raise ParamError(f'profile 不支持嵌套分组键：{key}（请写扁平参数名）')
        flat[str(key)] = value
    return flat


def env_sources(registry: ParamRegistry, environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """从环境变量收集参数。

    优先使用 spec 显式声明的 ``env_var``；未声明者按
    ``ACCEPTANCE_`` + 参数名大写 的约定回退（设计契约：env 层
    以 ``ACCEPTANCE_*`` 承载全部参数）。
    """
    source = dict(os.environ if environ is None else environ)
    result: dict[str, Any] = {}
    for spec in registry.specs():
        name = spec.env_var or f'ACCEPTANCE_{spec.name.upper()}'
        if name in source:
            result[spec.name] = source[name]
    return result


def parse_cli_params(pairs: list[str]) -> dict[str, Any]:
    """解析 ``--param k=v`` 列表。"""
    result: dict[str, Any] = {}
    for pair in pairs:
        if '=' not in pair:
            raise ParamError(f'CLI 参数需 k=v 形态：{pair!r}')
        key, value = pair.split('=', 1)
        if not _NAME_RE.fullmatch(key):
            raise ParamError(f'CLI 参数名非法：{key!r}')
        result[key] = value
    return result
