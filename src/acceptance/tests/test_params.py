"""参数注册表 / 多源解析 / 派生联动 / 脱敏（离线单测）。"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Any

import pytest

from src.acceptance.params import (
    ParamError,
    ParamKind,
    ParamRegistry,
    ResolvedParams,
    SourceStack,
    env_sources,
    load_profile,
    parse_cli_params,
    resolve,
)


def _registry() -> ParamRegistry:
    """构造覆盖各类型与派生关系的最小注册表。"""
    reg = ParamRegistry()
    reg.add('aa', ParamKind.STR, '字符串', default='x')
    reg.add('bb', ParamKind.INT, '整数', default=1)
    reg.add('cc', ParamKind.BOOL, '布尔', default=False)
    reg.add('dd', ParamKind.PASSWORD, '口令', required=True)
    reg.add('ee', ParamKind.STR, '派生', depends_on=('aa',),
            derive=lambda view: f'{view.get("aa")}-e')
    return reg


def _resolve(reg: ParamRegistry | None = None,
             **sources: object) -> ResolvedParams:
    """按给定来源执行一次参数解析。"""
    return resolve(reg or _registry(), SourceStack(**sources))  # type: ignore[arg-type]


def test_param_name_validation() -> None:
    """验证非法参数名（大写、数字开头、过长、连字符、过短）被拒绝。"""
    reg = ParamRegistry()
    for bad in ('A', '1a', 'a' * 65, 'a-b', 'a'):
        with pytest.raises(ParamError):
            reg.add(bad, ParamKind.STR, 'bad')


def test_duplicate_registration_rejected() -> None:
    """验证同名参数重复注册被拒绝。"""
    reg = _registry()
    with pytest.raises(ParamError, match='重复注册'):
        reg.add('aa', ParamKind.STR, 'dup')


def test_precedence_run_over_cli_over_env_over_profile() -> None:
    """验证来源优先级：run > cli > env > profile > 默认值。"""
    params = _resolve(profile={'aa': 'p'}, env={'aa': 'e'}, cli={'aa': 'c'},
                      run={'aa': 'r'})
    assert params.values['aa'] == 'r'
    assert params.provenance['aa'] == 'run'
    assert _resolve(profile={'aa': 'p'}, env={'aa': 'e'}, cli={'aa': 'c'}).values['aa'] == 'c'
    assert _resolve(profile={'aa': 'p'}, env={'aa': 'e'}).values['aa'] == 'e'
    assert _resolve(profile={'aa': 'p'}).values['aa'] == 'p'
    assert _resolve().values['aa'] == 'x'
    assert _resolve().provenance['aa'] == 'default'


def test_derive_follows_dependency_in_topo_order() -> None:
    """验证派生值按拓扑序跟随依赖，且显式取值优先。"""
    params = _resolve(cli={'aa': 'z'})
    assert params.values['ee'] == 'z-e'
    assert params.provenance['ee'] == 'derived'
    # 显式取值优先于派生
    assert _resolve(cli={'ee': 'manual'}).values['ee'] == 'manual'


def test_coercion_strictness() -> None:
    """验证类型强制转换的严格性：合法文本可转，跨类型拒绝。"""
    assert _resolve(cli={'bb': '42'}).values['bb'] == 42
    assert _resolve(cli={'cc': 'yes'}).values['cc'] is True
    assert _resolve(run={'bb': 7}).values['bb'] == 7
    with pytest.raises(ParamError):
        _resolve(cli={'bb': '4x'})
    with pytest.raises(ParamError, match='布尔'):
        _resolve(run={'bb': True})  # 布尔不是整数
    with pytest.raises(ParamError, match='字符串'):
        _resolve(run={'aa': 3})  # int 不是字符串


def test_password_requires_nonempty_and_missing_semantics() -> None:
    """验证口令参数非空约束、敏感标记与缺失读取语义。"""
    params = _resolve(cli={'dd': 's3cr3t'})
    assert 'dd' not in params.missing
    assert params.sensitive == frozenset({'dd'})
    missing = _resolve()
    assert 'dd' in missing.missing
    with pytest.raises(KeyError):
        missing.get('dd')
    with pytest.raises(ParamError):
        _resolve(cli={'dd': ''})


def test_choices_and_pattern_constraints() -> None:
    """验证枚举与正则约束在解析期生效。"""
    reg = ParamRegistry()
    reg.add('mode', ParamKind.STR, '模式', choices=('local', 'none'))
    reg.add('name', ParamKind.STR, '名', pattern=re.compile(r'[a-z]+'))
    assert resolve(reg, SourceStack(cli={'mode': 'local', 'name': 'ok'})).values['mode'] == 'local'
    with pytest.raises(ParamError, match='枚举'):
        resolve(reg, SourceStack(cli={'mode': 'ssh'}))
    with pytest.raises(ParamError, match='约束'):
        resolve(reg, SourceStack(cli={'name': 'Bad_Name'}))


def test_validation_missing_dependency_and_cycle() -> None:
    """验证未注册依赖与依赖环在校验期被拒绝。"""
    reg = ParamRegistry()
    reg.add('xx', ParamKind.STR, 'x', depends_on=('zz',))
    with pytest.raises(ParamError, match='依赖未注册'):
        reg.validate()
    reg2 = ParamRegistry()
    reg2.add('pp', ParamKind.STR, 'p', depends_on=('qq',))
    reg2.add('qq', ParamKind.STR, 'q', depends_on=('pp',))
    with pytest.raises(ParamError, match='环'):
        reg2.validate()


def test_discovery_only_when_not_explicit() -> None:
    """验证探测仅在无显式取值时生效，且显式值优先。"""
    reg = ParamRegistry()
    reg.add('xx', ParamKind.STR, '探测值', discovery='probe_x')
    probes = {'probe_x': lambda view: 'ok'}
    params = resolve(reg, SourceStack(), probes=probes)
    assert params.values['xx'] == 'ok'
    assert params.provenance['xx'] == 'discovered:probe_x'
    # 显式值覆盖探测
    explicit = resolve(reg, SourceStack(cli={'xx': 'manual'}), probes=probes)
    assert explicit.values['xx'] == 'manual'
    assert explicit.provenance['xx'] == 'cli'


def test_discovery_failure_semantics() -> None:
    """验证探测失败的语义：非必需仅告警，必需则报错。"""
    def boom(view: Any) -> Any:
        """替身探测器：总是抛出异常。"""
        raise RuntimeError('boom')

    reg = ParamRegistry()
    reg.add('xx', ParamKind.STR, '非必需探测', discovery='probe_x')
    params = resolve(reg, SourceStack(), probes={'probe_x': boom})
    assert params.values.get('xx') is None
    assert any('boom' in warning for warning in params.warnings)

    reg_required = ParamRegistry()
    reg_required.add('yy', ParamKind.STR, '必需探测', discovery='probe_y', required=True)
    with pytest.raises(ParamError, match='未得到值'):
        resolve(reg_required, SourceStack(),
                probes={'probe_y': lambda view: None})
    with pytest.raises(ParamError, match='未提供'):
        resolve(reg_required, SourceStack())


def test_masked_and_to_dict_secrets() -> None:
    """验证敏感参数的脱敏副本与序列化开关行为。"""
    reg = _registry()
    params = ResolvedParams(
        values={'aa': 'v', 'dd': 's3cr3t'}, provenance={'aa': 'cli', 'dd': 'cli'},
        sensitive=frozenset({'dd'}))
    masked = params.masked(reg)
    assert masked['dd'] == '********'
    assert masked['aa'] == 'v'
    assert params.to_dict()['dd'] == 's3cr3t'
    assert params.to_dict(include_secrets=False)['dd'] == '********'


def test_parse_cli_params() -> None:
    """验证 k=v 命令行参数解析及非法形态拒绝。"""
    assert parse_cli_params(['kk=v', 'k2=v=2']) == {'kk': 'v', 'k2': 'v=2'}
    with pytest.raises(ParamError):
        parse_cli_params(['kk'])
    with pytest.raises(ParamError):
        parse_cli_params(['KK=1'])


def test_load_profile_shapes() -> None:
    """验证 profile YAML 的合法形态解析与嵌套/非映射拒绝。"""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'p.yml'
        path.write_text('aa: 1\nbb: x\n', encoding='utf-8')
        assert load_profile(path) == {'aa': 1, 'bb': 'x'}
        path.write_text('grp:\n  a: 1\n', encoding='utf-8')
        with pytest.raises(ParamError, match='嵌套'):
            load_profile(path)
        path.write_text('- a\n', encoding='utf-8')
        with pytest.raises(ParamError, match='映射'):
            load_profile(path)


def test_env_sources_convention_and_explicit() -> None:
    """验证环境变量来源的约定回退与显式 env_var 优先。"""
    reg = _registry()
    # 约定回退：ACCEPTANCE_<名大写>
    assert env_sources(reg, {'ACCEPTANCE_AA': '1'}) == {'aa': '1'}
    # 显式 env_var 优先
    reg2 = ParamRegistry()
    reg2.add('aa', ParamKind.STR, 'a', env_var='CUSTOM_AA')
    assert env_sources(reg2, {'CUSTOM_AA': 'y', 'ACCEPTANCE_AA': 'z'}) == {'aa': 'y'}
    # 未声明且无约定值 → 空
    assert env_sources(reg2, {}) == {}
