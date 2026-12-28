"""套件声明加载与校验：内置宿主域套件 + 插件域 YAML（离线单测）。"""
from __future__ import annotations

from pathlib import Path

import pytest

from src.acceptance.ops import OPS
from src.acceptance.profiles import build_default_registry
from src.acceptance.suites import (
    ON_FAILURE_POLICIES, PointSpec, SuiteSpec, host_suite, load_suite,
    registry_with_suite, spec_from_yaml, validate_suite,
)


def _registry():
    """返回默认参数注册表。"""
    return build_default_registry()


_YAML = '''
id: training-core
title: Training 核心验收
description: 数据集/任务浏览器验收
points:
  - kind: browser
    id: datasets
    title: 数据集上传与版本
    config: src/plugins/training/training-core/tests/frontend_playwright/acceptance/playwright.config.ts
    spec: src/plugins/training/training-core/tests/frontend_playwright/acceptance/training-datasets-acceptance.spec.ts
    test_title: 数据集 tab 渲染（嵌入项目详情）
    requires: [node_cpu_uuid]
  - kind: op
    id: s3_degrade
    title: S3 降级演练
    op: s3_degrade
'''


def test_host_suite_shape() -> None:
    """验证内置宿主套件的测试点构成、前置声明与超时预算。"""
    suite = load_suite(None)
    assert suite.id == 'host'
    ids = [point.id for point in suite.points]
    assert ids == ['auth_login', 'auth_bad_password',
                   'users_list', 'users_crud', 'users_roles', 'users_forbidden',
                   'guard_pages', 'guard_settings',
                   'guard_grant_lifecycle', 'guard_grant_forbidden',
                   'node_health', 'nodes_list',
                   'plugins_list', 'plugins_search', 'plugins_disable_confirm',
                   's3_degrade', 's3_ui_available', 's3_degraded_notify',
                   's3_recover',
                   'tdengine_degrade', 'tdengine_degraded_notify',
                   'tdengine_recover']
    by_id = {point.id: point for point in suite.points}
    for point in suite.points:
        if point.kind == 'op':
            assert point.op in OPS
            assert point.op == point.id  # 运维动作名与点 ID 对齐
        else:
            assert point.config.endswith('acceptance/playwright.config.ts')
            assert point.spec.endswith('.spec.ts')
            assert point.test_title  # 每点都有对账用用例标题
    # 环境适配声明：缺参数点应整体跳过
    assert by_id['users_list'].requires == ('admin_user_id',)
    assert by_id['nodes_list'].requires == ('node_cpu_uuid',)
    assert by_id['nodes_list'].depends == ('node_health',)
    # 角色供给为重预算点（全新面板高负载下创建段可达 90s+）
    assert by_id['users_roles'].timeout_ms == 300_000
    # guard 四点均以真实 admin 登录开头：高负载下登录段实测可超 60s，
    # base 120s 每测试预算会被登录段挤占（真实事件：guard_pages 登录窗口
    # 超时而失败快照已是登录后 shell），预算统一放宽到 300s
    for guard_id in ('guard_pages', 'guard_settings',
                     'guard_grant_lifecycle', 'guard_grant_forbidden'):
        assert by_id[guard_id].timeout_ms == 300_000
    # 预授权深流：scope 绑定验收节点（运行期资源），需管理员与节点双参数
    assert by_id['guard_grant_lifecycle'].requires == \
        ('admin_user_id', 'node_cpu_uuid')
    assert by_id['guard_grant_forbidden'].requires == \
        ('admin_user_id', 'node_cpu_uuid')
    # 显式前置：降级操作 → 降级 UI 断言（非参数流依赖）
    assert by_id['s3_ui_available'].depends == ('s3_degrade',)
    assert by_id['s3_degraded_notify'].depends == ('s3_degrade',)
    assert by_id['s3_recover'].depends == ('s3_degrade',)
    # TDengine 降级演练同形（op 制造状态 → 通知断言/恢复）
    assert by_id['tdengine_degraded_notify'].depends == ('tdengine_degrade',)
    assert by_id['tdengine_recover'].depends == ('tdengine_degrade',)
    spec = host_suite()
    assert len(spec.points) == 22


def test_host_suite_validates() -> None:
    """内置套件必须通过自身校验（requires/depends 全部已注册且声明在先）。"""
    validate_suite(host_suite(), _registry())


def test_load_suite_unknown_id_fails_fast() -> None:
    """未知内置套件 ID 必须显式报错：静默回落 host 会把整轮验收跑错
    套件（真实事件：--suite training-core 被静默执行成 host 套件）。"""
    with pytest.raises(ValueError, match='未知内置套件 ID'):
        load_suite(None, suite_id='training-core')
    # 默认仍为 host
    assert load_suite(None).id == 'host'


def test_yaml_suite_loads(tmp_path: Path) -> None:
    """验证插件域 YAML 套件可被正确加载为套件声明。"""
    path = tmp_path / 'suite.yml'
    path.write_text(_YAML, encoding='utf-8')
    suite = load_suite(path)
    assert suite.id == 'training-core'
    assert suite.description == '数据集/任务浏览器验收'
    datasets, degrade = suite.points
    assert datasets.kind == 'browser'
    assert datasets.test_title == '数据集 tab 渲染（嵌入项目详情）'
    assert datasets.requires == ('node_cpu_uuid',)
    assert degrade.kind == 'op'
    assert degrade.op == 's3_degrade'


def test_yaml_suite_params_load_and_carry(tmp_path: Path) -> None:
    """套件级 params: 默认值解析并带入执行单元；缺省时为空。"""
    path = tmp_path / 'suite.yml'
    path.write_text(_YAML + 'params:\n'
                    '  plugins_to_enable: training-core\n'
                    '  node_cpu_mode: local\n', encoding='utf-8')
    suite = load_suite(path)
    assert suite.params == {'plugins_to_enable': 'training-core',
                            'node_cpu_mode': 'local'}
    # 无 params 块的套件默认为空（不影响既有 YAML）
    plain_path = tmp_path / 'plain.yml'
    plain_path.write_text(_YAML, encoding='utf-8')
    plain = load_suite(plain_path)
    assert plain.params == {}


def test_yaml_suite_params_malformed_rejected(tmp_path: Path) -> None:
    """params 非映射 / 嵌套分组键：fail-fast（套件是机器可读数据）。"""
    path = tmp_path / 's.yml'
    path.write_text(_YAML + 'params:\n  - a\n', encoding='utf-8')
    with pytest.raises(ValueError, match='params 必须是键值映射'):
        load_suite(path)
    path.write_text(_YAML + 'params:\n  group:\n    a: 1\n',
                    encoding='utf-8')
    with pytest.raises(ValueError, match='不支持嵌套分组键'):
        load_suite(path)


def test_yaml_suite_params_unknown_rejected(tmp_path: Path) -> None:
    """suite 层默认值只能落在已注册参数上：未知参数名 fail-fast。"""
    path = tmp_path / 's.yml'
    path.write_text(_YAML + 'params:\n  no_such_param: 1\n', encoding='utf-8')
    with pytest.raises(ValueError, match='params 含未注册参数'):
        load_suite(path)


def test_yaml_unknown_op_rejected(tmp_path: Path) -> None:
    """验证 YAML 中引用未注册运维动作时被拒绝。"""
    path = tmp_path / 's.yml'
    path.write_text('id: x\ntitle: x\npoints:\n'
                    '  - kind: op\n    id: nope\n    op: nope\n',
                    encoding='utf-8')
    with pytest.raises(ValueError, match='未注册'):
        load_suite(path)


def test_yaml_unknown_kind_rejected(tmp_path: Path) -> None:
    """验证 YAML 中非法测试点类型被拒绝。"""
    path = tmp_path / 's.yml'
    path.write_text('id: x\ntitle: x\npoints:\n'
                    '  - kind: magic\n    id: a\n', encoding='utf-8')
    with pytest.raises(ValueError, match='类型非法'):
        load_suite(path)


def test_yaml_phases_key_rejected(tmp_path: Path) -> None:
    """旧 phases 形态必须显式拒绝：静默兼容会让声明与执行漂移。"""
    path = tmp_path / 's.yml'
    path.write_text('id: x\ntitle: x\nphases:\n'
                    '  - id: a\n    kind: op\n    op: node_health\n',
                    encoding='utf-8')
    with pytest.raises(ValueError, match='phases 已废弃'):
        load_suite(path)


def test_yaml_empty_or_malformed_rejected(tmp_path: Path) -> None:
    """验证空测试点、缺 id 与非映射载荷均被拒绝。"""
    path = tmp_path / 's.yml'
    path.write_text('id: x\ntitle: x\npoints: []\n', encoding='utf-8')
    with pytest.raises(ValueError, match='无测试点'):
        load_suite(path)
    path.write_text('id: x\ntitle: x\npoints:\n  - title: 无 id\n',
                    encoding='utf-8')
    with pytest.raises(ValueError, match='缺 id'):
        load_suite(path)
    path.write_text('- a\n', encoding='utf-8')
    with pytest.raises(ValueError, match='映射'):
        load_suite(path)


def test_yaml_browser_requires_config_and_title(tmp_path: Path) -> None:
    """验证浏览器测试点必须同时具备 config、spec 与 test_title。"""
    path = tmp_path / 's.yml'
    path.write_text('id: x\ntitle: x\npoints:\n'
                    '  - kind: browser\n    id: a\n', encoding='utf-8')
    with pytest.raises(ValueError, match='缺 config'):
        load_suite(path)
    path.write_text('id: x\ntitle: x\npoints:\n'
                    '  - kind: browser\n    id: a\n'
                    '    config: c.ts\n', encoding='utf-8')
    with pytest.raises(ValueError, match='缺 spec'):
        load_suite(path)
    path.write_text('id: x\ntitle: x\npoints:\n'
                    '  - kind: browser\n    id: a\n'
                    '    config: c.ts\n    spec: s.spec.ts\n',
                    encoding='utf-8')
    with pytest.raises(ValueError, match='缺 test_title'):
        load_suite(path)


def test_yaml_on_failure_invalid_rejected(tmp_path: Path) -> None:
    """验证非法 on_failure 被拒绝且三种合法策略均可解析。"""
    path = tmp_path / 's.yml'
    path.write_text('id: x\ntitle: x\npoints:\n'
                    '  - id: a\n    kind: op\n    op: node_health\n'
                    '    on_failure: stop\n', encoding='utf-8')
    with pytest.raises(ValueError, match='on_failure 非法'):
        load_suite(path)
    # 三个合法策略均可解析（正向对照）
    for policy in ON_FAILURE_POLICIES:
        parsed = spec_from_yaml({'id': 'x', 'title': 'x',
                                 'points': [{'id': 'a', 'kind': 'op',
                                             'op': 'node_health',
                                             'on_failure': policy}]})
        assert parsed.points[0].on_failure == policy


def test_yaml_timeout_ms_must_be_positive_int(tmp_path: Path) -> None:
    """验证 timeout_ms 只接受正整数并正确保留合法值。"""
    for bad in (0, -1, '30000', 1.5):
        with pytest.raises(ValueError, match='timeout_ms'):
            spec_from_yaml({'id': 'x', 'title': 'x',
                            'points': [{'id': 'a', 'kind': 'op',
                                        'op': 'node_health',
                                        'timeout_ms': bad}]})
    point = spec_from_yaml({'id': 'x', 'title': 'x',
                            'points': [{'id': 'a', 'kind': 'op',
                                        'op': 'node_health',
                                        'timeout_ms': 60000}]})
    assert point.points[0].timeout_ms == 60000


def test_validate_suite_duplicate_point_ids() -> None:
    """验证套件内重复测试点 ID 被拒绝。"""
    spec = SuiteSpec(
        id='x', title='x', description='',
        points=(PointSpec('a', 'op', '甲', op='node_health'),
                PointSpec('a', 'op', '甲2', op='node_health')))
    with pytest.raises(ValueError, match='ID 重复'):
        validate_suite(spec, _registry())


def test_validate_suite_unknown_dep_rejected() -> None:
    """验证 depends 引用不存在的测试点时被拒绝。"""
    spec = SuiteSpec(
        id='x', title='x', description='',
        points=(PointSpec('a', 'op', '甲', op='node_health'),
                PointSpec('b', 'op', '乙', op='node_health',
                          depends=('ghost',))))
    with pytest.raises(ValueError, match='depends 引用未知点'):
        validate_suite(spec, _registry())


def test_validate_suite_dep_must_declare_first() -> None:
    """前置必须声明在先（声明序=执行序，环在此契约下构建期即被拒绝）。"""
    spec = SuiteSpec(
        id='x', title='x', description='',
        points=(PointSpec('a', 'op', '甲', op='node_health',
                          depends=('b',)),
                PointSpec('b', 'op', '乙', op='node_health')))
    with pytest.raises(ValueError, match='声明在先'):
        validate_suite(spec, _registry())


def test_validate_suite_param_flow_direction() -> None:
    """参数流依赖同样要求方向：产出方声明在消费方之后 → fail-fast。"""
    spec = SuiteSpec(
        id='x', title='x', description='',
        param_declarations={'res_id': {'kind': 'str', 'description': ''}},
        points=(PointSpec('consumer', 'op', '消费', op='node_health',
                          requires=('res_id',)),
                PointSpec('producer', 'op', '生产', op='node_health',
                          produces=('res_id',))))
    with pytest.raises(ValueError, match='参数流依赖方向非法'):
        validate_suite(spec, _registry())


def test_validate_suite_unknown_param_rejected() -> None:
    """requires/produces 引用未注册参数（宿主表与套件声明之外）→ fail-fast。"""
    spec = SuiteSpec(
        id='x', title='x', description='',
        points=(PointSpec('a', 'op', '甲', op='node_health',
                          requires=('no_such_param',)),))
    with pytest.raises(ValueError, match='未注册参数'):
        validate_suite(spec, _registry())


def test_registry_with_suite_merges_and_clones() -> None:
    """套件参数声明合并进克隆注册表：不污染宿主表，group=suite。"""
    base = _registry()
    merged = registry_with_suite(
        base, {'dataset_version_id': {'kind': 'str',
                                      'description': '数据集版本 UUID'}})
    assert 'dataset_version_id' in merged.names()
    assert 'dataset_version_id' not in base.names()
    spec = merged.spec('dataset_version_id')
    assert spec.group == 'suite'


def test_param_declarations_conflict_with_host_rejected(tmp_path: Path) -> None:
    """套件声明与宿主注册表重名 = 两套声明竞争同一参数语义，拒绝。"""
    path = tmp_path / 's.yml'
    path.write_text(_YAML + '\nparam_declarations:\n'
                    '  admin_username: {kind: str, description: 冲突}\n',
                    encoding='utf-8')
    with pytest.raises(ValueError, match='与宿主注册表重名'):
        load_suite(path)


def test_param_declarations_bad_kind_rejected() -> None:
    """param_declarations 的 kind 必须在 ParamKind 枚举内（YAML 解析期
    即 fail-fast，不进入执行期才暴露）。"""
    with pytest.raises(ValueError, match='kind 非法'):
        spec_from_yaml({
            'id': 'x', 'title': 'x',
            'points': [{'id': 'a', 'kind': 'op', 'op': 'node_health'}],
            'param_declarations': {'res_id': {'kind': 'wat'}},
        })
