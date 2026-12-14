"""套件声明加载：内置宿主域套件 + 插件域 YAML（离线单测）。"""
from __future__ import annotations

from pathlib import Path

import pytest

from src.acceptance.ops import OPS
from src.acceptance.runner import BrowserPhase, OpPhase
from src.acceptance.suites import host_suite, load_suite

_YAML = '''
id: training-core
title: Training 核心验收
description: 数据集/任务浏览器验收
phases:
  - kind: browser
    id: datasets
    title: 数据集上传与版本
    config: src/plugins/training/training-core/tests/frontend_playwright/playwright.config.ts
    grep: "@datasets"
    requires: [node_cpu_uuid]
  - kind: op
    id: s3_degrade
    title: S3 降级演练
'''


def test_host_suite_shape() -> None:
    suite = load_suite(None)
    assert suite.id == 'host'
    ids = [phase.id for phase in suite.phases]
    assert ids == ['auth', 'users', 'guard', 'node_health', 'nodes',
                   'plugins', 's3_degrade', 'degradation', 's3_recover']
    for phase in suite.phases:
        if phase.id in ('s3_degrade', 's3_recover', 'node_health'):
            assert isinstance(phase, OpPhase)
            assert phase.fn is OPS[phase.id]
        else:
            assert isinstance(phase, BrowserPhase)
            assert phase.config.endswith('acceptance/playwright.config.ts')
            assert phase.grep  # 每阶段都有 grep 标签
    # 环境适配声明：缺参数阶段应整体跳过
    by_id = {phase.id: phase for phase in suite.phases}
    assert by_id['users'].requires == ('admin_user_id',)
    # guard spec 当前只做登录与页面渲染（2FA 面板自适应），不消费 TOTP 种子
    assert by_id['guard'].requires == ('admin_user_id',)
    spec = host_suite()
    assert len(spec.phases) == 9


def test_load_suite_unknown_id_fails_fast() -> None:
    """未知内置套件 ID 必须显式报错：静默回落 host 会把整轮验收跑错
    套件（真实事件：--suite training-core 被静默执行成 host 套件）。"""
    with pytest.raises(ValueError, match='未知内置套件 ID'):
        load_suite(None, suite_id='training-core')
    # 默认仍为 host
    assert load_suite(None).id == 'host'


def test_yaml_suite_loads(tmp_path: Path) -> None:
    path = tmp_path / 'suite.yml'
    path.write_text(_YAML, encoding='utf-8')
    suite = load_suite(path)
    assert suite.id == 'training-core'
    assert suite.description == '数据集/任务浏览器验收'
    datasets, degrade = suite.phases
    assert isinstance(datasets, BrowserPhase)
    assert datasets.grep == '@datasets'
    assert datasets.requires == ('node_cpu_uuid',)
    assert isinstance(degrade, OpPhase)
    assert degrade.fn is OPS['s3_degrade']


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


def test_yaml_unknown_op_rejected(tmp_path: Path) -> None:
    path = tmp_path / 's.yml'
    path.write_text('id: x\ntitle: x\nphases:\n'
                    '  - kind: op\n    id: nope\n    op: nope\n',
                    encoding='utf-8')
    with pytest.raises(ValueError, match='未注册'):
        load_suite(path)


def test_yaml_unknown_kind_rejected(tmp_path: Path) -> None:
    path = tmp_path / 's.yml'
    path.write_text('id: x\ntitle: x\nphases:\n'
                    '  - kind: magic\n    id: a\n', encoding='utf-8')
    with pytest.raises(ValueError, match='未知阶段类型'):
        load_suite(path)


def test_yaml_empty_or_malformed_rejected(tmp_path: Path) -> None:
    path = tmp_path / 's.yml'
    path.write_text('id: x\ntitle: x\nphases: []\n', encoding='utf-8')
    with pytest.raises(ValueError, match='无阶段'):
        load_suite(path)
    path.write_text('id: x\ntitle: x\nphases:\n  - title: 无 id\n',
                    encoding='utf-8')
    with pytest.raises(ValueError, match='缺 id'):
        load_suite(path)
    path.write_text('- a\n', encoding='utf-8')
    with pytest.raises(ValueError, match='映射'):
        load_suite(path)


def test_yaml_browser_requires_config(tmp_path: Path) -> None:
    path = tmp_path / 's.yml'
    path.write_text('id: x\ntitle: x\nphases:\n'
                    '  - kind: browser\n    id: a\n', encoding='utf-8')
    with pytest.raises(ValueError, match='缺 config'):
        load_suite(path)
