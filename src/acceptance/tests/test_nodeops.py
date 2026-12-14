"""节点接线离线面：config.toml 渲染 / safe 开关解析 / 模式门禁。"""
from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

import pytest

from src.acceptance.evidence import RunContext
from src.acceptance.nodeops import (
    NodeOpsError,
    attach_nodes,
    parse_safe_flags,
    render_node_config,
)
from src.acceptance.params import ResolvedParams
from src.acceptance.profiles import build_default_registry


def _ctx(tmp_path: Path, params: ResolvedParams) -> RunContext:
    return RunContext(tmp_path / 'work', tmp_path / 'report',
                      params, build_default_registry())


def _params(**extra: Any) -> ResolvedParams:
    values: dict[str, Any] = {
        'node_cpu_mode': 'none',
        'node_gpu_mode': 'none',
        'work_dir': 'work/rt1',
    }
    values.update(extra)
    return ResolvedParams(values=values, provenance={}, missing=(),
                           sensitive=frozenset())


def test_render_node_config_roundtrip() -> None:
    text = render_node_config(
        server_host='10.0.0.5', server_port=28000,
        gateway_endpoint='10.0.0.5:28443', node_uuid='uuid-1',
        client_name='gpu-node-p4', bootstrap_token='bootstrap:token',
        safe_flags={'execute_command': 'true', 'docker_manager': 'false'},
        signing_descriptor='mldsa87:abcdef:QUJD',
        s3_public_endpoint='10.0.0.5:29000',
        host_data_root='/var/tmp/rt1-gpu/data',
    )
    doc = tomllib.loads(text)
    server = doc['server']
    assert server['server_host'] == '10.0.0.5'
    assert server['server_port'] == 28000
    assert server['enable_SSL'] is False
    assert server['gateway_grpc_endpoint'] == '10.0.0.5:28443'
    assert server['node_uuid'] == 'uuid-1'
    assert server['client_token'] == ''
    assert server['bootstrap_token'] == 'bootstrap:token'
    assert server['require_mtls'] is True
    assert server['re_connect'] is True
    safe = doc['safe']
    assert safe['execute_command'] is True
    assert safe['docker_manager'] is False
    assert safe['trusted_download_hosts'] == '10.0.0.5:29000'
    assert safe['allow_insecure_trusted_download_http'] is True
    assert safe['host_data_root'] == '/var/tmp/rt1-gpu/data'
    assert doc['plugin_runtime']['trusted_signing_keys'] == ['mldsa87:abcdef:QUJD']


def test_render_node_config_escapes_toml_strings() -> None:
    text = render_node_config(
        server_host='h"ost\\x', server_port=1, gateway_endpoint='g',
        node_uuid='u', client_name='n', bootstrap_token='t',
        safe_flags={}, signing_descriptor='mldsa87:aa:bb',
        s3_public_endpoint='s',
    )
    doc = tomllib.loads(text)
    assert doc['server']['server_host'] == 'h"ost\\x'


def test_parse_safe_flags() -> None:
    assert parse_safe_flags('a=true, b=false') == {'a': 'true', 'b': 'false'}
    assert parse_safe_flags('') == {}
    with pytest.raises(NodeOpsError, match='k=v'):
        parse_safe_flags('just_flag')
    with pytest.raises(NodeOpsError, match='true/false'):
        parse_safe_flags('a=yes')
    with pytest.raises(NodeOpsError, match='键非法'):
        parse_safe_flags('a-b=true')


def test_attach_nodes_all_none(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, _params())
    assert attach_nodes(ctx, _params()) == '节点未接线（cpu/gpu 模式均为 none）'


def test_attach_nodes_invalid_mode_rejected(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, _params())
    with pytest.raises(NodeOpsError, match='模式非法'):
        attach_nodes(ctx, _params(node_cpu_mode='docker'))


def test_attach_gpu_requires_stack_receipt(tmp_path: Path) -> None:
    # 无栈回执（django 容器名缺失）时接线必须 fail-fast，不得静默继续
    params = _params(node_gpu_mode='ssh')
    with pytest.raises(NodeOpsError, match='django'):
        attach_nodes(_ctx(tmp_path, params), params)


def test_attach_nodes_none_mode_needs_no_receipt(tmp_path: Path) -> None:
    # 反向对照：模式全 none 不触发签名描述符获取（无需栈）
    params = _params()
    attach_nodes(_ctx(tmp_path, params), params)  # 不抛异常即通过


# ── node_health（浏览器验收前的接线健康检查）────────────────────


class _FakeHealthClient:
    """_panel_client 替换：node_uuid_by_name/node_online 脚本化。"""

    def __init__(self, uuid: str | None, online: bool) -> None:
        self._uuid = uuid
        self._online = online

    def login(self, username: str, password: str,
              device_name: str = '') -> int:
        return 1

    def node_uuid_by_name(self, name: str) -> str | None:
        return self._uuid

    def node_online(self, uuid: str) -> bool:
        return self._online

    def close(self) -> None:
        return None


def test_node_health_all_none_skips(tmp_path: Path,
                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """模式全 none：直接跳过，不触达面板（无需栈）。"""
    import src.acceptance.nodeops as nodeops_mod

    params = _params()

    def _boom(params_: ResolvedParams) -> Any:
        raise AssertionError('不应触达面板')

    monkeypatch.setattr(nodeops_mod, '_panel_client', _boom)
    assert nodeops_mod.node_health(
        _ctx(tmp_path, params), params) == '跳过节点健康检查（cpu/gpu 模式均为 none）'


def test_node_health_online(tmp_path: Path,
                            monkeypatch: pytest.MonkeyPatch) -> None:
    import src.acceptance.nodeops as nodeops_mod

    params = _params(node_cpu_mode='local', node_cpu_name='cpu-node-mac',
                     node_cpu_run_dir=str(tmp_path / 'node-run'))
    monkeypatch.setattr(nodeops_mod, '_panel_client',
                        lambda p: _FakeHealthClient('uuid-1', True))
    assert nodeops_mod.node_health(_ctx(tmp_path, params), params) == \
        '1 个节点在线'


def test_node_health_offline_raises_with_log_tail(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """离线 fail-fast：消息含进程状态与 node.log 尾部（根因显性化，
    浏览器阶段不再 30 秒超时后只留断言失败）。"""
    import os
    import src.acceptance.nodeops as nodeops_mod

    run_dir = tmp_path / 'node-run'
    run_dir.mkdir()
    (run_dir / 'node.pid').write_text(str(os.getpid()), encoding='utf-8')
    (run_dir / 'node.log').write_text(
        'line1\nmTLS handshake failed\n', encoding='utf-8')
    params = _params(node_cpu_mode='local', node_cpu_name='cpu-node-mac',
                     node_cpu_run_dir=str(run_dir))
    monkeypatch.setattr(nodeops_mod, '_panel_client',
                        lambda p: _FakeHealthClient('uuid-1', False))
    with pytest.raises(NodeOpsError) as exc_info:
        nodeops_mod.node_health(_ctx(tmp_path, params), params)
    msg = str(exc_info.value)
    assert 'cpu 节点离线' in msg
    assert f'进程 {os.getpid()} 存活' in msg
    assert 'mTLS handshake failed' in msg


def test_node_health_offline_dead_process_hint(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """进程已死：提示「未运行」（无 pid 文件/进程不存在两种形态）。"""
    import src.acceptance.nodeops as nodeops_mod

    run_dir = tmp_path / 'node-run'
    run_dir.mkdir()
    params = _params(node_cpu_mode='local', node_cpu_name='cpu-node-mac',
                     node_cpu_run_dir=str(run_dir))
    monkeypatch.setattr(nodeops_mod, '_panel_client',
                        lambda p: _FakeHealthClient('uuid-1', False))
    with pytest.raises(NodeOpsError) as exc_info:
        nodeops_mod.node_health(_ctx(tmp_path, params), params)
    assert '无 pid 文件' in str(exc_info.value)


def test_node_health_missing_node_raises(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import src.acceptance.nodeops as nodeops_mod

    params = _params(node_cpu_mode='local', node_cpu_name='cpu-node-mac',
                     node_cpu_run_dir=str(tmp_path / 'node-run'))
    monkeypatch.setattr(nodeops_mod, '_panel_client',
                        lambda p: _FakeHealthClient(None, False))
    with pytest.raises(NodeOpsError, match='不存在'):
        nodeops_mod.node_health(_ctx(tmp_path, params), params)


def test_node_health_invalid_mode_rejected(tmp_path: Path) -> None:
    import src.acceptance.nodeops as nodeops_mod

    params = _params(node_cpu_mode='docker')
    with pytest.raises(NodeOpsError, match='模式非法'):
        nodeops_mod.node_health(_ctx(tmp_path, params), params)
