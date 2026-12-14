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
