"""源码归档端口的 SSH 凭据处理、Git 元数据校验与出口白名单测试。"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest


def test_source_archive_gateway_binds_owner_and_rejects_forged_fields(monkeypatch):
    """验证网关绑定当前插件身份，拒绝伪造字段、未声明出口与敌对回调对象。"""
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from src.apps.plugin.core import source_archive_adapter

    calls = []
    context = SimpleNamespace(capability_set=None, permissions=['plugin.source.archive.create', 'plugin.storage.write'])
    gateway = PluginCapabilityGateway(SimpleNamespace(plugin_id='example', context=context), {'network': {'egress': [{'name': 'source', 'hosts': ['git.example.test']}]}})
    monkeypatch.setattr(gateway, '_trusted_invocation_identity', lambda: SimpleNamespace(source='worker'))
    monkeypatch.setattr(source_archive_adapter, 'default_source_archive_port_adapter', lambda **options: SimpleNamespace(create_git_archive=lambda request: calls.append(request) or 'result'))
    values = {'object_prefix': 'source', 'repository_url': 'https://git.example.test/repo.git',
              'ref': 'main', 'egress': 'source', 'credential_namespace': '', 'credential_key': ''}
    assert gateway.call('source_archive.create_git', values) == 'result'
    assert calls[0].plugin_id == 'example'
    with pytest.raises(ValueError):
        gateway.call('source_archive.create_git', {**values, 'plugin_id': 'foreign'})
    with pytest.raises(PermissionError):
        gateway.call('source_archive.create_git', {**values, 'egress': 'undeclared'})
    class HostileDict(dict):
        """在 values() 被调用时即断言失败，用于探测宿主是否回调插件对象。"""

        def values(self):
            """宿主读取 values() 即视为回调插件对象，立即断言失败。"""
            raise AssertionError('插件回调不应在宿主执行')
    with pytest.raises(ValueError):
        gateway.call('source_archive.create_git', HostileDict(values))
    class HostileString(str):
        """在 __hash__ 被调用时即断言失败，用于探测宿主是否哈希插件对象。"""

        def __hash__(self):
            """宿主哈希该字符串即视为回调插件对象，立即断言失败。"""
            raise AssertionError('插件回调不应在宿主执行')
    with pytest.raises(ValueError):
        gateway.call('source_archive.create_git', {**values, 'ref': HostileString('main')})
    context.permissions = ['plugin.storage.write']
    with pytest.raises(PermissionError):
        gateway.call('source_archive.create_git', values)
    assert len(calls) == 1
    context.permissions = ['plugin.source.archive.create', 'plugin.storage.write']
    monkeypatch.setattr(gateway, '_trusted_invocation_identity', lambda: SimpleNamespace(source='http'))
    with pytest.raises(PermissionError):
        gateway.call('source_archive.create_git', values)
    assert len(calls) == 1


@pytest.mark.parametrize('values', [
    {'commit_subject': 'bad\x00subject'}, {'commit_author': 'bad\nauthor'},
    {'committed_at': '2026-10-23T09:00:00'}, {'committed_at': 'invalid'},
    {'commit_subject': 'x' * 1001}, {'commit_author': 'x' * 256},
    {'committed_at': None}, {'committed_at': False}, {'committed_at': 0},
    *({field: 'bad' + character} for field in ('commit_subject', 'commit_author') for character in ('\x7f', '\x80', '\x9b')),
])
def test_source_archive_rejects_invalid_commit_metadata(values):
    """验证归档结果拒绝含控制字符、超长或类型非法的提交元数据。"""
    from src.apps.plugin.ports.source_archive import SourceArchiveResult

    with pytest.raises(ValueError):
        SourceArchiveResult(object_key='source.tar.gz', commit_sha='a' * 40,
                            content_hash='b' * 64, size_bytes=1, **values)


def test_archive_reads_head_commit_metadata_without_email_and_normalizes_tabs(monkeypatch):
    """验证读取 HEAD 提交元数据时不含邮箱字段，且制表符被规范化为空格。"""
    from src.apps.plugin.core import source_archive_adapter as adapter
    from src.apps.plugin.ports.source_archive import GitSourceArchiveRequest

    commands = []

    def git(args, **options):
        """记录 git 调用并校验固定的安全 git 配置，按参数返回预设输出。"""
        commands.append(args)
        environment = options['environment']
        assert environment['GIT_CONFIG_VALUE_0'] == 'false'
        assert environment['GIT_CONFIG_VALUE_1'] == ''
        assert environment['GIT_CONFIG_VALUE_2'] == 'git.example.test:443:93.184.216.34'
        if args == ('rev-parse', 'HEAD'):
            return 'a' * 40
        if args[0] == 'show':
            return '\0'.join(('fix:\thandle empty batch', 'Example Author', '2026-10-23T09:00:00+08:00'))
        return ''

    monkeypatch.setattr(adapter, '_run_git', git)
    monkeypatch.setattr(adapter, '_archive_worktree', lambda root, path: path.write_bytes(b'archive'))
    monkeypatch.setattr(adapter, 'upload_file_to_s3', lambda *args, **kwargs: True)
    monkeypatch.setattr(adapter, 'resolve_network_target', lambda *args: ('93.184.216.34',))
    result = adapter.SourceArchivePortAdapter(egress_definition={'schemes': ['https']}).create_git_archive(GitSourceArchiveRequest(
        plugin_id='example', object_prefix='source', repository_url='https://git.example.test/repo.git', ref='main', egress='source',
    ))
    assert result.commit_subject == 'fix: handle empty batch'
    assert result.commit_author == 'Example Author'
    assert result.committed_at == '2026-10-23T09:00:00+08:00'
    assert ('show', '-s', '--format=%s%x00%an%x00%cI', 'HEAD') in commands


@pytest.mark.parametrize('address', ['127.0.0.1', '169.254.169.254', '10.0.0.1', '::1'])
def test_source_network_target_returns_resolved_address_without_ip_class_checks(monkeypatch, address):
    """声明式目标只做 scheme/host/port 白名单校验，不再按 IP 归属拦截。

    本地与内网部署的服务主机（容器服务名、私网域名）本就解析到私网/回环地址，
    对解析结果再做私网判定会让托管仓库、内网对象存储等场景全部不可用。
    调用方仍通过 hosts / ports / schemes 白名单限定可访问目标。
    """
    from src.apps.plugin.core import network_policy

    monkeypatch.setattr(network_policy.socket, 'getaddrinfo', lambda *args, **kwargs: [(2, 1, 6, '', (address, 443))])
    policy = network_policy.NetworkRequestPolicy(schemes=('https',), hosts=('git.example.test',), ports=(443,))
    assert network_policy.resolve_network_target('https', 'git.example.test', 443, policy) == (address,)


def test_source_network_target_binds_declared_host_port_scheme_and_resolved_address(monkeypatch):
    """验证目标解析绑定声明的主机、端口与协议，并返回固定的解析地址。"""
    from src.apps.plugin.core import network_policy

    monkeypatch.setattr(network_policy.socket, 'getaddrinfo', lambda *args, **kwargs: [(2, 1, 6, '', ('93.184.216.34', 443))])
    policy = network_policy.NetworkRequestPolicy(schemes=('https',), hosts=('git.example.test',), ports=(443,))
    assert network_policy.resolve_network_target('https', 'git.example.test', 443, policy) == ('93.184.216.34',)
    for scheme, host, port in [('http', 'git.example.test', 443), ('https', 'foreign.test', 443), ('https', 'git.example.test', 444)]:
        with pytest.raises(PermissionError):
            network_policy.resolve_network_target(scheme, host, port, policy)


def test_source_archive_accepts_only_git_user_for_ssh_urls():
    """验证 SSH 仓库地址只接受 git 用户，且拒绝命令注入形态的地址。"""
    from src.apps.plugin.core.source_archive_adapter import _validate_repository_url

    assert (
        _validate_repository_url("ssh://git@git.example.test:2222/team/repo.git")
        == "ssh://git@git.example.test:2222/team/repo.git"
    )
    with pytest.raises(ValueError):
        _validate_repository_url("ssh://root@git.example.test/team/repo.git")
    with pytest.raises(ValueError):
        _validate_repository_url("https://git@git.example.test/team/repo.git")
    with pytest.raises(ValueError):
        _validate_repository_url('ssh://git@bad$(command).example/repo.git')


def test_explicit_loopback_egress_keeps_pinned_dns_and_host_key_checks(monkeypatch):
    """验证显式回环出口仍固定 DNS 解析结果并强制严格主机密钥校验。"""
    from pathlib import Path
    from src.apps.plugin.core import source_archive_adapter as adapter
    from src.apps.plugin.core import network_policy
    from src.apps.plugin.ports.source_archive import GitSourceArchiveRequest

    monkeypatch.setattr(network_policy.socket, 'getaddrinfo', lambda *_args, **_kwargs: [
        (10, 1, 6, '', ('::1', 443, 0, 0)), (2, 1, 6, '', ('127.0.0.1', 443)),
    ])
    port = adapter.SourceArchivePortAdapter(egress_definition={'hosts': ['localhost'], 'schemes': ['ssh'],
        'ports': [443], 'methods': ['GET'], 'allow_private_network': True})
    monkeypatch.setattr(port, '_resolve_credentials', lambda _request: adapter._SshCredential('unit-private-key', '[localhost]:443 ssh-ed25519 AAAA\n'))
    commands = []

    def git(args, **options):
        """记录 git 调用并校验 SSH 包装脚本中的固定解析与主机密钥配置。"""
        commands.append(args)
        wrapper = Path(options['environment']['GIT_SSH']).read_text()
        assert 'HostName="127.0.0.1"' in wrapper
        # known_hosts 条目是 `[host]:443`（scm-gitea 设置校验强制该格式），
        # HostKeyAlias 必须带端口，否则 ssh 按裸主机名查找永远匹配不到。
        assert 'HostKeyAlias="[localhost]:443"' in wrapper
        assert 'StrictHostKeyChecking=yes' in wrapper
        if args == ('rev-parse', 'HEAD'):
            return 'a' * 40
        if args[0] == 'show':
            return '\0'.join(('subject', 'author', '2026-10-23T09:00:00+08:00'))
        return ''

    monkeypatch.setattr(adapter, '_run_git', git)
    monkeypatch.setattr(adapter, '_archive_worktree', lambda _root, path: path.write_bytes(b'archive'))
    monkeypatch.setattr(adapter, 'upload_file_to_s3', lambda *_args, **_kwargs: True)
    result = port.create_git_archive(GitSourceArchiveRequest(plugin_id='example', object_prefix='source',
        repository_url='ssh://git@localhost:443/team/repo.git', ref='main', egress='local'))
    assert result.commit_sha == 'a' * 40 and commands


@pytest.mark.parametrize('definition,url', [
    # 端口/主机白名单仍然生效：声明 443 时 22 端口必须被拒
    ({'hosts': ['localhost'], 'schemes': ['ssh'], 'ports': [443]}, 'ssh://git@localhost:22/repo.git'),
    # 声明 localhost 时其它主机必须被拒
    ({'hosts': ['localhost'], 'schemes': ['ssh'], 'ports': [443]}, 'ssh://git@127.0.0.2:443/repo.git'),
    # scheme 白名单仍然生效
    ({'hosts': ['localhost'], 'schemes': ['ssh'], 'ports': [443]}, 'https://localhost:443/repo.git'),
])
def test_archive_still_enforces_declared_port_host_and_scheme(monkeypatch, definition, url):
    """验证归档仍强制声明的端口、主机与协议白名单，且拒绝先于凭据读取。"""
    from src.apps.plugin.core import source_archive_adapter as adapter
    from src.apps.plugin.core import network_policy
    from src.apps.plugin.ports.source_archive import GitSourceArchiveRequest

    monkeypatch.setattr(network_policy.socket, 'getaddrinfo', lambda *_args, **_kwargs: [(2, 1, 6, '', ('127.0.0.1', 443))])
    port = adapter.SourceArchivePortAdapter(egress_definition=definition)
    monkeypatch.setattr(port, '_resolve_credentials', lambda _request: pytest.fail('denied network policy must precede secret reads'))
    with pytest.raises((PermissionError, ValueError)):
        port.create_git_archive(GitSourceArchiveRequest(plugin_id='example', object_prefix='source',
            repository_url=url, ref='main', egress='local'))


def test_source_archive_ssh_secret_is_written_to_bounded_private_files(tmp_path):
    """验证 SSH 私钥只写入 0600 权限的私有临时文件，不经环境变量传递。"""
    from src.apps.plugin.core.source_archive_adapter import (
        _SshCredential,
        _git_environment,
        _parse_credential,
    )

    private_key = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "test-material\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    )
    credential = _parse_credential(json.dumps({
        "kind": "ssh_key",
        "private_key": private_key,
        "known_hosts": "git.example.test ssh-ed25519 AAAATEST\n",
    }))
    assert isinstance(credential, _SshCredential)

    environment = _git_environment(credential, tmp_path)

    assert "SM_GIT_PASSWORD" not in environment
    assert environment["GIT_SSH"] == str(tmp_path / "git-ssh.sh")
    assert (tmp_path / "git-deploy-key").read_text() == private_key
    assert (tmp_path / "git-deploy-key").stat().st_mode & 0o777 == 0o600
    assert "StrictHostKeyChecking=yes" in (tmp_path / "git-ssh.sh").read_text()


@pytest.mark.parametrize("payload", [
    {"kind": "ssh_key", "private_key": "secret", "known_hosts": "host ssh-ed25519 AAAA"},
    {
        "kind": "ssh_key",
        "private_key": (
            "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        ),
        "known_hosts": "host ssh-rsa AAAA",
    },
    {
        "kind": "ssh_key",
        "private_key": (
            "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        ),
        "known_hosts": "host ssh-ed25519 AAAA",
        "unexpected": True,
    },
])
def test_source_archive_rejects_malformed_ssh_secrets(payload):
    """验证畸形或缺字的 SSH 凭据载荷被拒绝。"""
    from src.apps.plugin.core.source_archive_adapter import _parse_credential

    with pytest.raises(ValueError):
        _parse_credential(json.dumps(payload))
