"""源码归档通用端口的宿主实现。

该模块仅提供受控的 Git 克隆、归档和对象存储写入；不含任何具体插件领域
模型、任务类型或对象键约定。调用方只能通过 ``SourceArchivePort`` 访问。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from src.apps.plugin.core.capabilities import NetworkEgressGrant
from src.apps.plugin.core.network_policy import policy_from_egress, resolve_network_target

from src.apps.plugin.ports.secrets import SecretLookupRequest
from src.apps.plugin.ports.source_archive import (
    GitSourceArchiveRequest,
    SourceArchiveResult,
)
from src.util.s3Utils import upload_file_to_s3


_GIT_REF_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/\-]{0,254}$')
_GIT_COMMIT_RE = re.compile(r'^[0-9a-f]{40,64}$')
_PLUGIN_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$')
_MAX_GIT_STDERR_LENGTH = 300


def _validate_repository_url(raw_url: str, *, allow_loopback: bool = False) -> str:
    """校验 Git 地址，禁止本地协议和内嵌凭据。"""
    value = str(raw_url or '').strip()
    parsed = urlsplit(value)
    if (
        not value
        or parsed.scheme not in {'https', 'ssh'}
        or not parsed.hostname
        or parsed.password is not None
        or (parsed.hostname.lower() in {'localhost', 'localhost.localdomain'} and not allow_loopback)
        or parsed.query
        or parsed.fragment
        or not re.fullmatch(r'[A-Za-z0-9.:-]+', parsed.hostname or '')
    ):
        raise ValueError('Git URL 不符合受控源码归档策略')
    if (
        (parsed.scheme == 'https' and parsed.username is not None)
        or (parsed.scheme == 'ssh' and parsed.username != 'git')
    ):
        raise ValueError('Git URL 不符合受控源码归档策略')
    return value


def _validate_ref(raw_ref: str) -> str:
    """校验 Git ref，禁止命令行选项和路径穿越语义。"""
    value = str(raw_ref or '').strip()
    if not _GIT_REF_RE.fullmatch(value) or '..' in value or value.endswith('.lock'):
        raise ValueError('Git ref 不符合受控源码归档策略')
    return value


def _validate_object_prefix(plugin_id: str, raw_prefix: str) -> str:
    """验证相对对象前缀，确保结果只能位于调用插件的命名空间。"""
    normalized_plugin_id = str(plugin_id or '').strip()
    if not _PLUGIN_ID_RE.fullmatch(normalized_plugin_id):
        raise ValueError('plugin_id 格式非法')
    prefix = str(raw_prefix or '').strip().strip('/')
    path = PurePosixPath(prefix)
    if not prefix or path.is_absolute() or '..' in path.parts:
        raise ValueError('object_prefix 必须是无路径穿越的相对路径')
    return prefix


@dataclass(frozen=True)
class _BasicCredential:
    """用于 Git 基础认证的凭据（用户名 + token/密码）。"""

    username: str
    password: str


@dataclass(frozen=True)
class _SshCredential:
    """用于 Git SSH 的凭据（私钥 + known_hosts）。"""

    private_key: str
    known_hosts: str


def _parse_credential(raw_value: str) -> _BasicCredential | _SshCredential:
    """解析受管 Secret 中的 Git 用户名/密码或单 token 凭据。"""
    value = str(raw_value or '')
    if not value:
        raise ValueError('Git 凭据为空')
    try:
        payload = json.loads(value)
    except json.JSONDecodeError:
        return _BasicCredential('x-access-token', value)
    if not isinstance(payload, Mapping):
        raise ValueError('Git 凭据必须为 token 或 JSON 对象')
    if payload.get('kind') == 'ssh_key':
        if set(payload) != {'kind', 'private_key', 'known_hosts'}:
            raise ValueError('SSH Git 凭据字段无效')
        private_key = str(payload.get('private_key') or '')
        known_hosts = str(payload.get('known_hosts') or '')
        if (
            not private_key.startswith('-----BEGIN OPENSSH PRIVATE KEY-----\n')
            or not private_key.rstrip().endswith('-----END OPENSSH PRIVATE KEY-----')
            or len(private_key) > 32768
        ):
            raise ValueError('SSH Git 私钥无效')
        lines = tuple(line.strip() for line in known_hosts.splitlines() if line.strip())
        if not lines or any(
            len(line.split()) < 3
            or line.split()[1] != 'ssh-ed25519'
            or any(char in line for char in '\r\x00')
            for line in lines
        ):
            raise ValueError('SSH known_hosts 无效')
        return _SshCredential(private_key, '\n'.join(lines) + '\n')
    username = str(payload.get('username') or 'x-access-token').strip()
    password = str(payload.get('token') or payload.get('password') or '').strip()
    if not username or not password:
        raise ValueError('Git 凭据缺少 username/token')
    return _BasicCredential(username, password)


def _git_environment(
    credentials: _BasicCredential | _SshCredential | None,
    work_dir: Path,
) -> dict[str, str]:
    """构造无交互 Git 环境；凭据仅通过临时 askpass 环境变量传递。"""
    environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    environment['GIT_TERMINAL_PROMPT'] = '0'
    environment['GIT_CONFIG_NOSYSTEM'] = '1'
    environment['GIT_CONFIG_GLOBAL'] = os.devnull
    environment['GIT_CONFIG_COUNT'] = '0'
    environment['GIT_OPTIONAL_LOCKS'] = '0'
    if credentials is None:
        return environment
    if isinstance(credentials, _SshCredential):
        key_path = work_dir / 'git-deploy-key'
        known_hosts_path = work_dir / 'known_hosts'
        wrapper_path = work_dir / 'git-ssh.sh'
        key_path.write_text(credentials.private_key, encoding='utf-8')
        key_path.chmod(0o600)
        known_hosts_path.write_text(credentials.known_hosts, encoding='utf-8')
        known_hosts_path.chmod(0o600)
        wrapper_path.write_text(
            '#!/bin/sh\n'
            f'exec /usr/bin/ssh -F /dev/null -i "{key_path}" -o IdentitiesOnly=yes '
            f'-o StrictHostKeyChecking=yes -o UserKnownHostsFile="{known_hosts_path}" "$@"\n',
            encoding='utf-8',
        )
        wrapper_path.chmod(0o700)
        environment['GIT_SSH'] = str(wrapper_path)
        return environment
    askpass_path = work_dir / 'git-askpass.sh'
    askpass_path.write_text(
        '#!/bin/sh\n'
        'case "$1" in\n'
        '  *Username*) printf "%s" "$SM_GIT_USERNAME" ;;\n'
        '  *) printf "%s" "$SM_GIT_PASSWORD" ;;\n'
        'esac\n',
        encoding='utf-8',
    )
    askpass_path.chmod(0o700)
    environment['GIT_ASKPASS'] = str(askpass_path)
    environment['SM_GIT_USERNAME'] = credentials.username
    environment['SM_GIT_PASSWORD'] = credentials.password
    return environment


def _run_git(args: tuple[str, ...], *, cwd: Path, environment: Mapping[str, str]) -> str:
    """以固定 argv 执行 Git，并对异常中的远端地址脱敏。"""
    result = subprocess.run(
        ['git', *args],
        cwd=str(cwd),
        env=dict(environment),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if result.returncode != 0:
        stderr = re.sub(r'https?://[^\s]+', '[REDACTED_URL]', str(result.stderr or ''))
        raise RuntimeError(f'Git 操作失败: {stderr[:_MAX_GIT_STDERR_LENGTH].strip()}')
    return str(result.stdout or '').strip()


def _archive_worktree(repository_dir: Path, archive_path: Path) -> None:
    """归档无 ``.git``、无链接、无特殊文件的工作树。"""
    with tarfile.open(archive_path, mode='w:gz', format=tarfile.PAX_FORMAT) as archive:
        for path in sorted(repository_dir.rglob('*')):
            relative = path.relative_to(repository_dir)
            if relative.parts and relative.parts[0] == '.git':
                continue
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise ValueError(f'源码仓库包含不允许的链接或特殊文件: {relative}')
            info = archive.gettarinfo(str(path), arcname=str(relative))
            info.uid = 0
            info.gid = 0
            info.uname = ''
            info.gname = ''
            info.mtime = 0
            if path.is_file():
                with path.open('rb') as handle:
                    archive.addfile(info, handle)
            else:
                archive.addfile(info)


def _sha256_file(path: Path) -> str:
    """以固定块大小流式计算归档 SHA-256。"""
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


class SourceArchivePortAdapter:
    """源码归档端口实现，负责将归档写入调用插件的 S3存储 命名空间。"""

    def __init__(self, *, egress_definition: NetworkEgressGrant | Mapping[str, object] | None = None) -> None:
        """保存网络出口授权声明，供克隆时构造受控策略。"""
        self._egress_definition = egress_definition

    def _resolve_credentials(
        self,
        request: GitSourceArchiveRequest,
    ) -> _BasicCredential | _SshCredential | None:
        """通过宿主 SecretPort 按引用读取临时 Git 凭据。"""
        if not request.credential_namespace:
            return None
        from src.apps.plugin.core.port_adapters import SecretPortAdapter

        result = SecretPortAdapter().resolve(SecretLookupRequest(
            plugin_id=request.plugin_id,
            namespace=request.credential_namespace,
            key=request.credential_key,
        ))
        return _parse_credential(result.value)

    def create_git_archive(self, request: GitSourceArchiveRequest) -> SourceArchiveResult:
        """克隆固定 ref、创建可复现归档并存入调用插件的对象空间。"""
        if self._egress_definition is None:
            raise PermissionError('源码归档需要声明网络出口')
        policy = policy_from_egress(self._egress_definition)
        repository_url = _validate_repository_url(request.repository_url, allow_loopback=True)
        target = urlsplit(repository_url)
        port = target.port or (443 if target.scheme == 'https' else 22)
        addresses = resolve_network_target(target.scheme, target.hostname, port, policy)
        if policy.allow_private_network and target.hostname.lower() in {'localhost', 'localhost.localdomain'}:
            addresses = tuple(sorted(addresses, key=lambda address: ipaddress.ip_address(address).version))
        ref = _validate_ref(request.ref)
        object_prefix = _validate_object_prefix(request.plugin_id, request.object_prefix)
        credentials = self._resolve_credentials(request)
        work_root = Path(tempfile.mkdtemp(prefix='sm-plugin-source-'))
        try:
            repository_dir = work_root / 'repository'
            repository_dir.mkdir(mode=0o700)
            environment = _git_environment(credentials, work_root)
            if target.scheme == 'ssh':
                if not isinstance(credentials, _SshCredential):
                    raise ValueError('SSH 归档需要受控密钥与known_hosts')
                wrapper_path = work_root / 'git-ssh.sh'
                # HostKeyAlias 决定 known_hosts 的查找键：非默认端口必须用
                # `[host]:port` 形式，否则 ssh 会按裸主机名查找，与 known_hosts
                # 里 `[host]:443` 的条目永远不匹配（非默认端口 SSH 服务仅接受该格式）。
                host_key_alias = (
                    target.hostname if port == 22 else f'[{target.hostname}]:{port}'
                )
                wrapper_path.write_text(
                    '#!/bin/sh\n'
                    f'exec /usr/bin/ssh -F /dev/null -i "{work_root / "git-deploy-key"}" -o IdentitiesOnly=yes '
                    f'-o StrictHostKeyChecking=yes -o UserKnownHostsFile="{work_root / "known_hosts"}" '
                    f'-o HostName="{addresses[0]}" -o HostKeyAlias="{host_key_alias}" "$@"\n',
                    encoding='utf-8',
                )
                environment.pop('GIT_SSH_COMMAND', None)
            else:
                environment['GIT_CONFIG_COUNT'] = '3'
                for index, (key, value) in enumerate((
                    ('http.followRedirects', 'false'), ('http.proxy', ''),
                    ('http.curloptResolve', f'{target.hostname}:{port}:' + ','.join(f'[{address}]' if ':' in address else address for address in addresses)),
                )):
                    environment[f'GIT_CONFIG_KEY_{index}'] = key
                    environment[f'GIT_CONFIG_VALUE_{index}'] = value
            _run_git(('init', '--quiet'), cwd=repository_dir, environment=environment)
            _run_git(('remote', 'add', 'origin', repository_url), cwd=repository_dir, environment=environment)
            _run_git(
                ('-c', 'protocol.file.allow=never', '-c', 'submodule.recurse=false', 'fetch', '--depth=1', 'origin', ref),
                cwd=repository_dir,
                environment=environment,
            )
            _run_git(('checkout', '--detach', '--quiet', 'FETCH_HEAD'), cwd=repository_dir, environment=environment)
            commit_sha = _run_git(('rev-parse', 'HEAD'), cwd=repository_dir, environment=environment).lower()
            if not _GIT_COMMIT_RE.fullmatch(commit_sha):
                raise RuntimeError('Git 未返回有效 commit SHA')
            summary = _run_git(
                ('show', '-s', '--format=%s%x00%an%x00%cI', 'HEAD'),
                cwd=repository_dir, environment=environment,
            ).split('\0')
            if len(summary) != 3:
                raise RuntimeError('Git 未返回有效提交摘要')
            commit_subject, commit_author, committed_at = summary
            commit_subject = ' '.join(commit_subject.split())
            commit_author = ' '.join(commit_author.split())
            archive_path = work_root / 'source.tar.gz'
            _archive_worktree(repository_dir, archive_path)
            content_hash = _sha256_file(archive_path)
            size_bytes = archive_path.stat().st_size
            object_key = f'{object_prefix}/{content_hash}.tar.gz'
            full_object_key = f'plugin/{request.plugin_id}/{object_key}'
            result = SourceArchiveResult(
                object_key=object_key,
                commit_sha=commit_sha,
                content_hash=content_hash,
                size_bytes=size_bytes,
                commit_subject=commit_subject[:1000],
                commit_author=commit_author[:255],
                committed_at=committed_at,
            )
            if not upload_file_to_s3(str(archive_path), full_object_key, content_type='application/gzip'):
                raise RuntimeError('源码归档上传 S3存储 失败')
            return result
        finally:
            for key in ('SM_GIT_USERNAME', 'SM_GIT_PASSWORD'):
                os.environ.pop(key, None)
            shutil.rmtree(work_root, ignore_errors=True)


def default_source_archive_port_adapter(*, egress_definition: NetworkEgressGrant | Mapping[str, object] | None = None) -> SourceArchivePortAdapter:
    """返回无全局可变状态的源码归档端口实例。"""
    return SourceArchivePortAdapter(egress_definition=egress_definition)
