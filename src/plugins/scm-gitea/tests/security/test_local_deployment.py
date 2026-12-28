"""本地代码部署栈的卷隔离、代理鉴权与播种安全测试。"""
from src.tests.plugin_modules import plugin_paths_for
from pathlib import Path
import importlib.util
import asyncio
import json
from types import SimpleNamespace

import pytest
import yaml


ROOT = plugin_paths_for(__file__).root


def test_local_stack_does_not_reuse_volumes_or_publish_raw_data_services():
    """校验本地栈不复用卷、不发布原始数据服务端口。"""
    stack = yaml.safe_load((ROOT / 'deploy/local/compose.yml').read_text())
    assert stack['name'] == 'tenon-code-local'
    assert all(not definition.get('external') and not definition.get('name')
               for definition in stack['volumes'].values())
    for name in ('postgres', 'rustfs', 'gitea'):
        assert not stack['services'][name].get('ports')
    assert stack['services']['ingress']['ports'] == [
        '127.0.0.1:80:80', '127.0.0.1:33000:33000',
        '127.0.0.1:443:443',
    ]
    assert stack['networks']['storage']['internal'] is True
    assert stack['services']['ingress']['entrypoint'] == ['/bin/sh', '/opt/scm-local/entrypoint.sh']
    assert './entrypoint.sh:/opt/scm-local/entrypoint.sh:ro' in stack['services']['ingress']['volumes']
    configuration = (ROOT / 'deploy/local/nginx.conf').read_text()
    assert 'stream {' in configuration and 'listen 443;' in configuration and 'proxy_pass gitea:22;' in configuration
    assert stack['networks']['control']['internal'] is True
    assert stack['services']['gitea']['depends_on']['s3_init']['condition'] == 'service_completed_successfully'
    assert stack['services']['rustfs']['secrets'] == ['s3_root_password']
    assert 's3_root_password' not in stack['services']['gitea']['secrets']
    assert 's3_root_password' in stack['services']['s3_init']['secrets']
    assert stack['secrets']['s3_root_password']['file'] != stack['secrets']['gitea_secret_key']['file']


def test_local_proxy_keeps_panel_bearer_out_of_git_and_clears_identity_headers():
    """校验本地代理将面板 Bearer 隔离于 Git 之外并清除身份头。"""
    proxy = (ROOT / 'deploy/local/nginx.conf').read_text()
    assert "proxy_set_header X-WEBAUTH-USER '';" in proxy
    assert "proxy_set_header X-WEBAUTH-EMAIL '';" in proxy
    assert 'auth_request /_git_auth;' in proxy
    assert 'internal;' in proxy
    assert 'proxy_pass_request_body off;' in proxy
    assert 'client_max_body_size 8k;' in proxy
    assert 'limit_req zone=sso' in proxy
    assert 'if ($host != localhost)' in proxy
    assert '/api/plugins/scm-gitea/sso/exchange' in proxy
    assert 'proxy_set_header X-WEBAUTH-USER $git_user;' in proxy
    assert 'mirror /_git_logout;' in proxy
    assert 'mirror_request_body off;' in proxy
    assert '__Host-sm-gitea-sso=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax' in proxy
    assert '"/plugins/scm-gitea#$request_uri"' in proxy
    assert '$next_uri' not in proxy


def test_local_seed_refuses_other_database_paths():
    """校验本地播种脚本拒绝非本地数据库路径。"""
    script = (ROOT / 'tests/e2e/seed_local_code_panel.py').read_text()
    assert "Path(settings.DATABASES['default']['NAME']).resolve() != expected_database.resolve()" in script
    assert 'os.O_EXCL' in script
    assert '0o600' in script
    assert "'TENON_WORKER_MODE', 'disabled'" in script


@pytest.mark.parametrize('remote,expected', [('127.0.0.1', 204), ('::1', 204),
    ('192.168.1.35', 403), ('198.18.0.1', 403), ('', 403), ('localhost', 403)])
@pytest.mark.parametrize('transport,path', [('http', '/api/install/status'), ('http', '/api/events/stream'), ('websocket', '/ws/control')])
def test_local_panel_only_accepts_loopback_socket_peers(remote, expected, transport, path):
    """校验本地面板仅接受回环套接字对端，拒绝伪造转发头。"""
    spec = importlib.util.spec_from_file_location('local_code_access', ROOT / 'tests/e2e/gitea_local_access.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    calls, messages = [], []

    async def inner(scope, receive, send):
        """桩函数：记录透传到内层应用的 scope。"""
        calls.append(scope)

    async def send(message):
        """桩函数：收集应用发出的协议消息。"""
        messages.append(message)

    application = module.LocalOnlyApplication(inner)
    asyncio.run(application({'type': transport, 'path': path, 'client': (remote, 1234),
        'headers': [(b'x-forwarded-for', b'127.0.0.1'), (b'origin', b'http://localhost')]}, None, send))
    if expected == 204:
        assert len(calls) == 1 and messages == []
    else:
        assert calls == []
        if transport == 'websocket':
            assert messages == [{'type': 'websocket.close', 'code': 4403}]
        else:
            assert messages == [{'type': 'http.response.start', 'status': 403, 'headers': []},
                                {'type': 'http.response.body', 'body': b''}]


def _seed_module():
    """按文件路径加载本地播种脚本模块。

    Returns:
        加载后的 seed_local_code_panel 模块对象。
    """
    spec = importlib.util.spec_from_file_location('seed_code_panel', ROOT / 'tests/e2e/seed_local_code_panel.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_local_seed_recovers_file_before_account_creation(tmp_path):
    """校验本地播种在账户创建前先恢复凭据文件。"""
    module, calls = _seed_module(), []
    path = tmp_path / 'session.json.local'

    def crash(**kwargs):
        """模拟数据库失败并记录调用参数。"""
        calls.append(kwargs)
        raise RuntimeError('simulated database failure')

    with pytest.raises(RuntimeError, match='database failure'):
        module.seed_local_admin(path, existing_user=None, seed_user=crash)
    saved = json.loads(path.read_text())
    module.seed_local_admin(path, existing_user=None, seed_user=lambda **kwargs: calls.append(kwargs))
    assert calls[0]['raw_password'] == calls[1]['raw_password'] == saved['password']
    assert path.stat().st_mode & 0o777 == 0o600


def test_local_seed_write_failure_never_creates_account(tmp_path, monkeypatch):
    """校验本地播种写入失败时绝不创建账户。"""
    module, calls = _seed_module(), []
    monkeypatch.setattr(module.json, 'dump', lambda *args: (_ for _ in ()).throw(OSError('disk full')))
    with pytest.raises(OSError, match='disk full'):
        module.seed_local_admin(tmp_path / 'session.json.local', existing_user=None, seed_user=lambda **kwargs: calls.append(kwargs))
    assert calls == []


def test_local_seed_refuses_to_invent_credentials_for_existing_account(tmp_path):
    """校验本地播种拒绝为已有账户凭空发明凭据。"""
    module, calls = _seed_module(), []
    path = tmp_path / 'session.json.local'
    existing = SimpleNamespace(password='stored', passwordSalt='salt')
    with pytest.raises(RuntimeError, match='credentials are missing'):
        module.seed_local_admin(path, existing_user=existing, seed_user=lambda **kwargs: calls.append(kwargs))
    assert calls == [] and not path.exists()


def test_local_seed_checks_saved_password_before_resuming(tmp_path):
    """校验本地播种在恢复前先校验已保存的口令。"""
    from src.util.passwordUtils import encrypt_password
    module, calls = _seed_module(), []
    path = tmp_path / 'session.json.local'
    module.seed_local_admin(path, existing_user=None, seed_user=lambda **kwargs: calls.append(kwargs))
    password, salt = encrypt_password(calls[0]['raw_password'])
    module.seed_local_admin(path, existing_user=SimpleNamespace(password=password, passwordSalt=salt), seed_user=lambda **kwargs: calls.append(kwargs))
    assert len(calls) == 2
    # Argon2id 编码串内嵌盐（verify_password 的 salt 参数仅 PBKDF2 旧格式兼容分支使用），
    # 盐列不参与校验；护栏要防的真实场景是凭据文件口令与库内管理员口令不一致。
    mismatched, mismatched_salt = encrypt_password(calls[0]['raw_password'] + '-mismatched')
    with pytest.raises(RuntimeError, match='differ'):
        module.seed_local_admin(path, existing_user=SimpleNamespace(password=mismatched, passwordSalt=mismatched_salt), seed_user=lambda **kwargs: calls.append(kwargs))
    assert len(calls) == 2
