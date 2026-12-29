"""scm-gitea 部署密钥控制面的单元测试。"""
from __future__ import annotations

import base64
import struct

import pytest


PROJECT_ID = "123e4567-e89b-12d3-a456-426614174000"
REPOSITORY_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
CONSUMER_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
def _ed25519_wire(key: bytes) -> str:
    """将 Ed25519 公钥字节编码为 SSH 线格式（base64）。"""
    algorithm = b"ssh-ed25519"
    return base64.b64encode(
        struct.pack(">I", len(algorithm))
        + algorithm
        + struct.pack(">I", len(key))
        + key
    ).decode("ascii")


KEY_DATA = _ed25519_wire(b"\x00" * 32)
KEY_DATA_2 = _ed25519_wire(bytes([1]) * 32)
PUBLIC_KEY = f"ssh-ed25519 {KEY_DATA} workspace-test"
PUBLIC_KEY_2 = f"ssh-ed25519 {KEY_DATA_2} snapshot-test"
KNOWN_HOSTS = f"[git.panel.example.test]:2222 ssh-ed25519 {KEY_DATA}"


class FakeClient:
    """模拟 Gitea API 客户端的测试替身。"""

    def __init__(self):
        """初始化调用记录与密钥列表。"""
        self.calls = []
        self.keys = []

    def request(self, method, path, *, json=None, params=None):
        """模拟 HTTP 请求，GET 返回密钥列表，POST 创建密钥。"""
        self.calls.append((method, path, json))
        if method == "GET":
            return list(self.keys)
        if method == "POST":
            key = {"id": 77, **dict(json)}
            self.keys.append(key)
            return key
        raise AssertionError((method, path))


class FakeStore:
    """模拟数据仓库的测试替身，存储部署密钥绑定。"""

    def __init__(self):
        """初始化部署密钥字典与仓库绑定。"""
        self.deploy_keys = {}
        self.repository = {
            "owner_plugin_id": "training-workspace",
            "project_id": PROJECT_ID,
            "code_repository_id": REPOSITORY_ID,
            "gitea_repository_id": 900,
            "organization_name": "sm-p-test",
            "repository_name": "demo",
            "state": "active",
            'ssh_clone_url': 'ssh://git@git.panel.example.test:2222/sm-p-test/demo.git',
        }

    def get_repository_binding(self, repository_id):
        """返回仓库绑定信息（仅匹配 REPOSITORY_ID 时返回）。"""
        return dict(self.repository) if str(repository_id) == REPOSITORY_ID else None

    def get_deploy_key_binding(self, **identity):
        """按身份字段查询部署密钥绑定。"""
        return self.deploy_keys.get((
            identity["owner_plugin_id"],
            str(identity["code_repository_id"]),
            str(identity["consumer_resource_id"]),
            identity["purpose"],
        ))

    def save_deploy_key_binding(self, record):
        """保存部署密钥绑定并返回带 ID 的记录。"""
        saved = {"id": "dddddddd-dddd-dddd-dddd-dddddddddddd", **dict(record)}
        key = (
            saved["owner_plugin_id"],
            saved["code_repository_id"],
            saved["consumer_resource_id"],
            saved["purpose"],
        )
        self.deploy_keys[key] = saved
        return dict(saved)


def _payload(**overrides):
    """构造部署密钥请求载荷，可覆盖默认字段。"""
    payload = {
        "actor": {"user_id": 42, "caller_plugin_id": "training-workspace"},
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
        "consumer_resource_id": CONSUMER_ID,
        "purpose": "interactive_git",
        "access": "write",
        "public_key": PUBLIC_KEY,
        "idempotency_key": f"deploy-key:{CONSUMER_ID}:interactive_git",
    }
    payload.update(overrides)
    return payload


def _service():
    """构造部署密钥控制面服务及测试替身组件。"""
    from backend.services.deploy_key import DeployKeyService
    from backend.services.deploy_key_control_plane import DeployKeyControlPlane

    client = FakeClient()
    store = FakeStore()
    revoked = []
    audits = []
    service = DeployKeyControlPlane(
        caller_plugin_id="training-workspace",
        store=store,
        service=DeployKeyService(client=client, store=store),
        enqueue_revoke=lambda **kwargs: revoked.append(kwargs),
        audit=lambda *args: audits.append(args),
        ssh_known_hosts=KNOWN_HOSTS,
    )
    return service, client, store, revoked, audits


def test_ensure_is_idempotent_and_returns_no_private_material():
    """ensure 幂等且不返回私钥材料。"""
    service, client, _, _, audits = _service()

    first = service.ensure(_payload())
    second = service.ensure(_payload())

    assert first == second
    assert first["purpose"] == "interactive_git"
    assert first["access"] == "write"
    assert first["state"] == "active"
    assert first["ssh_known_hosts"] == KNOWN_HOSTS + "\n"
    assert "private" not in repr(first).lower()
    assert [call[0] for call in client.calls] == ["GET", "POST"]
    assert [item[1] for item in audits] == [
        "scm.gitea.deploy_key.ensure",
        "scm.gitea.deploy_key.ensure",
    ]


def test_same_repository_supports_distinct_read_and_write_consumers():
    """同一仓库支持独立的读写消费者。"""
    service, _, store, _, _ = _service()

    write = service.ensure(_payload())
    read = service.ensure(_payload(
        purpose="training_snapshot",
        access="read",
        public_key=PUBLIC_KEY_2,
        idempotency_key=f"deploy-key:{CONSUMER_ID}:training_snapshot",
    ))

    assert write["grant_id"] != ""
    assert read["access"] == "read"
    assert len(store.deploy_keys) == 2


def test_status_and_revoke_enforce_full_identity_and_enqueue_idempotently():
    """status 与 revoke 强制完整身份校验并幂等入队。"""
    service, _, _, revoked, audits = _service()
    service.ensure(_payload())

    status = service.status({
        "actor": {"user_id": 42},
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
        "consumer_resource_id": CONSUMER_ID,
        "purpose": "interactive_git",
    })
    result = service.revoke({
        "actor": {"user_id": 42},
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
        "consumer_resource_id": CONSUMER_ID,
        "purpose": "interactive_git",
        "reason": "workspace deleted",
        "idempotency_key": f"revoke:{CONSUMER_ID}:interactive_git",
    })

    assert status["state"] == "active"
    assert result["state"] == "revoking"
    assert revoked[0]["consumer_resource_id"] == CONSUMER_ID
    assert revoked[0]["purpose"] == "interactive_git"
    assert revoked[0]["operation"] == "revoke"
    assert [item[1] for item in audits] == [
        "scm.gitea.deploy_key.ensure",
        "scm.gitea.deploy_key.status",
        "scm.gitea.deploy_key.revoke",
    ]


@pytest.mark.parametrize("field,value", [
    ("access", "admin"),
    ("purpose", "../snapshot"),
    ("public_key", "ssh-rsa AAAA"),
])
def test_ensure_rejects_invalid_security_fields(field, value):
    """ensure 拒绝非法安全字段（access/purpose/public_key）。"""
    service, client, _, _, _ = _service()

    with pytest.raises(ValueError):
        service.ensure(_payload(**{field: value}))
    assert client.calls == []


def test_ensure_rejects_cross_project_and_unknown_fields_before_remote_io():
    """ensure 在远程 IO 前拒绝跨项目与未知字段。"""
    service, client, _, _, _ = _service()

    with pytest.raises(PermissionError, match="project"):
        service.ensure(_payload(project_id="cccccccc-cccc-cccc-cccc-cccccccccccc"))
    with pytest.raises(ValueError, match="unknown"):
        service.ensure(_payload(private_key="secret"))
    assert client.calls == []


@pytest.mark.parametrize("encoded", [
    base64.b64encode(b"\x00" * 32).decode("ascii"),
    _ed25519_wire(b"\x00" * 31),
    base64.b64encode(
        struct.pack(">I", 7) + b"ssh-rsa" + struct.pack(">I", 32) + b"\x00" * 32
    ).decode("ascii"),
    base64.b64encode(
        base64.b64decode(KEY_DATA) + b"trailing"
    ).decode("ascii"),
])
def test_ensure_rejects_noncanonical_ssh_wire_format(encoded):
    """ensure 拒绝非规范 SSH 线格式。"""
    service, client, _, _, _ = _service()

    with pytest.raises(ValueError, match="public key"):
        service.ensure(_payload(public_key=f"ssh-ed25519 {encoded} invalid"))

    assert client.calls == []


def _service_with_known_hosts(known_hosts: str):
    """构造带指定 known_hosts 的部署密钥控制面服务。"""
    from backend.services.deploy_key import DeployKeyService
    from backend.services.deploy_key_control_plane import DeployKeyControlPlane

    client = FakeClient()
    store = FakeStore()
    service = DeployKeyControlPlane(
        caller_plugin_id="training-workspace",
        store=store,
        service=DeployKeyService(client=client, store=store),
        enqueue_revoke=lambda **kwargs: None,
        audit=lambda *args: None,
        ssh_known_hosts=known_hosts,
    )
    return service, client


def test_status_and_revoke_work_when_known_hosts_unset():
    """快照源清理走 status→revoke 纯查询/吊销路径，known_hosts 未配置也必须可用；
    历史缺陷是构造期强制非空，致每 15s 刷 invalid_operation、清理永不完成。"""

    service, _ = _service_with_known_hosts("")
    from datetime import datetime, timezone

    expires_at = int(datetime.now(timezone.utc).timestamp()) + 300
    service.ensure(_payload(purpose="code_snapshot", access="read", public_key=PUBLIC_KEY_2, expires_at=expires_at))

    status = service.status({
        "actor": {"user_id": 42},
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
        "consumer_resource_id": CONSUMER_ID,
        "purpose": "code_snapshot",
    })
    assert status["state"] == "active"
    assert status["ssh_known_hosts"] == ""

    result = service.revoke({
        "actor": {"user_id": 42},
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
        "consumer_resource_id": CONSUMER_ID,
        "purpose": "code_snapshot",
        "reason": "snapshot ended",
        "idempotency_key": f"managed-snapshot-revoke:{CONSUMER_ID}",
    })
    assert result["state"] in {"revoking", "revoked"}


def test_malformed_known_hosts_still_rejected_on_construct():
    """留空合法，但非空且格式非法仍构造期拒绝——防止静默写坏 known_hosts。"""

    with pytest.raises(ValueError, match="invalid"):
        _service_with_known_hosts("host-not-ed25519 ssh-rsa AAAA")


def test_native_training_snapshot_grant_is_read_only_and_purpose_bound(monkeypatch):
    """原生训练快照授权为只读且绑定用途。"""
    from datetime import datetime, timezone
    from backend.services.deploy_key import DeployKeyService
    from backend.services.deploy_key_control_plane import DeployKeyControlPlane
    import backend.services.deploy_key_control_plane as scope

    client, store, queued = FakeClient(), FakeStore(), []
    options = dict(store=store, service=DeployKeyService(client=client, store=store),
        enqueue_revoke=lambda **kwargs: queued.append(kwargs), audit=lambda *args: None,
        ssh_known_hosts=KNOWN_HOSTS, training_snapshot=True)
    with pytest.raises(PermissionError):
        DeployKeyControlPlane(caller_plugin_id="foreign-plugin", **options)
    service = DeployKeyControlPlane(caller_plugin_id="training-core", **options)
    monkeypatch.setattr(scope, "get_actor_user_id", lambda default=None: 42)
    monkeypatch.setattr(scope, "get_invocation_project_ids", lambda: (PROJECT_ID,))
    request = _payload(actor={"user_id": 42}, purpose="code_snapshot",
        access="read", public_key=PUBLIC_KEY_2, expires_at=int(datetime.now(timezone.utc).timestamp())+300)
    for altered in ({**request, "access": "write"}, {**request, "purpose": "interactive_git"},
                    {**request, "actor": {"user_id": 43}}, {**request, "project_id": CONSUMER_ID}):
        with pytest.raises(PermissionError):
            service.ensure(altered)
    assert client.calls == [] and queued == []
    binding = service.ensure(request)
    assert binding["purpose"] == "code_snapshot" and binding["access"] == "read"
    assert all(row["owner_plugin_id"] == "training-workspace" and row["read_only"] for row in store.deploy_keys.values())
    assert any(row["operation"] == "expire" and row["purpose"] == "code_snapshot" and row["read_only"] for row in queued)
    status = {key: request[key] for key in ("actor", "project_id", "code_repository_id", "consumer_resource_id", "purpose")}
    assert service.status(status)["state"] == "active"
    with pytest.raises(PermissionError):
        service.status({**status, "purpose": "interactive_git"})
    with pytest.raises(PermissionError):
        service.revoke({**status, "purpose": "interactive_git", "reason": "probe", "idempotency_key": "wrong-purpose"})
