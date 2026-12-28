"""R35-2：Deploy key 服务与 outbox worker 单元测试。

验证 ``DeployKeyService.create`` 调 Gitea POST、``DeployKeyService.revoke``
调 Gitea DELETE 且 404 容错；worker 处理 create/revoke outbox 条目，
成功时更新 binding 状态，失败时 bounded backoff。
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from .test_deploy_key_control_plane import PUBLIC_KEY


ORG = "sm-p-123e4567e89b12d3a456426614174000"
REPO = "demo"
REPO_ID = 900
CODE_REPO_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
PROJECT_ID = "123e4567-e89b-12d3-a456-426614174000"


class FakeClient:
    """记录 Gitea API 调用的 fake client。"""

    def __init__(self, responses=None):
        """初始化调用记录与预置响应表。"""
        self.calls = []
        self._responses = dict(responses or {})

    def request(self, method, path, *, json=None, params=None):
        """记录调用并返回预置响应；预置值为异常时抛出。"""
        self.calls.append((method, path, json))
        key = (method, path)
        result = self._responses.get(key)
        if isinstance(result, Exception):
            raise result
        return result


class FakeDeployKeyStore:
    """记录 deploy key outbox 操作的 fake store。"""

    def __init__(self, claimed=None):
        """初始化待认领条目与各操作记录列表。"""
        self.claimed = claimed
        self.saved_bindings = []
        self.revoked = []
        self.completed = []
        self.failed = []

    def save_deploy_key_binding(self, record):
        """保存部署密钥绑定记录并返回副本。"""
        self.saved_bindings.append(dict(record))
        return dict(record)

    def get_deploy_key_binding(self, **identity):
        """恒返回 None（测试不依赖既有绑定）。"""
        return None

    def mark_deploy_key_revoked(self, **identity):
        """记录一次撤销标记操作。"""
        self.revoked.append(dict(identity))

    def enqueue_deploy_key_operation(self, record):
        """返回入队记录副本，不做真实落库。"""
        return dict(record)

    def claim_deploy_key_operation(self, now):
        """认领一条预置条目；无条目时返回 None。"""
        if self.claimed is None:
            return None
        result = dict(self.claimed)
        self.claimed = None
        return result

    def complete_deploy_key_operation(self, outbox_id, completed_at):
        """记录 outbox 条目完成。"""
        self.completed.append((outbox_id, completed_at))

    def fail_deploy_key_operation(self, outbox_id, error_code, available_at):
        """记录 outbox 条目失败及错误码与下次可执行时间。"""
        self.failed.append((outbox_id, error_code, available_at))


NOW = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)


def test_deploy_key_create_calls_gitea_post():
    """create 调 Gitea POST /repos/{owner}/{repo}/keys。"""
    from backend.services.deploy_key import DeployKeyService

    client = FakeClient(responses={
        ("POST", f"/repos/{ORG}/{REPO}/keys"): {"id": 42, "title": "ws-key"},
    })
    store = FakeDeployKeyStore()
    service = DeployKeyService(client=client, store=store)

    result = service.create(
        organization_name=ORG,
        repository_name=REPO,
        title="ws-key",
        public_key="ssh-ed25519 AAAA",
        read_only=True,
    )
    assert result["id"] == 42
    assert client.calls == [("POST", f"/repos/{ORG}/{REPO}/keys", {
        "title": "ws-key",
        "key": "ssh-ed25519 AAAA",
        "read_only": True,
    })]


def test_deploy_key_revoke_calls_gitea_delete_and_tolerates_404():
    """revoke 调 Gitea DELETE，404 容错。"""
    from backend.services.deploy_key import DeployKeyService
    from backend.client import GiteaApiError

    client = FakeClient(responses={
        ("DELETE", f"/repos/{ORG}/{REPO}/keys/42"): GiteaApiError("not found", status_code=404),
    })
    store = FakeDeployKeyStore()
    service = DeployKeyService(client=client, store=store)

    service.revoke(organization_name=ORG, repository_name=REPO, key_id=42)
    assert client.calls == [("DELETE", f"/repos/{ORG}/{REPO}/keys/42", None)]


def test_deploy_key_revoke_propagates_non_404_error():
    """非 404 错误传播不吞。"""
    from backend.services.deploy_key import DeployKeyService
    from backend.client import GiteaApiError

    client = FakeClient(responses={
        ("DELETE", f"/repos/{ORG}/{REPO}/keys/42"): GiteaApiError("server error", status_code=500),
    })
    service = DeployKeyService(client=client, store=FakeDeployKeyStore())

    with pytest.raises(GiteaApiError):
        service.revoke(organization_name=ORG, repository_name=REPO, key_id=42)


def test_outbox_worker_create_persists_binding_and_completes():
    """worker 处理 create 操作后保存 binding 并标记完成。"""
    from backend.services.deploy_key import DeployKeyOutboxWorker, DeployKeyService

    client = FakeClient(responses={
        ("POST", f"/repos/{ORG}/{REPO}/keys"): {"id": 77, "title": "ws-key"},
    })
    store = FakeDeployKeyStore(claimed={
        "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "owner_plugin_id": "consumer-plugin",
        "project_id": PROJECT_ID,
        "code_repository_id": CODE_REPO_ID,
        "consumer_resource_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "purpose": "interactive_git",
        "gitea_repository_id": REPO_ID,
        "organization_name": ORG,
        "repository_name": REPO,
        "key_id": None,
        "operation": "create",
        "title": "ws-key",
        "public_key": PUBLIC_KEY,
        "read_only": True,
        "idempotency_key": f"deploy-key-create:{CODE_REPO_ID}",
    })
    worker = DeployKeyOutboxWorker(
        store=store,
        deploy_key_service=DeployKeyService(client=client, store=store),
        clock=lambda: NOW,
    )

    result = worker.process_one()
    assert result["status"] == "completed"
    assert len(store.saved_bindings) == 1
    assert store.saved_bindings[0]["key_id"] == 77
    assert store.saved_bindings[0]["state"] == "active"
    assert len(store.completed) == 1
    assert store.failed == []


def test_outbox_worker_revoke_marks_revoked_and_completes():
    """worker 处理 revoke 操作后标记 binding 已撤销并标记完成。"""
    from backend.services.deploy_key import DeployKeyOutboxWorker, DeployKeyService

    client = FakeClient(responses={
        ("DELETE", f"/repos/{ORG}/{REPO}/keys/77"): None,
    })
    store = FakeDeployKeyStore(claimed={
        "id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "owner_plugin_id": "consumer-plugin",
        "project_id": PROJECT_ID,
        "code_repository_id": CODE_REPO_ID,
        "consumer_resource_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "purpose": "interactive_git",
        "gitea_repository_id": REPO_ID,
        "organization_name": ORG,
        "repository_name": REPO,
        "key_id": 77,
        "operation": "revoke",
        "title": "ws-key",
        "public_key": "",
        "read_only": True,
        "idempotency_key": f"deploy-key-revoke:{CODE_REPO_ID}",
    })
    worker = DeployKeyOutboxWorker(
        store=store,
        deploy_key_service=DeployKeyService(client=client, store=store),
        clock=lambda: NOW,
    )

    result = worker.process_one()
    assert result["status"] == "completed"
    assert len(store.revoked) == 1
    assert store.revoked[0]["code_repository_id"] == CODE_REPO_ID
    assert len(store.completed) == 1


def test_outbox_worker_retries_on_500_with_backoff():
    """500 错误时 bounded backoff 重试。"""
    from backend.services.deploy_key import DeployKeyOutboxWorker, DeployKeyService
    from backend.client import GiteaApiError

    client = FakeClient(responses={
        ("POST", f"/repos/{ORG}/{REPO}/keys"): GiteaApiError("server error", status_code=500),
    })
    store = FakeDeployKeyStore(claimed={
        "id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "owner_plugin_id": "consumer-plugin",
        "project_id": PROJECT_ID,
        "code_repository_id": CODE_REPO_ID,
        "consumer_resource_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "purpose": "interactive_git",
        "gitea_repository_id": REPO_ID,
        "organization_name": ORG,
        "repository_name": REPO,
        "key_id": None,
        "operation": "create",
        "title": "ws-key",
        "public_key": "ssh-ed25519 AAAA",
        "read_only": True,
        "idempotency_key": f"deploy-key-create-retry:{CODE_REPO_ID}",
    })
    worker = DeployKeyOutboxWorker(
        store=store,
        deploy_key_service=DeployKeyService(client=client, store=store),
        clock=lambda: NOW,
    )

    result = worker.process_one()
    assert result["status"] == "retry"
    assert len(store.failed) == 1
    assert store.failed[0][1] == "upstream_error"
    assert store.failed[0][2] == NOW + timedelta(seconds=5)
    assert store.completed == []


def test_outbox_worker_returns_idle_when_no_pending():
    """无待处理任务时返回 idle。"""
    from backend.services.deploy_key import DeployKeyOutboxWorker, DeployKeyService

    store = FakeDeployKeyStore(claimed=None)
    worker = DeployKeyOutboxWorker(
        store=store,
        deploy_key_service=DeployKeyService(client=FakeClient(), store=store),
        clock=lambda: NOW,
    )
    result = worker.process_one()
    assert result == {"status": "idle"}
