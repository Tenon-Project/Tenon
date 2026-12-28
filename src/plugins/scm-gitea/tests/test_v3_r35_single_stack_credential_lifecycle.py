"""R35-4：凭据生命周期单栈验收测试。

验证完整链路：issue credential (OAuth shared) -> revoke (outbox 模式) ->
credential revocation outbox worker drains -> PAT fallback (OAuth 不可用) ->
PAT revoke outbox worker drains。全部用 FakeClient/FakeStore，不依赖
真实 Gitea。
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from .test_deploy_key_control_plane import PUBLIC_KEY


PROJECT_ID = "123e4567-e89b-12d3-a456-426614174000"
WORKSPACE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
REPOSITORY_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
GRANT_ID = "cccccccc-cccc-cccc-cccc-cccccccccccc"
NOW = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)


class FakeClient:
    """记录 Gitea API 调用的 fake client。"""

    def __init__(self, responses=None):
        """初始化调用记录与预置响应表。"""
        self.calls = []
        self._responses = dict(responses or {})

    def request(self, method, path, *, json=None, params=None):
        """记录请求并按 (method, path) 返回预置响应或抛出预置异常。"""
        self.calls.append((method, path, json))
        key = (method, path)
        result = self._responses.get(key)
        if isinstance(result, Exception):
            raise result
        return result


class FakeOutboxStore:
    """凭据撤销 outbox fake store。"""

    def __init__(self, claimed=None):
        """初始化入队、认领、完成与失败记录。"""
        self.enqueued = []
        self.claimed = claimed
        self.completed = []
        self.failed = []

    def enqueue_credential_revocation(self, record):
        """记录入队的凭据撤销条目。"""
        self.enqueued.append(dict(record))
        return dict(record)

    def claim_credential_revocation(self, now):
        """认领待处理的凭据撤销条目（单次）。"""
        if self.claimed is None:
            return None
        result = dict(self.claimed)
        self.claimed = None
        return result

    def complete_credential_revocation(self, outbox_id, completed_at):
        """记录已完成的凭据撤销条目。"""
        self.completed.append((outbox_id, completed_at))

    def fail_credential_revocation(self, outbox_id, error_code, available_at):
        """记录失败的凭据撤销条目。"""
        self.failed.append((outbox_id, error_code, available_at))


class FakeGrantStore:
    """凭据 grant fake store。"""

    def __init__(self):
        """初始化预置的凭据 grant 记录。"""
        self.grant = {
            "id": GRANT_ID,
            "owner_plugin_id": "consumer-plugin",
            "project_id": PROJECT_ID,
            "workspace_id": WORKSPACE_ID,
            "grant_kind": "oauth_shared",
            "oauth_application_id": None,
            "fencing_epoch": 7,
            "expires_at": NOW + timedelta(seconds=600),
            "revoked_at": None,
            "residual_until": None,
            "version": 1,
        }

    def get_credential_grant(self, grant_id):
        """按 ID 返回 grant 副本，不存在时返回 None。"""
        return dict(self.grant) if str(grant_id) == GRANT_ID else None

    def mark_grant_revoked(self, grant_id, **changes):
        """按变更字段更新 grant 并返回副本。"""
        self.grant.update(changes)
        return dict(self.grant)


class AllowStorageGate:
    """始终放行的存储门禁替身。"""

    def require_writable(self, project_id, *, allow_bootstrap):
        """返回可写状态，不做实际配额检查。"""
        return {"source": "test", "quota_state": "within_limit"}


def _issue_payload(**changes):
    """构造凭据签发请求载荷，支持按关键字覆盖。"""
    value = {
        "actor": {"user_id": 42},
        "project_id": PROJECT_ID,
        "workspace_id": WORKSPACE_ID,
        "repository_ids": [REPOSITORY_ID],
        "scope": "write:repository",
        "fencing_epoch": 7,
    }
    value.update(changes)
    return value


def _revoke_payload(**changes):
    """构造凭据撤销请求载荷，支持按关键字覆盖。"""
    value = {
        "actor": {"user_id": 42},
        "project_id": PROJECT_ID,
        "workspace_id": WORKSPACE_ID,
        "grant_id": GRANT_ID,
        "fencing_epoch": 7,
        "reason": "workspace_stopped",
    }
    value.update(changes)
    return value


def test_r35_single_stack_oauth_issue_revoke_outbox_drain():
    """R35 单栈：OAuth issue -> revoke (outbox) -> outbox worker drain。"""
    from backend.services.credential import CredentialService
    from backend.services.credential_control_plane import CredentialControlPlane
    from backend.services.credential_outbox import (
        CredentialRevocationOutboxService,
        CredentialRevocationOutboxWorker,
    )

    grant_store = FakeGrantStore()
    outbox_store = FakeOutboxStore()

    # 不测完整 issue，只设 grant 状态
    enqueued = []

    def enqueue(**kwargs):
        """记录撤销调用并把条目写入 outbox 替身。"""
        enqueued.append(kwargs)
        outbox_store.enqueue_credential_revocation({
            "grant_id": kwargs["grant_id"],
            "owner_plugin_id": kwargs["owner_plugin_id"],
            "project_id": kwargs["project_id"],
            "workspace_id": kwargs["workspace_id"],
            "grant_kind": kwargs["grant_kind"],
            "oauth_application_id": kwargs["oauth_application_id"],
            "expires_at": kwargs["expires_at"],
            "reason": kwargs["reason"],
            "idempotency_key": f"credential-revoke:{kwargs['grant_id']}:{kwargs['reason']}",
            "available_at": NOW,
        })

    control_plane = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=grant_store,
        resolve_secret=lambda ref: "",
        store_secret=lambda key, value: "",
        delete_secret=lambda ref: None,
        exchange_refresh=lambda refresh, scope: {},
        revoke_grant=CredentialService(
            client=FakeClient(),
            store=grant_store,
        ).revoke,
        enqueue_revocation=enqueue,
        now=lambda: NOW,
        audit=lambda *args: None,
    )

    result = control_plane.revoke(_revoke_payload())
    assert result["revoked"] is True
    assert grant_store.grant["revoked_at"] == NOW
    assert len(enqueued) == 1

    outbox_store.claimed = dict(outbox_store.enqueued[0])
    outbox_store.claimed["id"] = "dddddddd-dddd-dddd-dddd-dddddddddddd"

    gitea_client = FakeClient()
    worker = CredentialRevocationOutboxWorker(
        store=outbox_store,
        revoke_grant=CredentialService(
            client=gitea_client,
            store=grant_store,
        ).revoke,
        clock=lambda: NOW,
    )
    worker_result = worker.process_one()
    assert worker_result["status"] == "completed"
    assert len(outbox_store.completed) == 1
    assert outbox_store.failed == []


def test_r35_single_stack_pat_fallback_issue_and_revoke_drain():
    """R35 单栈：PAT fallback issue -> revoke -> outbox worker drain。"""
    from backend.services.pat_fallback import (
        PatFallbackService,
        PatRevocationOutboxWorker,
    )

    # 签发 PAT
    gitea_client = FakeClient(responses={
        ("POST", f"/users/sm-u-42/tokens"): {
            "id": 88,
            "sha1": "pat-token-value",
        },
        ("DELETE", "/users/sm-u-42/tokens/88"): None,
    })

    class PatStore:
        """PAT 授权与撤销 outbox 的 fake store。"""

        def __init__(self):
            """初始化创建、认领、完成与失败记录。"""
            self.created = []
            self.claimed = None
            self.completed = []
            self.failed = []

        def create_pat_grant(self, record):
            """记录创建的 PAT 授权并返回带 ID 的副本。"""
            self.created.append(dict(record))
            return {"id": "pat-grant-001", **record}

        def enqueue_pat_revocation(self, record):
            """记录入队的 PAT 撤销条目并置为待认领。"""
            self.claimed = dict(record)
            self.claimed["id"] = "pat-revoke-001"
            return dict(record)

        def claim_pat_revocation(self, now):
            """认领待处理的 PAT 撤销条目（单次）。"""
            if self.claimed is None:
                return None
            result = dict(self.claimed)
            self.claimed = None
            return result

        def complete_pat_revocation(self, outbox_id, completed_at):
            """记录已完成的 PAT 撤销条目。"""
            self.completed.append((outbox_id, completed_at))

        def fail_pat_revocation(self, outbox_id, error_code, available_at):
            """记录失败的 PAT 撤销条目。"""
            self.failed.append((outbox_id, error_code, available_at))

    pat_store = PatStore()
    pat_service = PatFallbackService(
        client=gitea_client,
        store=pat_store,
        allow_fallback=True,
        ttl_seconds=600,
        now=lambda: NOW,
    )

    issue_result = pat_service.issue(
        owner_plugin_id="consumer-plugin",
        workspace_id=WORKSPACE_ID,
        project_id=PROJECT_ID,
        user_id=42,
        repository_ids=(REPOSITORY_ID,),
        scope="read:repository",
        fencing_epoch=7,
    )
    assert issue_result["grant_kind"] == "pat_fallback"
    assert issue_result["password"] == "pat-token-value"
    assert len(pat_store.created) == 1

    pat_store.enqueue_pat_revocation({
        "pat_grant_id": "pat-grant-001",
        "owner_plugin_id": "consumer-plugin",
        "project_id": PROJECT_ID,
        "workspace_id": WORKSPACE_ID,
        "gitea_token_id": 88,
        "gitea_username": "sm-u-42",
        "reason": "workspace_stopped",
        "idempotency_key": "pat-revoke:pat-grant-001:workspace_stopped",
        "available_at": NOW,
    })
    worker = PatRevocationOutboxWorker(
        store=pat_store,
        pat_service=pat_service,
        clock=lambda: NOW,
    )
    result = worker.process_one()
    assert result["status"] == "completed"
    assert len(pat_store.completed) == 1
    assert pat_store.failed == []
    # Gitea DELETE 被调用
    assert any(call[0] == "DELETE" for call in gitea_client.calls)


def test_r35_single_stack_deploy_key_create_and_revoke_drain():
    """R35 单栈：deploy key create -> revoke -> outbox worker drain。"""
    from backend.services.deploy_key import DeployKeyOutboxWorker, DeployKeyService

    ORG = "sm-p-test"
    REPO = "demo"

    gitea_client = FakeClient(responses={
        ("POST", f"/repos/{ORG}/{REPO}/keys"): {"id": 55, "title": "ws-key"},
        ("DELETE", f"/repos/{ORG}/{REPO}/keys/55"): None,
    })

    class DeployKeyStore:
        """部署密钥绑定与操作 outbox 的 fake store。"""

        def __init__(self):
            """初始化保存、撤销、认领、完成与失败记录。"""
            self.saved = []
            self.revoked = []
            self.claimed = None
            self.completed = []
            self.failed = []

        def save_deploy_key_binding(self, record):
            """记录保存的部署密钥绑定并返回副本。"""
            self.saved.append(dict(record))
            return dict(record)

        def get_deploy_key_binding(self, **identity):
            """始终返回 None，模拟绑定不存在。"""
            return None

        def mark_deploy_key_revoked(self, **identity):
            """记录被标记撤销的部署密钥标识。"""
            self.revoked.append(dict(identity))

        def enqueue_deploy_key_operation(self, record):
            """直接返回入队条目副本，不做持久化。"""
            return dict(record)

        def claim_deploy_key_operation(self, now):
            """认领待处理的部署密钥操作条目（单次）。"""
            if self.claimed is None:
                return None
            result = dict(self.claimed)
            self.claimed = None
            return result

        def complete_deploy_key_operation(self, outbox_id, completed_at):
            """记录已完成的部署密钥操作。"""
            self.completed.append((outbox_id, completed_at))

        def fail_deploy_key_operation(self, outbox_id, error_code, available_at):
            """记录失败的部署密钥操作。"""
            self.failed.append((outbox_id, error_code, available_at))

    store = DeployKeyStore()
    service = DeployKeyService(client=gitea_client, store=store)

    store.claimed = {
        "id": "dk-create-001",
        "owner_plugin_id": "consumer-plugin",
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
        "consumer_resource_id": WORKSPACE_ID,
        "purpose": "interactive_git",
        "gitea_repository_id": 900,
        "organization_name": ORG,
        "repository_name": REPO,
        "key_id": None,
        "operation": "create",
        "title": "ws-key",
        "public_key": PUBLIC_KEY,
        "read_only": True,
        "idempotency_key": f"deploy-key-create:{REPOSITORY_ID}",
    }
    worker = DeployKeyOutboxWorker(
        store=store,
        deploy_key_service=service,
        clock=lambda: NOW,
    )
    create_result = worker.process_one()
    assert create_result["status"] == "completed"
    assert len(store.saved) == 1
    assert store.saved[0]["key_id"] == 55

    store.claimed = {
        "id": "dk-revoke-001",
        "owner_plugin_id": "consumer-plugin",
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
        "consumer_resource_id": WORKSPACE_ID,
        "purpose": "interactive_git",
        "gitea_repository_id": 900,
        "organization_name": ORG,
        "repository_name": REPO,
        "key_id": 55,
        "operation": "revoke",
        "title": "ws-key",
        "public_key": "",
        "read_only": True,
        "idempotency_key": f"deploy-key-revoke:{REPOSITORY_ID}",
    }
    revoke_result = worker.process_one()
    assert revoke_result["status"] == "completed"
    assert len(store.revoked) == 1
    assert store.revoked[0]["code_repository_id"] == REPOSITORY_ID
