"""R35-3：PAT fallback 服务与撤销 outbox worker 单元测试。

验证 PAT fallback 默认关闭、开启后调 Gitea POST /users/{username}/tokens
创建短期 PAT、撤销调 DELETE 且 404 容错、worker bounded backoff 重试。
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest


PROJECT_ID = "123e4567-e89b-12d3-a456-426614174000"
WORKSPACE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
CODE_REPO_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
USER_ID = 42
NOW = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)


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


class FakePatStore:
    """记录 PAT grant 与 outbox 操作的 fake store。"""

    def __init__(self):
        """初始化各记录列表与待认领条目槽。"""
        self.created_grants = []
        self.revoked_grants = []
        self.expired_grants = []
        self.claimed = None
        self.completed = []
        self.failed = []

    def create_pat_grant(self, record):
        """创建 PAT 授权记录并附加 ID 返回。"""
        self.created_grants.append(dict(record))
        return {"id": "pat-grant-001", **record}

    def get_pat_grant(self, grant_id):
        """恒返回 None（测试不依赖既有授权）。"""
        return None

    def list_expired_pat_grants(self, *, now, limit=100):
        """返回预置的过期 PAT 授权列表。"""
        return tuple(self.expired_grants)

    def mark_pat_grant_revoked(self, grant_id, **changes):
        """标记 PAT 授权已撤销并记录更新字段。"""
        self.revoked_grants.append((grant_id, changes))
        return {"id": str(grant_id), **changes}

    def enqueue_pat_revocation(self, record):
        """返回入队记录副本，不做真实落库。"""
        return dict(record)

    def claim_pat_revocation(self, now):
        """认领一条待处理撤销条目；无条目时返回 None。"""
        if self.claimed is None:
            return None
        result = dict(self.claimed)
        self.claimed = None
        return result

    def complete_pat_revocation(self, outbox_id, completed_at):
        """记录 outbox 条目完成。"""
        self.completed.append((outbox_id, completed_at))

    def fail_pat_revocation(self, outbox_id, error_code, available_at):
        """记录 outbox 条目失败及错误码与下次可执行时间。"""
        self.failed.append((outbox_id, error_code, available_at))


def test_pat_fallback_disabled_by_default():
    """默认关闭时 issue 抛 PatFallbackDisabled。"""
    from backend.services.pat_fallback import PatFallbackDisabled, PatFallbackService

    service = PatFallbackService(
        client=FakeClient(),
        store=FakePatStore(),
        allow_fallback=False,
    )
    with pytest.raises(PatFallbackDisabled):
        service.issue(
            owner_plugin_id="consumer-plugin",
            workspace_id=WORKSPACE_ID,
            project_id=PROJECT_ID,
            user_id=USER_ID,
            repository_ids=(CODE_REPO_ID,),
            scope="read:repository",
            fencing_epoch=7,
        )


def test_pat_fallback_issue_creates_short_lived_pat_and_persists_hash():
    """开启后创建短期 PAT，只保存 hash 不存明文。"""
    from backend.services.pat_fallback import PatFallbackService

    client = FakeClient(responses={
        ("POST", f"/users/sm-u-{USER_ID}/tokens"): {
            "id": 99,
            "sha1": "pat-secret-token",
        },
    })
    store = FakePatStore()
    service = PatFallbackService(
        client=client,
        store=store,
        allow_fallback=True,
        ttl_seconds=600,
        now=lambda: NOW,
    )

    result = service.issue(
        owner_plugin_id="consumer-plugin",
        workspace_id=WORKSPACE_ID,
        project_id=PROJECT_ID,
        user_id=USER_ID,
        repository_ids=(CODE_REPO_ID,),
        scope="read:repository",
        fencing_epoch=7,
    )

    assert result["grant_kind"] == "pat_fallback"
    assert result["password"] == "pat-secret-token"
    assert result["expires_at"] == NOW + timedelta(seconds=600)
    assert result["username"] == f"sm-u-{USER_ID}"
    # grant 只保存 hash
    grant = store.created_grants[0]
    import hashlib
    assert grant["token_hash"] == hashlib.sha256(b"pat-secret-token").hexdigest()
    assert grant["gitea_token_id"] == 99
    assert grant["fencing_epoch"] == 7
    assert "pat-secret-token" not in repr(grant)


def test_pat_fallback_revoke_calls_gitea_delete_and_tolerates_404():
    """revoke 调 Gitea DELETE，404 容错。"""
    from backend.services.pat_fallback import PatFallbackService
    from backend.client import GiteaApiError

    client = FakeClient(responses={
        ("DELETE", f"/users/sm-u-{USER_ID}/tokens/99"): GiteaApiError("not found", status_code=404),
    })
    service = PatFallbackService(client=client, store=FakePatStore(), allow_fallback=True)

    service.revoke(gitea_username=f"sm-u-{USER_ID}", gitea_token_id=99)
    assert client.calls == [("DELETE", f"/users/sm-u-{USER_ID}/tokens/99", None)]


def test_pat_fallback_revoke_rejects_a_missing_token_id():
    """验证撤销缺失 token ID 时被拒绝且不发起外部调用。"""
    from backend.services.pat_fallback import PatFallbackService

    client = FakeClient()
    service = PatFallbackService(client=client, store=FakePatStore(), allow_fallback=True)
    with pytest.raises(ValueError):
        service.revoke(gitea_username="sm-u-42", gitea_token_id=None)
    assert client.calls == []


def test_pat_revocation_worker_completes_on_successful_delete():
    """worker 成功执行 DELETE 后标记完成。"""
    from backend.services.pat_fallback import PatFallbackService, PatRevocationOutboxWorker

    client = FakeClient(responses={
        ("DELETE", f"/users/sm-u-{USER_ID}/tokens/99"): None,
    })
    store = FakePatStore()
    store.claimed = {
        "id": "dddddddd-dddd-dddd-dddd-dddddddddddd",
        "pat_grant_id": "pat-grant-001",
        "gitea_token_id": 99,
        "gitea_username": f"sm-u-{USER_ID}",
        "reason": "workspace_stopped",
    }
    worker = PatRevocationOutboxWorker(
        store=store,
        pat_service=PatFallbackService(client=client, store=store, allow_fallback=True),
        clock=lambda: NOW,
    )

    result = worker.process_one()
    assert result["status"] == "completed"
    assert len(store.completed) == 1
    assert store.failed == []


def test_pat_revocation_worker_retries_on_500_with_backoff():
    """500 错误时 bounded backoff 重试。"""
    from backend.services.pat_fallback import PatFallbackService, PatRevocationOutboxWorker
    from backend.client import GiteaApiError

    client = FakeClient(responses={
        ("DELETE", f"/users/sm-u-{USER_ID}/tokens/99"): GiteaApiError("server error", status_code=500),
    })
    store = FakePatStore()
    store.claimed = {
        "id": "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
        "pat_grant_id": "pat-grant-002",
        "gitea_token_id": 99,
        "gitea_username": f"sm-u-{USER_ID}",
        "reason": "workspace_stopped",
    }
    worker = PatRevocationOutboxWorker(
        store=store,
        pat_service=PatFallbackService(client=client, store=store, allow_fallback=True),
        clock=lambda: NOW,
    )

    result = worker.process_one()
    assert result["status"] == "retry"
    assert len(store.failed) == 1
    assert store.failed[0][1] == "upstream_error"
    assert store.failed[0][2] == NOW + timedelta(seconds=5)
    assert store.completed == []


def test_pat_revocation_worker_returns_idle_when_no_pending():
    """无待处理任务时返回 idle。"""
    from backend.services.pat_fallback import PatFallbackService, PatRevocationOutboxWorker

    store = FakePatStore()
    worker = PatRevocationOutboxWorker(
        store=store,
        pat_service=PatFallbackService(client=FakeClient(), store=store, allow_fallback=True),
        clock=lambda: NOW,
    )
    result = worker.process_one()
    assert result == {"status": "idle"}


def test_pat_fallback_rejects_invalid_ttl():
    """TTL 超出 1-600 范围时拒绝。"""
    from backend.services.pat_fallback import PatFallbackService

    for invalid_ttl in (0, 601, -1):
        with pytest.raises(ValueError, match="TTL"):
            PatFallbackService(
                client=FakeClient(),
                store=FakePatStore(),
                allow_fallback=True,
                ttl_seconds=invalid_ttl,
            )
