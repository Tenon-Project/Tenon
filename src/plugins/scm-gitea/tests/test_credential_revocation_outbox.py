"""R35-1：凭据撤销 outbox 单元测试。

验证 ``CredentialControlPlane.revoke`` 在 outbox 模式下立即标记本地
grant 已撤销并计算 residual，外部 Gitea DELETE 异步入队；worker 处理
outbox 条目时执行 Gitea DELETE，404 容错，失败 bounded backoff。
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest


PROJECT_ID = "123e4567-e89b-12d3-a456-426614174000"
WORKSPACE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
GRANT_ID = "cccccccc-cccc-cccc-cccc-cccccccccccc"


class FakeOutboxStore:
    """记录 outbox 操作的 fake store。"""

    def __init__(self):
        """初始化 outbox 操作的记录槽。"""
        self.enqueued = []
        self.claimed = None
        self.completed = []
        self.failed = []

    def enqueue_credential_revocation(self, record):
        """入队一条凭据撤销记录并返回副本。"""
        self.enqueued.append(dict(record))
        return dict(record)

    def claim_credential_revocation(self, now):
        """认领一条待处理撤销条目；无条目时返回 None。"""
        if self.claimed is None:
            return None
        result = dict(self.claimed)
        self.claimed = None
        return result

    def complete_credential_revocation(self, outbox_id, completed_at):
        """标记 outbox 条目完成并记录完成时间。"""
        self.completed.append((outbox_id, completed_at))

    def fail_credential_revocation(self, outbox_id, error_code, available_at):
        """标记 outbox 条目失败，记录错误码与下次可执行时间。"""
        self.failed.append((outbox_id, error_code, available_at))


class FakeGrantStore:
    """记录 grant 操作的 fake store。"""

    def __init__(self, grant=None):
        """初始化 grant 记录与撤销标记列表。"""
        self.grant = grant or {
            "id": GRANT_ID,
            "owner_plugin_id": "consumer-plugin",
            "project_id": PROJECT_ID,
            "workspace_id": WORKSPACE_ID,
            "grant_kind": "oauth_shared",
            "oauth_application_id": None,
            "fencing_epoch": 7,
            "expires_at": datetime(2026, 7, 13, 13, 0, tzinfo=timezone.utc),
            "revoked_at": None,
            "residual_until": None,
            "version": 1,
        }
        self.marked = []

    def get_credential_grant(self, grant_id):
        """按 grant ID 返回记录副本，不存在时返回 None。"""
        return dict(self.grant) if str(grant_id) == GRANT_ID else None

    def mark_grant_revoked(self, grant_id, **changes):
        """标记 grant 已撤销并记录更新字段。"""
        self.marked.append((grant_id, changes))
        self.grant.update(changes)
        return dict(self.grant)


class AllowStorageGate:
    """测试替身：项目写入配额检查恒放行。"""

    def require_writable(self, project_id, *, allow_bootstrap):
        """返回恒通过的配额检查结果。"""
        return {"source": "test", "quota_state": "within_limit"}


def _revoke_payload(**changes):
    """构造默认撤销请求载荷，可用 changes 覆盖字段。"""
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


def test_revoke_in_outbox_mode_marks_local_and_enqueues_without_external_call():
    """outbox 模式下 revoke 立即 mark 本地 + 入队，不调 Gitea DELETE。"""
    from backend.services.credential_control_plane import CredentialControlPlane

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    grant_store = FakeGrantStore()
    enqueued = []

    def enqueue(**kwargs):
        """记录传入 outbox 的撤销条目参数。"""
        enqueued.append(kwargs)

    external_calls = []

    def revoke_grant(**kwargs):
        """模拟外部 Gitea 撤销调用并记录参数。"""
        external_calls.append(kwargs)
        return {"revoked_at": now, "residual_until": now}

    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=grant_store,
        resolve_secret=lambda ref: "",
        store_secret=lambda key, value: "",
        delete_secret=lambda ref: None,
        exchange_refresh=lambda refresh, scope: {},
        revoke_grant=revoke_grant,
        enqueue_revocation=enqueue,
        now=lambda: now,
        audit=lambda *args: None,
    )

    result = service.revoke(_revoke_payload())

    assert result["revoked"] is True
    assert result["revoked_at"] == now
    # 共享 grant 的 residual 取 max(expires_at, now)
    assert result["residual_until"] == grant_store.grant["expires_at"]
    # 本地 mark 被调用
    assert len(grant_store.marked) == 1
    # 外部 DELETE 未被调用
    assert external_calls == []
    # outbox 入队被调用
    assert len(enqueued) == 1
    assert enqueued[0]["grant_id"] == GRANT_ID
    assert enqueued[0]["grant_kind"] == "oauth_shared"
    assert enqueued[0]["reason"] == "workspace_stopped"


def test_revoke_in_sync_mode_calls_external_revoke_directly():
    """无 enqueue_revocation 时退回同步模式，直接调 _revoke_grant。"""
    from backend.services.credential_control_plane import CredentialControlPlane

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    grant_store = FakeGrantStore()
    external_calls = []

    def revoke_grant(**kwargs):
        """模拟同步模式下的外部 Gitea 撤销调用。"""
        external_calls.append(kwargs)
        return {"revoked_at": now, "residual_until": now}

    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=grant_store,
        resolve_secret=lambda ref: "",
        store_secret=lambda key, value: "",
        delete_secret=lambda ref: None,
        exchange_refresh=lambda refresh, scope: {},
        revoke_grant=revoke_grant,
        now=lambda: now,
        audit=lambda *args: None,
    )

    result = service.revoke(_revoke_payload())

    assert result["revoked"] is True
    assert len(external_calls) == 1
    assert external_calls[0]["grant_kind"] == "oauth_shared"


def test_outbox_worker_completes_on_successful_external_revoke():
    """worker 成功执行 Gitea DELETE 后标记完成。"""
    from backend.services.credential_outbox import CredentialRevocationOutboxWorker

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = FakeOutboxStore()
    store.claimed = {
        "id": "dddddddd-dddd-dddd-dddd-dddddddddddd",
        "grant_id": GRANT_ID,
        "grant_kind": "oauth_shared",
        "expires_at": now + timedelta(seconds=300),
        "reason": "workspace_stopped",
        "oauth_application_id": None,
    }
    revoke_calls = []

    def revoke_grant(**kwargs):
        """模拟外部 Gitea 撤销成功。"""
        revoke_calls.append(kwargs)
        return {"revoked_at": now}

    worker = CredentialRevocationOutboxWorker(
        store=store,
        revoke_grant=revoke_grant,
        clock=lambda: now,
    )

    result = worker.process_one()
    assert result["status"] == "completed"
    assert len(revoke_calls) == 1
    assert len(store.completed) == 1
    assert store.failed == []


def test_outbox_worker_tolerates_404_and_completes():
    """Gitea 返回 404（grant 已不存在）时标记完成，不重试。"""
    from backend.services.credential_outbox import CredentialRevocationOutboxWorker
    from backend.client import GiteaApiError

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = FakeOutboxStore()
    store.claimed = {
        "id": "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
        "grant_id": GRANT_ID,
        "grant_kind": "oauth_isolated",
        "expires_at": now,
        "reason": "permission_revoked",
        "oauth_application_id": 99,
    }

    def revoke_grant(**kwargs):
        """模拟 Gitea 返回 404（grant 已不存在）。"""
        raise GiteaApiError("not found", status_code=404)

    worker = CredentialRevocationOutboxWorker(
        store=store,
        revoke_grant=revoke_grant,
        clock=lambda: now,
    )

    result = worker.process_one()
    assert result["status"] == "completed"
    assert store.failed == []


def test_outbox_worker_retries_on_non_404_error_with_backoff():
    """非 404 错误时 bounded backoff 重试。"""
    from backend.services.credential_outbox import CredentialRevocationOutboxWorker
    from backend.client import GiteaApiError

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = FakeOutboxStore()
    store.claimed = {
        "id": "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "grant_id": GRANT_ID,
        "grant_kind": "oauth_shared",
        "expires_at": now + timedelta(seconds=300),
        "reason": "workspace_stopped",
        "oauth_application_id": None,
    }

    def revoke_grant(**kwargs):
        """模拟外部 Gitea 返回 500 错误。"""
        raise GiteaApiError("server error", status_code=500)

    worker = CredentialRevocationOutboxWorker(
        store=store,
        revoke_grant=revoke_grant,
        clock=lambda: now,
    )

    result = worker.process_one()
    assert result["status"] == "retry"
    assert len(store.failed) == 1
    assert store.failed[0][1] == "upstream_error"
    assert store.failed[0][2] == now + timedelta(seconds=5)
    assert store.completed == []


def test_outbox_worker_returns_idle_when_no_pending():
    """无待处理任务时返回 idle。"""
    from backend.services.credential_outbox import CredentialRevocationOutboxWorker

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = FakeOutboxStore()
    worker = CredentialRevocationOutboxWorker(
        store=store,
        revoke_grant=lambda **kwargs: {},
        clock=lambda: now,
    )
    result = worker.process_one()
    assert result == {"status": "idle"}
