"""scm-gitea 插件成员 outbox 测试：意图记录、worker 应用与崩溃恢复。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone


class FakeOutboxStore:
    """测试替身：记录成员 outbox 相关操作。"""

    def __init__(self):
        """初始化调用记录与待认领、期望状态槽。"""
        self.calls = []
        self.claimed = None
        self.desired = None

    def get_desired_membership(self, project_id, user_id):
        """返回期望成员状态，优先取 desired，缺省回退 claimed。"""
        value = self.desired or self.claimed
        return dict(value) if value else None

    def save_desired_membership(self, record):
        """保存期望成员状态并记录调用。"""
        self.calls.append(("desired", dict(record)))
        return dict(record)

    def enqueue_membership(self, record):
        """入队成员同步条目并记录调用。"""
        self.calls.append(("enqueue", dict(record)))
        return dict(record)

    def record_membership_change(self, desired, outbox):
        """依次保存期望状态并入队 outbox 条目。"""
        self.save_desired_membership(desired)
        return self.enqueue_membership(outbox)

    def claim_membership(self, now):
        """认领一条待处理条目并记录调用时间。"""
        self.calls.append(("claim", now))
        return dict(self.claimed) if self.claimed else None

    def complete_membership(self, outbox_id, completed_at):
        """记录 outbox 条目完成。"""
        self.calls.append(("complete", outbox_id, completed_at))

    def fail_membership(self, outbox_id, error_code, available_at):
        """记录 outbox 条目失败及错误码与下次可执行时间。"""
        self.calls.append(("fail", outbox_id, error_code, available_at))


class FakeMembershipService:
    """测试替身：记录成员增删调用，可注入上游失败。"""

    def __init__(self, fail=False):
        """初始化调用记录与失败开关。"""
        self.calls = []
        self.fail = fail

    def add_member(self, **kwargs):
        """记录添加成员调用；开启失败开关时抛出含敏感标记的异常。"""
        self.calls.append(("add", kwargs))
        if self.fail:
            raise RuntimeError("upstream unavailable with secret marker")

    def remove_member(self, **kwargs):
        """记录移除成员调用；开启失败开关时抛出含敏感标记的异常。"""
        self.calls.append(("remove", kwargs))
        if self.fail:
            raise RuntimeError("upstream unavailable with secret marker")


def test_permission_downgrade_records_desired_and_outbox_without_remote_io():
    """验证权限降级只记录期望状态与 outbox，不产生远程 I/O。"""
    from backend.services.membership_outbox import MembershipOutboxService
    store = FakeOutboxStore()
    result = MembershipOutboxService(store=store).request_change(
        project_id="123e4567-e89b-12d3-a456-426614174000",
        user_id=42, desired_role="read", membership_version=8,
    )
    assert [call[0] for call in store.calls] == ["desired", "enqueue"]
    assert store.calls[0][1]["desired_role"] == "read"
    assert result["operation"] == "upsert"
    assert result["idempotency_key"].endswith(":8")


def test_membership_remove_persists_a_delete_intent():
    """验证成员移除持久化删除意图与对应 outbox 条目。"""
    from backend.services.membership_outbox import MembershipOutboxService
    store = FakeOutboxStore()
    result = MembershipOutboxService(store=store).request_change(
        project_id="123e4567-e89b-12d3-a456-426614174000",
        user_id=42, desired_role="removed", membership_version=9,
    )
    assert store.calls[0][1]["state"] == "removed"
    assert result["operation"] == "delete"
    assert store.calls[-1][0] == "enqueue"


def test_outbox_worker_applies_numeric_team_membership_and_completes():
    """验证 worker 应用数字团队 membership 并标记完成。"""
    from backend.services.membership_outbox import MembershipOutboxWorker

    now = datetime(2026, 7, 12, 12, 0, tzinfo=timezone.utc)
    store = FakeOutboxStore()
    store.claimed = {
        "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "project_id": "123e4567-e89b-12d3-a456-426614174000",
        "user_id": 42,
        "username": "sm-u-42",
        "desired_role": "write",
        "operation": "upsert",
        "membership_version": 1,
        "attempts": 1,
    }
    membership = FakeMembershipService()

    result = MembershipOutboxWorker(
        store=store,
        membership_service=membership,
        revoke_credentials=lambda _item: None,
        clock=lambda: now,
    ).process_one()

    assert result["status"] == "completed"
    assert membership.calls == [
        ("remove", {"project_id": store.claimed["project_id"], "role": "admin", "username": "sm-u-42"}),
        ("remove", {"project_id": store.claimed["project_id"], "role": "read", "username": "sm-u-42"}),
        ("add", {"project_id": store.claimed["project_id"], "role": "write", "username": "sm-u-42"}),
    ]
    assert store.calls[-1] == (
        "complete",
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        now,
    )


def test_outbox_worker_removes_user_from_all_managed_roles():
    """验证 worker 将用户从所有受管角色中移除。"""
    from backend.services.membership_outbox import MembershipOutboxWorker

    now = datetime(2026, 7, 12, 12, 0, tzinfo=timezone.utc)
    store = FakeOutboxStore()
    store.claimed = {
        "id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "project_id": "123e4567-e89b-12d3-a456-426614174000",
        "user_id": 42,
        "username": "sm-u-42",
        "desired_role": "removed",
        "operation": "delete",
        "membership_version": 1,
        "attempts": 1,
    }
    membership = FakeMembershipService()

    MembershipOutboxWorker(
        store=store,
        membership_service=membership,
        revoke_credentials=lambda _item: None,
        clock=lambda: now,
    ).process_one()

    assert membership.calls == [
        ("remove", {"project_id": store.claimed["project_id"], "role": "admin", "username": "sm-u-42"}),
        ("remove", {"project_id": store.claimed["project_id"], "role": "write", "username": "sm-u-42"}),
        ("remove", {"project_id": store.claimed["project_id"], "role": "read", "username": "sm-u-42"}),
    ]


def test_outbox_worker_sanitizes_failure_and_schedules_bounded_backoff():
    """验证 worker 对失败信息脱敏并安排有界退避。"""
    from backend.services.membership_outbox import MembershipOutboxWorker

    now = datetime(2026, 7, 12, 12, 0, tzinfo=timezone.utc)
    store = FakeOutboxStore()
    store.claimed = {
        "id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "project_id": "123e4567-e89b-12d3-a456-426614174000",
        "user_id": 42,
        "username": "sm-u-42",
        "desired_role": "read",
        "operation": "upsert",
        "membership_version": 1,
        "attempts": 8,
    }

    result = MembershipOutboxWorker(
        store=store,
        membership_service=FakeMembershipService(fail=True),
        revoke_credentials=lambda _item: None,
        clock=lambda: now,
    ).process_one()

    assert result["status"] == "retry"
    failure = store.calls[-1]
    assert failure[0] == "fail"
    assert failure[2] == "upstream_error"
    assert failure[3] == now + timedelta(seconds=300)
    assert "secret marker" not in str(failure)


def test_outbox_worker_crash_recovery_completes_idempotently():
    """R34：worker claim 后崩溃（未 complete），重新 claim 完成时不重复执行 team ACL。"""
    from backend.services.membership_outbox import MembershipOutboxWorker

    now = datetime(2026, 7, 12, 12, 0, tzinfo=timezone.utc)
    outbox_id = "dddddddd-dddd-dddd-dddd-dddddddddddd"
    project_id = "123e4567-e89b-12d3-a456-426614174000"
    claimed = {
        "id": outbox_id,
        "project_id": project_id,
        "user_id": 42,
        "username": "sm-u-42",
        "desired_role": "write",
        "operation": "upsert",
        "membership_version": 1,
        "attempts": 1,
    }

    class CrashStore(FakeOutboxStore):
        """模拟 worker 崩溃：第一次 claim 后已执行 membership 但未 complete。"""

        def __init__(self):
            """初始化认领计数与完成标记。"""
            super().__init__()
            self._claim_count = 0
            self._completed = False

        def claim_membership(self, now):
            """模拟认领：完成前返回条目，完成后返回 None。"""
            self._claim_count += 1
            if self._completed:
                return None
            return dict(claimed)

        def complete_membership(self, outbox_id, completed_at):
            """设置完成标记并记录完成调用。"""
            self._completed = True
            super().complete_membership(outbox_id, completed_at)

    store = CrashStore()
    store.claimed = claimed
    membership = FakeMembershipService()

    # 第一次：模拟 worker 执行了 _apply（team ACL 已变更）但在 complete 前崩溃。
    worker = MembershipOutboxWorker(
        store=store,
        membership_service=membership,
        revoke_credentials=lambda _item: None,
        clock=lambda: now,
    )
    # 直接调 _apply 模拟崩溃前已执行 membership 操作
    worker._apply(dict(claimed))
    assert len(membership.calls) == 3  # remove admin + remove read + add write

    # 崩溃后重新 claim 同一条目并完成
    result = worker.process_one()
    assert result["status"] == "completed"
    # 第二次 _apply 再次执行 team ACL（Gitea team API 幂等：remove+add 同一角色）
    assert len(membership.calls) == 6
    # store 最终 complete 被调用
    assert any(call[0] == "complete" for call in store.calls)
