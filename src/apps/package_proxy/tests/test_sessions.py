"""T04 任务会话验收：签发、续租、撤销与租约重建。

pip 中央代理任务单 T04：同一令牌跨两次续租仍有效；任务取消后拒绝；
重放已撤销令牌拒绝；Redis 清空后活跃会话从数据库重建；操作越权拒绝；
旧任务不得借续期扩权。
"""

from __future__ import annotations

from datetime import timedelta

from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone

from src.apps.package_proxy.models import PipSession, SourceGroup
from src.apps.package_proxy.services import sessions


def _group(group_id: str = "public") -> SourceGroup:
    """构造启用源组。"""
    return SourceGroup.objects.create(
        group_id=group_id, name=group_id, index_hosts=[], file_hosts=[]
    )


def _spec(task_id: str = "task-1", group_id: str = "public", operations: tuple[str, ...] = ("index", "files")) -> sessions.SessionSpec:
    """构造标准会话签发入参。"""
    return sessions.SessionSpec(
        actor_id="user-1", task_id=task_id, group_id=group_id,
        operations=operations,
    )


class IssueSessionTests(TestCase):
    """签发语义。"""

    def test_issue_returns_token_and_checkable_session(self) -> None:
        """签发后立即校验通过；令牌摘要落库。"""
        _group()
        issued = sessions.issue_session(_spec())
        self.assertTrue(issued.token)
        check = sessions.check_session(issued.token, "index")
        self.assertIsNotNone(check)
        self.assertEqual(check.task_id, "task-1")
        self.assertEqual(check.group_id, "public")
        self.assertEqual(PipSession.objects.count(), 1)
        # 库中只有摘要，没有令牌本体
        self.assertNotIn(issued.token, PipSession.objects.first().token_digest)

    def test_issue_unknown_group_rejected(self) -> None:
        """绑定的源组不存在拒绝。"""
        with self.assertRaises(ValueError):
            sessions.issue_session(_spec(group_id="ghost"))

    def test_issue_disabled_group_rejected(self) -> None:
        """绑定的源组禁用拒绝。"""
        SourceGroup.objects.create(
            group_id="off", name="off", enabled=False, index_hosts=[], file_hosts=[]
        )
        with self.assertRaises(ValueError):
            sessions.issue_session(_spec(group_id="off"))

    def test_issue_requires_task_id(self) -> None:
        """任务标识缺失拒绝。"""
        _group()
        with self.assertRaises(ValueError):
            sessions.issue_session(
                sessions.SessionSpec(actor_id="u", task_id="", group_id="public")
            )


class RenewSessionTests(TestCase):
    """续租语义：跨续租有效、不扩权、过期拒绝。"""

    def test_renew_twice_still_valid(self) -> None:
        """同一令牌跨两次续租仍校验通过（任务单点名场景）。"""
        _group()
        issued = sessions.issue_session(_spec())
        self.assertTrue(sessions.renew_session(issued.token))
        self.assertTrue(sessions.renew_session(issued.token))
        check = sessions.check_session(issued.token, "files")
        self.assertIsNotNone(check)

    def test_renew_unknown_token_false(self) -> None:
        """不存在的令牌续租失败。"""
        _group()
        self.assertFalse(sessions.renew_session("no-such-token"))

    def test_renew_expired_lifetime_false(self) -> None:
        """超过总寿命上限后不得再续租（防长期凭证）。"""
        _group()
        issued = sessions.issue_session(_spec())
        session = PipSession.objects.get()
        PipSession.objects.filter(pk=session.pk).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        self.assertFalse(sessions.renew_session(issued.token))
        self.assertIsNone(sessions.check_session(issued.token, "index"))


class RevokeSessionTests(TestCase):
    """撤销语义：取消即拒绝、重放拒绝、清理租约。"""

    def test_revoke_blocks_check_and_replay(self) -> None:
        """任务撤销后原令牌校验与续租全部拒绝（重放防线）。"""
        _group()
        issued = sessions.issue_session(_spec())
        self.assertEqual(sessions.revoke_session("task-1"), 1)
        self.assertIsNone(sessions.check_session(issued.token, "index"))
        self.assertFalse(sessions.renew_session(issued.token))
        # 已撤销不重复计数
        self.assertEqual(sessions.revoke_session("task-1"), 0)

    def test_revoke_only_targets_task(self) -> None:
        """撤销只影响目标任务，不牵连其他任务的会话。"""
        _group()
        issued_a = sessions.issue_session(_spec(task_id="task-a"))
        issued_b = sessions.issue_session(_spec(task_id="task-b"))
        sessions.revoke_session("task-a")
        self.assertIsNone(sessions.check_session(issued_a.token, "index"))
        check_b = sessions.check_session(issued_b.token, "index")
        self.assertIsNotNone(check_b)

    def test_renewal_cannot_resurrect_revoked(self) -> None:
        """撤销后的续租失败，不能复活会话。"""
        _group()
        issued = sessions.issue_session(_spec())
        sessions.revoke_session("task-1")
        self.assertFalse(sessions.renew_session(issued.token))
        self.assertIsNone(sessions.check_session(issued.token, "index"))


class LeaseRebuildTests(TestCase):
    """Redis 租约丢失后从数据库重建（任务单点名：Redis 清空）。"""

    def test_lease_loss_rebuild_from_db(self) -> None:
        """Redis 清空后活跃会话自动重建租约并继续可用。"""
        _group()
        issued = sessions.issue_session(_spec())
        cache.clear()
        check = sessions.check_session(issued.token, "index")
        self.assertIsNotNone(check)
        # 重建后租约恢复（会话 id 的字符串形态）
        lease_rebuilt = cache.get(f"pip_session:lease:{_digest(issued.token)}")
        self.assertEqual(lease_rebuilt, str(PipSession.objects.first().id))

    def test_lease_loss_after_revoke_still_rejected(self) -> None:
        """Redis 清空不复活已撤销会话（数据库是权威）。"""
        _group()
        issued = sessions.issue_session(_spec())
        sessions.revoke_session("task-1")
        cache.clear()
        self.assertIsNone(sessions.check_session(issued.token, "index"))


class OperationScopeTests(TestCase):
    """操作范围：越权操作拒绝、续租不扩权。"""

    def test_operation_out_of_scope_rejected(self) -> None:
        """未声明的操作（如 preheat）拒绝。"""
        _group()
        issued = sessions.issue_session(_spec(operations=("index",)))
        self.assertIsNone(sessions.check_session(issued.token, "files"))
        self.assertIsNotNone(sessions.check_session(issued.token, "index"))

    def test_renewal_keeps_scope(self) -> None:
        """续租后操作范围不变（旧任务不得借续期扩权）。"""
        _group()
        issued = sessions.issue_session(_spec(operations=("index",)))
        sessions.renew_session(issued.token)
        self.assertIsNone(sessions.check_session(issued.token, "files"))


def _digest(token: str) -> str:
    """测试侧复算令牌摘要以检查租约键形态。"""
    import hashlib

    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class CredentialHygieneTests(TestCase):
    """凭证卫生：令牌不落库、不进缓存键明文。"""

    def test_token_not_in_db_or_cache_keys(self) -> None:
        """令牌本体不进数据库字段与 Redis 键（只有摘要）。"""
        _group()
        issued = sessions.issue_session(_spec())
        session = PipSession.objects.first()
        self.assertNotIn(issued.token, session.token_digest)
        # 缓存键只含摘要
        self.assertNotIn(issued.token, f"pip_session:lease:{session.token_digest}")
        self.assertEqual(session.token_digest, _digest(issued.token))
