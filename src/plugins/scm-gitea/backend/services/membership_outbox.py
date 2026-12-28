"""成员同步 outbox 服务与 worker。

把成员角色变更先持久化为期望状态（desired membership），再由 worker
异步应用到 Gitea 团队；支持版本乱序收敛、失败退避重试与凭据撤销联动。
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from ..serializers import stable_user_name


# 角色优先级序（用于比较与排序），removed 视为最低。
ROLE_ORDER = {"removed": 0, "read": 1, "write": 2, "admin": 3}
# 受管理的团队角色集合（不含 removed）。
MANAGED_ROLES = ("admin", "write", "read")


class MembershipOutboxService:
    """成员变更 outbox 入队服务：记录期望状态与待应用变更。"""

    def __init__(self, *, store):
        """初始化服务。

        Args:
            store: outbox 存储仓储，提供 ``record_membership_change``。
        """
        self._store = store

    def request_change(
        self,
        *,
        project_id: object,
        user_id: object,
        desired_role: str,
        membership_version: int,
    ) -> dict:
        """记录一次成员角色变更请求。

        Args:
            project_id: 项目 UUID。
            user_id: Panel 用户主键。
            desired_role: 期望角色，含 ``removed``。
            membership_version: 成员关系版本号（正整数）。

        Returns:
            入队后的 outbox 记录。

        Raises:
            ValueError: 字段类型或取值非法（非 UUID、非正整数、
                角色不在允许集合内）。
        """
        normalized_project_id = _uuid(project_id, "project_id")
        desired = _role(desired_role)
        normalized_user_id = _positive_int(user_id, "user_id")
        version = _positive_int(membership_version, "membership_version")
        username = stable_user_name(normalized_user_id)

        operation = "delete" if desired == "removed" else "upsert"
        desired_record = {
            "project_id": normalized_project_id,
            "user_id": normalized_user_id,
            "username": username,
            "desired_role": desired,
            "membership_version": version,
            "state": "removed" if desired == "removed" else "active",
        }
        return self._store.record_membership_change(desired_record, {
            "project_id": normalized_project_id,
            "user_id": normalized_user_id,
            "username": username,
            "desired_role": desired,
            "membership_version": version,
            "operation": operation,
            "idempotency_key": f"{normalized_project_id}:{normalized_user_id}:{version}",
            "state": "pending",
            "attempts": 0,
        })


class MembershipOutboxWorker:
    """成员同步 outbox worker：把期望角色应用到 Gitea 团队。"""

    def __init__(self, *, store, membership_service, revoke_credentials: Callable[[dict[str, object]], None], clock: Callable[[], datetime] | None = None):
        """初始化 worker 依赖。

        Args:
            store: outbox 存储仓储，提供认领、完成与失败回写接口。
            membership_service: 成员服务，提供加入/移除团队成员能力。
            revoke_credentials: 凭据撤销回调，成员降级或移除后触发。
            clock: 当前时间提供函数，缺省返回 UTC 当前时间。
        """
        self._store = store
        self._membership = membership_service
        self._revoke_credentials = revoke_credentials
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def process_one(self) -> dict:
        """处理一条成员同步 outbox 条目。

        Returns:
            处理结果字典：``status`` 取 idle/retry/completed；
            completed 时附 ``superseded`` 标记是否应用了更高版本。
        """
        now = self._clock()
        item = self._store.claim_membership(now)
        if not item:
            return {"status": "idle"}
        outbox_id = str(item["id"])
        try:
            current = self._current(item)
            applied = {**item, **current, 'operation': 'delete' if current['desired_role'] == 'removed' else 'upsert'}
            self._apply(applied)
            latest = self._current(item)
            if latest['membership_version'] != applied['membership_version']:
                applied = {**item, **latest, 'operation': 'delete' if latest['desired_role'] == 'removed' else 'upsert'}
                self._apply(applied)
                if self._current(item)['membership_version'] != latest['membership_version']:
                    raise RuntimeError('membership changed during application')
            self._revoke_credentials(applied)
        except Exception:
            attempts = max(1, int(item.get("attempts") or 1))
            delay_seconds = min(300, 5 * (2 ** min(attempts - 1, 10)))
            available_at = now + timedelta(seconds=delay_seconds)
            self._store.fail_membership(outbox_id, "upstream_error", available_at)
            return {
                "status": "retry",
                "outbox_id": outbox_id,
                "available_at": available_at,
            }
        self._store.complete_membership(outbox_id, now)
        return {"status": "completed", "outbox_id": outbox_id,
                "superseded": applied['membership_version'] > item['membership_version']}

    def _current(self, item: dict) -> dict:
        """读取条目对应的最新期望成员状态并做一致性校验。

        Args:
            item: 已认领的 outbox 条目。

        Returns:
            最新的期望成员状态字典。

        Raises:
            ValueError: 期望状态缺失、字段不匹配、版本低于条目版本、
                角色非法，或同版本意图不同。
        """
        current = self._store.get_desired_membership(item['project_id'], item['user_id'])
        if (not isinstance(current, dict) or current.get('project_id') != item['project_id']
                or current.get('user_id') != item['user_id'] or current.get('username') != item['username']
                or type(item.get('membership_version')) is not int
                or type(current.get('membership_version')) is not int
                or current['membership_version'] < item['membership_version']
                or current.get('desired_role') not in ROLE_ORDER):
            raise ValueError('membership source state is invalid')
        if current['membership_version'] == item['membership_version'] and current['desired_role'] != item['desired_role']:
            raise ValueError('membership source intent differs')
        return current

    def _apply(self, item: dict) -> None:
        """把期望角色应用到 Gitea：移除多余角色成员并加入目标角色。

        Args:
            item: 待应用的成员变更条目（含 operation 与 desired_role）。

        Raises:
            ValueError: 用户名与稳定映射不符、操作类型非法或
                操作为 delete 但角色仍为 removed 之外的异常组合。
        """
        project_id = str(item["project_id"])
        username = stable_user_name(item["user_id"])
        if username != str(item.get("username") or ""):
            raise ValueError("outbox username does not match stable mapping")
        desired = _role(item["desired_role"])
        operation = str(item["operation"])
        if operation == "delete":
            for role in MANAGED_ROLES:
                self._membership.remove_member(
                    project_id=project_id,
                    role=role,
                    username=username,
                )
            return
        if operation != "upsert" or desired == "removed":
            raise ValueError("outbox operation is invalid")
        for role in MANAGED_ROLES:
            if role != desired:
                self._membership.remove_member(
                    project_id=project_id,
                    role=role,
                    username=username,
                )
        self._membership.add_member(
            project_id=project_id,
            role=desired,
            username=username,
        )


def _role(value: object) -> str:
    """校验并规范化成员角色字符串。

    Args:
        value: 待校验的角色原始值。

    Returns:
        小写规范化的角色字符串。

    Raises:
        ValueError: 角色不在 ``ROLE_ORDER`` 集合内。
    """
    role = str(value or "").lower()
    if role not in ROLE_ORDER:
        raise ValueError("membership role is invalid")
    return role


def _positive_int(value: object, field: str) -> int:
    """校验并返回正整数。

    Args:
        value: 待校验的原始值。
        field: 用于错误提示的字段名。

    Returns:
        正整数。

    Raises:
        ValueError: 值为布尔、无法转整数、非正数或字符串形式不一致。
    """
    if isinstance(value, bool):
        raise ValueError(f"{field} must be a positive integer")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a positive integer") from exc
    if parsed <= 0 or str(parsed) != str(value):
        raise ValueError(f"{field} must be a positive integer")
    return parsed


def _uuid(value: object, field: str) -> str:
    """把原始值解析为规范 UUID 字符串。

    Args:
        value: 待解析的原始值。
        field: 用于错误提示的字段名。

    Returns:
        规范形式的 UUID 字符串。

    Raises:
        ValueError: 值无法解析为 UUID。
    """
    try:
        return str(uuid.UUID(str(value)))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc


__all__ = [
    "MANAGED_ROLES",
    "MembershipOutboxService",
    "MembershipOutboxWorker",
    "ROLE_ORDER",
]
