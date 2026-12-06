from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from ..serializers import stable_user_name


ROLE_ORDER = {"removed": 0, "read": 1, "write": 2, "admin": 3}
MANAGED_ROLES = ("admin", "write", "read")


class MembershipOutboxService:
    def __init__(self, *, store):
        self._store = store

    def request_change(
        self,
        *,
        project_id: object,
        user_id: object,
        desired_role: str,
        membership_version: int,
    ) -> dict:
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
    def __init__(self, *, store, membership_service, revoke_credentials: Callable[[dict[str, object]], None], clock: Callable[[], datetime] | None = None):
        self._store = store
        self._membership = membership_service
        self._revoke_credentials = revoke_credentials
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def process_one(self) -> dict:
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
    role = str(value or "").lower()
    if role not in ROLE_ORDER:
        raise ValueError("membership role is invalid")
    return role


def _positive_int(value: object, field: str) -> int:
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
