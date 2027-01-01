"""业务日志多后端存储安全边界测试（Milestone 7）。"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import uuid

import pytest
from rest_framework.test import APIClient

from src.apps.core.business_logs.contracts import (
    LogDeletionSelector,
    LogEventV1,
    LogQueryFilter,
    LogScope,
)
from src.apps.core.business_logs.cursor import (
    CursorInvalidError,
    CursorPayload,
    decode_cursor,
    encode_cursor,
)
from src.apps.core.business_logs.deletion import create_deletion_rule
from src.apps.core.business_logs.models import LogBackendProfile
from src.apps.core.business_logs.routing import ensure_default_routing
from src.apps.core.business_logs.service import BusinessLogService
from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
from src.apps.permission_manager.services import PermissionSeedService
from src.apps.user_manager.models import User
from src.util.jwtUtils import generate_access_token

pytestmark = pytest.mark.django_db


def _make_api_client(group_key: str) -> APIClient:
    PermissionSeedService().sync_tables()
    group, _ = PermissionGroup.objects.get_or_create(
        key=group_key,
        defaults={
            "name": group_key,
            "name_key": f"permission.group.{group_key}",
            "disable": False,
            "builtin": group_key == "super_admin",
        },
    )
    user = User.objects.create(
        userName=f"u_{group_key}_{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:8]}@test.local",
        password="pw",
        passwordSalt="salt",
    )
    UserGroupMembership.objects.create(user=user, group=group)
    token = generate_access_token(user_id=user.id, username=user.userName)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client


def test_unprivileged_user_cannot_access_log_storage_settings():
    ensure_default_routing()
    client = _make_api_client("normal_viewer")
    assert client.get("/api/settings/log-storage/config").status_code == 403
    assert client.get("/api/settings/log-storage/health").status_code == 403
    assert (
        client.post(
            "/api/settings/log-storage/profiles",
            {"driver": "django", "expected_revision": "0"},
            format="json",
        ).status_code
        == 403
    )


def test_credential_never_echoed_and_embedded_uri_password_rejected():
    ensure_default_routing()
    client = _make_api_client("super_admin")
    resp_bad = client.post(
        "/api/settings/log-storage/profiles",
        {
            "driver": "clickhouse",
            "endpoint": "https://user:pass@ch.internal:8443",
            "database_name": "tenon",
            "expected_revision": "0",
        },
        format="json",
    )
    assert resp_bad.status_code == 400

    resp_ok = client.post(
        "/api/settings/log-storage/profiles",
        {
            "driver": "clickhouse",
            "endpoint": "https://ch.internal:8443",
            "database_name": "tenon",
            "credential_ref": "secret:my-secret-token",
            "expected_revision": "0",
        },
        format="json",
    )
    assert resp_ok.status_code == 201
    assert "my-secret-token" not in json.dumps(resp_ok.json())


def test_unknown_fields_and_identity_attr_collision_rejected():
    ensure_default_routing()
    client = _make_api_client("super_admin")
    bad_field = client.post(
        "/api/settings/log-storage/profiles",
        {
            "driver": "django",
            "expected_revision": "0",
            "raw_sql": "DROP TABLE users",
        },
        format="json",
    )
    assert bad_field.status_code == 400

    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="reserved identity field"):
        LogEventV1(
            event_id=str(uuid.uuid4()),
            owner="audit",
            scope_id="global",
            kind="operation",
            occurred_at=now,
            accepted_at=now,
            resource_type="user",
            resource_id="u1",
            attrs={"scope_id": "hijacked"},
        )


def test_cross_scope_read_and_delayed_replay_after_deletion_blocked():
    ensure_default_routing()
    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    scope_a = LogScope(owner="training-core", scope_id="proj-a")
    scope_b = LogScope(owner="training-core", scope_id="proj-b")
    eid = str(uuid.uuid4())
    ev = LogEventV1(
        event_id=eid,
        owner="training-core",
        scope_id="proj-a",
        kind="output",
        occurred_at=now,
        accepted_at=now,
        resource_type="training_job",
        resource_id="j1",
        execution_id="e1",
        stream="stdout",
        seq=0,
        body=b"secret-output",
    )
    svc = BusinessLogService()
    svc.append_batch(scope_a, [ev])

    # 跨项目不可见
    assert svc.query(scope_b, LogQueryFilter(execution_id="e1")).items == ()

    # 删除后延迟重传不得复活
    svc.delete_scope(
        scope_a,
        LogDeletionSelector(selector_type="event", kind="output", event_id=eid),
        created_by="admin",
    )
    replay_res = svc.append_batch(scope_a, [ev])
    assert replay_res.items[0].status == "deleted"
    assert svc.query(scope_a, LogQueryFilter(execution_id="e1")).items == ()


def test_cursor_cross_actor_reuse_rejected():
    token = encode_cursor(
        CursorPayload(
            actor_ref="user:1",
            auth_version=1,
            query_hash="q1",
            epoch=1,
            deletion_revision=0,
            direction="older",
            sort_key=("2026-12-30T12:00:00+00:00", str(uuid.uuid4())),
        )
    )
    with pytest.raises(CursorInvalidError):
        decode_cursor(
            token,
            expected_actor_ref="user:2",
            expected_auth_version=1,
            expected_query_hash="q1",
            expected_epoch=1,
            expected_deletion_revision=0,
            expected_direction="older",
        )
