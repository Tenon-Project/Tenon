"""Milestone 3 测试：在线配置切换互斥、探测绑定、凭证不回显与迁移状态机/CLI 一致性。"""
from __future__ import annotations

from datetime import datetime, timezone
from io import StringIO
import json
import uuid

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
import pytest
from rest_framework.test import APIClient

from src.apps.core.business_logs.contracts import LogEventV1
from src.apps.core.business_logs.migration_service import (
    LogMigrationService,
    MigrationConflictError,
    MigrationSpec,
)
from src.apps.core.business_logs.models import DjangoLogRecord, LogBackendProfile, LogRouting
from src.apps.core.business_logs.routing import ensure_default_routing

pytestmark = pytest.mark.django_db


def _superuser_client():
    from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
    from src.apps.permission_manager.services import PermissionSeedService
    from src.apps.user_manager.models import User
    from src.util.jwtUtils import generate_access_token

    PermissionSeedService().sync_tables()
    admin_group, _ = PermissionGroup.objects.get_or_create(
        key="super_admin",
        defaults={
            "name": "超级管理员(super_admin)",
            "name_key": "permission.group.superAdmin",
            "disable": False,
            "builtin": True,
        },
    )
    user = User.objects.create(
        userName=f"admin_{uuid.uuid4().hex[:6]}",
        email=f"a_{uuid.uuid4().hex[:6]}@test.local",
        password="pw",
        passwordSalt="salt",
    )
    UserGroupMembership.objects.create(user=user, group=admin_group)
    token = generate_access_token(user_id=user.id, username=user.userName)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client, user


def test_profile_crud_credential_non_echo_and_switch_probe_binding():
    ensure_default_routing()
    client, user = _superuser_client()

    # 拒绝 endpoint 中嵌入明文密码
    bad = client.post(
        "/api/settings/log-storage/profiles",
        {
            "driver": "clickhouse",
            "endpoint": "https://admin:secret@ch.local:8443",
            "database_name": "tenon",
            "expected_revision": "0",
        },
        format="json",
    )
    assert bad.status_code == 400
    assert bad.json()["messageKey"] == "businessLogs.invalid"

    # 创建候选配置且不回显 credential_ref 明文
    created = client.post(
        "/api/settings/log-storage/profiles",
        {
            "driver": "clickhouse",
            "endpoint": "https://ch.local:8443",
            "database_name": "tenon",
            "credential_ref": "secret:log-writer",
            "expected_revision": "0",
        },
        format="json",
    )
    assert created.status_code == 201
    pdata = created.json()["data"]
    assert pdata["credential_configured"] is True
    assert "secret:log-writer" not in json.dumps(pdata)

    # 切换必须绑定有效探测结果
    fake_probe_id = str(uuid.uuid4())
    no_probe = client.post(
        "/api/settings/log-storage/switches",
        {
            "profile_id": pdata["profile_id"],
            "profile_revision": "1",
            "expected_epoch": "1",
            "probe_id": fake_probe_id,
        },
        format="json",
    )
    assert no_probe.status_code == 409
    assert no_probe.json()["messageKey"] == "businessLogs.recheck"

    # 伪造已通过且绑定当前操作者的探测记录
    cache.set(
        f"sm:business_logs:probe:{fake_probe_id}",
        {
            "probe_id": fake_probe_id,
            "state": "completed",
            "profile_id": pdata["profile_id"],
            "profile_revision": "1",
            "actor_ref": f"user:{user.id}",
            "read": True,
            "write": True,
            "purge": True,
        },
        timeout=300,
    )
    sw = client.post(
        "/api/settings/log-storage/switches",
        {
            "profile_id": pdata["profile_id"],
            "profile_revision": "1",
            "expected_epoch": "1",
            "probe_id": fake_probe_id,
        },
        format="json",
    )
    assert sw.status_code == 200
    assert sw.json()["data"]["epoch"] == "2"

    # 活动配置禁止直接原地修改
    mut_active = client.post(
        f"/api/settings/log-storage/profiles/{pdata['profile_id']}",
        {
            "driver": "clickhouse",
            "endpoint": "https://ch2.local:8443",
            "database_name": "tenon",
            "expected_revision": "1",
        },
        format="json",
    )
    assert mut_active.status_code == 409


def test_migration_locks_switch_while_paused_and_releases_on_cancel_with_cli_parity():
    ensure_default_routing()
    ts = datetime(2026, 12, 30, 8, 0, 0, tzinfo=timezone.utc)
    sample_events = [
        LogEventV1(
            event_id=str(uuid.uuid4()),
            owner="audit",
            scope_id="global",
            kind="operation",
            occurred_at=ts,
            accepted_at=ts,
            resource_type="user",
            resource_id="u1",
            body=b"migrated-row",
        )
    ]

    def fake_reader(job, cursor, limit):
        return (sample_events, None)

    svc = LogMigrationService(source_readers={"legacy_audit": fake_reader})
    spec = MigrationSpec(source_ref="legacy-audit", source_kind="legacy_audit", expected_epoch=1, dry_run=False)
    job, created = svc.create_migration(spec, requested_by="user:1", idempotency_key="idem-1")
    assert created is True

    # 重复提交同键同参数返回原任务
    same_job, created2 = svc.create_migration(spec, requested_by="user:1", idempotency_key="idem-1")
    assert created2 is False and same_job.id == job.id

    # 同键不同参数必须 409 冲突
    with pytest.raises(MigrationConflictError):
        svc.create_migration(
            MigrationSpec(source_ref="other", source_kind="legacy_audit", expected_epoch=1, dry_run=False),
            requested_by="user:1",
            idempotency_key="idem-1",
        )

    # 暂停期间仍持有切换锁
    paused = svc.transition(job.id, action="pause", expected_version=job.version, actor="user:1")
    assert paused.state == "paused"
    routing = LogRouting.objects.get(id=1)
    assert routing.active_migration_id == job.id

    # CLI status 共享同一任务编号与状态
    out = StringIO()
    call_command("log_storage", "status", "--job", str(job.id), stdout=out)
    status_json = json.loads(out.getvalue())
    assert status_json["state"] == "paused"

    # CLI 取消任务释放切换锁
    out2 = StringIO()
    call_command("log_storage", "cancel", "--job", str(job.id), "--version", str(paused.version), stdout=out2)
    routing.refresh_from_db()
    assert routing.active_migration_id is None

    # 正式跑完一次迁移验证源数据复制入 Django DB
    job2, _ = svc.create_migration(spec, requested_by="user:1", idempotency_key="idem-2")
    done = svc.run_step(job2.id)
    assert done.state == "completed"
    assert DjangoLogRecord.objects.filter(event_id=sample_events[0].event_id).exists()
    routing.refresh_from_db()
    assert routing.active_migration_id is None
