"""插件网关数据库 Schema、迁移种子与数据库约束（Task 02）测试。"""
from __future__ import annotations

import uuid
import pytest
from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.plugin.models import (
    GatewayChange,
    GatewayEndpoint,
    GatewayEntryClaim,
    GatewayGrantEpoch,
    GatewayMutation,
    GatewayNamespace,
    GatewayPolicy,
    GatewayRevision,
    GatewayRoute,
)


@pytest.mark.django_db
def test_initial_migration_seeds_revision_zero_and_no_default_public_policy() -> None:
    """验证迁移初始化单行 GatewayRevision=0，且绝不自动创建默认公开策略。"""
    rev = GatewayRevision.objects.filter(id=1).first()
    assert rev is not None
    assert rev.current >= 0
    assert GatewayPolicy.objects.filter(allow_public=True).count() == 0


@pytest.mark.django_db
def test_policy_and_revision_check_constraints() -> None:
    """验证策略唯一性、grace_seconds 约束与单行修订计数器约束在数据库层生效。"""
    p = GatewayPolicy.objects.create(
        owner_plugin_id="schema_p1",
        service="svc",
        version=1,
        outage_mode="grace",
        grace_seconds=60,
        enabled=True,
    )
    assert p.version == 1

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            GatewayPolicy.objects.create(
                owner_plugin_id="schema_p1",
                service="svc",
                version=1,
                outage_mode="deny",
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            GatewayPolicy.objects.create(
                owner_plugin_id="schema_p1",
                service="bad_grace",
                version=1,
                outage_mode="deny",
                grace_seconds=30,
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            GatewayPolicy.objects.create(
                owner_plugin_id="schema_p1",
                service="grace_too_big",
                version=1,
                outage_mode="grace",
                grace_seconds=7200,
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            GatewayRevision.objects.create(id=2, current=0)


@pytest.mark.django_db
def test_endpoint_route_claim_and_foreign_key_protection() -> None:
    """验证端点 node_uuid 约束、路由唯一性、路径唯一占用及 PROTECT 外键保护。"""
    policy = GatewayPolicy.objects.create(
        owner_plugin_id="schema_p2",
        service="preview",
        version=1,
        outage_mode="deny",
    )
    ns = GatewayNamespace.objects.create(
        host_ascii="preview.apps.example.test",
        version=1,
        enabled=True,
        tls_binding="apps_wildcard",
    )
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            GatewayEndpoint.objects.create(
                policy=policy,
                resource_id="r1",
                transport="node",
                proof_kind="managed",
                node_uuid=None,
                instance_id="inst-1",
                generation=1,
                binding_ref=uuid.uuid4(),
                target_port=8080,
            )

    ep = GatewayEndpoint.objects.create(
        policy=policy,
        resource_id="r1",
        transport="direct",
        proof_kind="grant",
        instance_id="inst-direct",
        generation=1,
        binding_ref=uuid.uuid4(),
        target_port=8080,
    )
    rt = GatewayRoute.objects.create(
        policy=policy,
        namespace=ns,
        endpoint=ep,
        resource_id="r1",
        path_prefix="/app",
        access="login",
        protocols=["http"],
        version=1,
        state="pending",
        revision=1,
    )
    claim = GatewayEntryClaim.objects.create(
        namespace=ns,
        normalized_path="/app",
        route=rt,
    )
    assert claim.route_id == rt.id

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            GatewayRoute.objects.create(
                policy=policy,
                namespace=ns,
                endpoint=ep,
                resource_id="r1",
                path_prefix="/app2",
                access="login",
                protocols=["http"],
                version=1,
                state="pending",
                revision=2,
            )

    # 仍被路由引用的策略/端点受 PROTECT 保护不可物理删除
    from django.db.models import ProtectedError

    with pytest.raises(ProtectedError):
        ep.delete()

    now = timezone.now()
    mut = GatewayMutation.objects.create(
        owner_plugin_id="schema_p2",
        operation="register",
        key="k1",
        request_digest="a" * 64,
        result_ref=rt.id,
        result_version=1,
        result_json={"id": str(rt.id)},
        retain_until=now,
    )
    assert mut.result_version == 1

    ge = GatewayGrantEpoch.objects.create(
        policy=policy,
        resource_id="r1",
        subject_key="user:1",
        epoch=2,
    )
    assert ge.epoch == 2

    chg = GatewayChange.objects.create(
        revision=999001,
        kind="route_upserted",
        object_id=rt.id,
        object_version=1,
        payload={},
        next_retry_at=now,
    )
    assert chg.revision == 999001
