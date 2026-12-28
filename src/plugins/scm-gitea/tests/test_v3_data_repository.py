"""scm-gitea 插件 V3 数据仓储测试：FakeHost 声明模型下的仓储行为验证。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.testing.fake_host import FakeHost


def _host() -> FakeHost:
    """构造基础 FakeHost 并声明仓库绑定、Webhook、成员与 OAuth 状态模型。"""
    host = FakeHost(plugin_id="scm-gitea")
    common = ("id", "version", "idempotency_key", "created_at", "updated_at")
    host.declare_model(
        "GiteaRepositoryBinding",
        fields={name: "str" for name in (*common, "gitea_repository_id", "state", "last_commit", "last_synced_at")},
        operations=("get", "list", "create", "update"),
        readable_fields=(*common, "gitea_repository_id", "state", "last_commit", "last_synced_at"),
        writable_fields=("gitea_repository_id", "state", "last_commit", "last_synced_at"),
        filters={"gitea_repository_id": ("eq",), "state": ("eq",)},
        ordering=("id",),
        idempotency_field="idempotency_key",
    ).declare_model(
        "GiteaWebhookDelivery",
        fields={name: "str" for name in (*common, "delivery_id", "event", "event_type", "gitea_repository_id", "payload_sha256", "state", "processed_at")},
        operations=("get", "list", "create", "update"),
        readable_fields=(*common, "delivery_id", "event", "event_type", "gitea_repository_id", "payload_sha256", "state", "processed_at"),
        writable_fields=("delivery_id", "event", "event_type", "gitea_repository_id", "payload_sha256", "state", "processed_at"),
        filters={"delivery_id": ("eq",)},
        ordering=("id",),
        idempotency_field="idempotency_key",
    ).declare_model(
        "GiteaDesiredMembership",
        fields={name: "str" for name in (*common, "project_id", "user_id", "membership_version", "username", "desired_role", "state", "drift_state", "last_synced_version", "last_synced_at")},
        operations=("get", "list", "create", "update"),
        readable_fields=(*common, "project_id", "user_id", "membership_version", "username", "desired_role", "state", "drift_state", "last_synced_version", "last_synced_at"),
        writable_fields=("project_id", "user_id", "membership_version", "username", "desired_role", "state", "drift_state", "last_synced_version", "last_synced_at"),
        filters={"project_id": ("eq",), "user_id": ("eq",), "membership_version": ("eq",)},
        ordering=("id",),
        idempotency_field="idempotency_key",
    ).declare_model(
        "GiteaMembershipOutbox",
        fields={name: "str" for name in (*common, "project_id", "user_id", "membership_version", "username", "desired_role", "operation", "state", "attempts", "last_error", "available_at", "completed_at")},
        operations=("get", "list", "create", "update"),
        readable_fields=(*common, "project_id", "user_id", "membership_version", "username", "desired_role", "operation", "state", "attempts", "last_error", "available_at", "completed_at"),
        writable_fields=("project_id", "user_id", "membership_version", "username", "desired_role", "operation", "state", "attempts", "last_error", "available_at", "completed_at"),
        filters={"idempotency_key": ("eq",), "state": ("eq",), "available_at": ("lte",), "updated_at": ("lte",)},
        ordering=("available_at", "created_at", "id"),
        idempotency_field="idempotency_key",
    ).declare_model(
        "GiteaOAuthAuthorizationState",
        fields={name: "str" for name in (*common, "state_hash", "user_id", "scope", "code_verifier_secret_ref", "expires_at", "consumed_at")},
        operations=("get", "list", "create", "update", "delete"),
        readable_fields=(*common, "state_hash", "user_id", "scope", "code_verifier_secret_ref", "expires_at", "consumed_at"),
        writable_fields=("state_hash", "user_id", "scope", "code_verifier_secret_ref", "expires_at", "consumed_at"),
        filters={"user_id": ("eq",), "state_hash": ("eq",), "consumed_at": ("is_null",), "expires_at": ("lte", "gt")},
        ordering=("expires_at", "consumed_at", "id"),
        idempotency_field="idempotency_key",
    )
    return host


def _oauth_host() -> FakeHost:
    """构造附加 OAuth 用户授权模型的数据仓储测试主机。"""
    return _host().declare_model(
        "GiteaOAuthUserGrant",
        fields={
            "id": "uuid",
            "user_id": "int",
            "scope": "str",
            "refresh_secret_ref": "str",
            "state": "str",
            "version": "bigint",
            "idempotency_key": "str",
            "expires_at": "datetime",
            "authorized_at": "datetime",
            "updated_at": "datetime",
        },
        operations=("get", "list", "create", "update"),
        readable_fields=(
            "id", "user_id", "scope", "refresh_secret_ref", "state", "version",
            "idempotency_key", "expires_at", "authorized_at", "updated_at",
        ),
        writable_fields=("user_id", "scope", "refresh_secret_ref", "state", "expires_at"),
        filters={"user_id": ("eq",)},
        ordering=("id",),
        idempotency_field="idempotency_key",
    )


def _credential_host() -> FakeHost:
    """构造附加凭据授权模型的数据仓储测试主机。"""
    return _host().declare_model(
        "GiteaCredentialGrant",
        fields={
            "id": "uuid", "owner_plugin_id": "str", "workspace_id": "uuid",
            "project_id": "uuid", "user_id": "int", "repository_ids_json": "json",
            "grant_kind": "str", "scope": "str", "token_hash": "str",
            "token_hash_prefix": "str", "refresh_secret_ref": "str",
            "oauth_application_id": "int", "fencing_epoch": "int", "expires_at": "datetime",
            "residual_until": "datetime", "revoked_at": "datetime", "revoke_reason": "str",
            "version": "bigint", "idempotency_key": "str", "created_at": "datetime",
            "updated_at": "datetime",
        },
        operations=("get", "list", "create", "update"),
        readable_fields=(
            "id", "owner_plugin_id", "workspace_id", "project_id", "user_id",
            "repository_ids_json", "grant_kind", "scope", "token_hash", "token_hash_prefix",
            "refresh_secret_ref", "oauth_application_id", "fencing_epoch", "expires_at",
            "residual_until", "revoked_at", "revoke_reason", "version",
            "idempotency_key", "created_at", "updated_at",
        ),
        writable_fields=(
            "owner_plugin_id", "workspace_id", "project_id", "user_id", "repository_ids_json",
            "grant_kind", "scope", "token_hash", "token_hash_prefix", "refresh_secret_ref",
            "oauth_application_id", "fencing_epoch", "expires_at", "residual_until",
            "revoked_at", "revoke_reason",
        ),
        filters={"id": ("eq",)},
        ordering=("id",),
        idempotency_field="idempotency_key",
    )


def _sso_watermark_host() -> FakeHost:
    """构造附加 SSO 撤销水位模型的数据仓储测试主机。"""
    return _host().declare_model(
        "GiteaSsoRevocationWatermark",
        fields={
            "id": "uuid", "user_id": "int", "revoked_after": "datetime",
            "last_event_id": "str", "last_reason": "str",
            "last_serialized_at": "datetime", "version": "bigint",
            "idempotency_key": "str", "created_at": "datetime",
            "updated_at": "datetime",
        },
        operations=("get", "list", "create", "update"),
        readable_fields=(
            "id", "user_id", "revoked_after", "last_event_id", "last_reason",
            "last_serialized_at", "version", "idempotency_key", "created_at",
            "updated_at",
        ),
        writable_fields=(
            "user_id", "revoked_after", "last_event_id", "last_reason",
            "last_serialized_at",
        ),
        filters={"user_id": ("eq",), "revoked_after": ("is_null", "lte", "gt")},
        ordering=("user_id", "updated_at"),
        idempotency_field="idempotency_key",
        defaults={
            "revoked_after": None, "last_event_id": "", "last_reason": "",
            "last_serialized_at": None,
        },
    )


def _sso_nonce_host() -> FakeHost:
    """构造附加 SSO 票据 nonce 与断言模型的数据仓储测试主机。"""
    host = _sso_watermark_host()
    host.declare_model(
        "GiteaSsoTicketNonce",
        fields={
            "id": "uuid", "nonce_hash": "str", "user_id": "int",
            "gitea_username": "str", "audience": "str", "issued_at": "datetime",
            "expires_at": "datetime",
            "consumed_at": "datetime", "version": "bigint", "idempotency_key": "str",
            "created_at": "datetime",
        },
        operations=("get", "list", "create", "update", "delete"),
        readable_fields=(
            "id", "nonce_hash", "user_id", "gitea_username", "audience", "issued_at",
            "expires_at", "consumed_at", "version", "idempotency_key", "created_at",
        ),
        writable_fields=(
            "nonce_hash", "user_id", "gitea_username", "audience", "issued_at",
            "expires_at", "consumed_at",
        ),
        filters={
            "nonce_hash": ("eq",), "user_id": ("eq",), "audience": ("eq",),
            "consumed_at": ("is_null",), "expires_at": ("gt", "lte"),
        },
        ordering=("expires_at", "id"),
        idempotency_field="idempotency_key",
        defaults={"consumed_at": None},
    )
    host.declare_model(
        "GiteaSsoAssertion",
        fields={
            "id": "uuid", "assertion_hash": "str", "user_id": "int",
            "gitea_username": "str", "email": "str",
            "signing_key_fingerprint": "str", "expires_at": "datetime",
            "revoked_at": "datetime", "version": "bigint", "idempotency_key": "str",
            "created_at": "datetime",
        },
        operations=("get", "list", "create", "update", "delete"),
        readable_fields=(
            "id", "assertion_hash", "user_id", "gitea_username", "email",
            "signing_key_fingerprint", "expires_at", "revoked_at", "version",
            "idempotency_key", "created_at",
        ),
        writable_fields=(
            "assertion_hash", "user_id", "gitea_username", "email",
            "signing_key_fingerprint", "expires_at", "revoked_at",
        ),
        filters={
            "assertion_hash": ("eq",), "user_id": ("eq",),
            "revoked_at": ("is_null",), "expires_at": ("gt", "lte"),
        },
        ordering=("expires_at", "id"),
        idempotency_field="idempotency_key",
        defaults={"revoked_at": None},
    )
    return host


def _sso_assertion_host() -> FakeHost:
    """构造 SSO 断言场景的测试主机（与 nonce 主机同构）。"""
    return _sso_nonce_host()


def _sso_cleanup_host() -> FakeHost:
    """构造 SSO 清理场景的测试主机（与 nonce 主机同构）。"""
    return _sso_nonce_host()


def _bootstrap_host() -> FakeHost:
    """构造附加提供方引导操作模型的数据仓储测试主机。"""
    return _host().declare_model(
        "GiteaProviderBootstrap",
        fields={
            "id": "uuid", "provider_key": "str", "idempotency_key": "str",
            "requested_by_user_id": "int", "bootstrap_username": "str",
            "bootstrap_password_secret_ref": "str", "bootstrap_token_id": "int",
            "bootstrap_token_name": "str", "service_username": "str",
            "service_password_secret_ref": "str", "service_token_secret_ref": "str",
            "service_token_id": "int", "service_token_name": "str", "state": "str",
            "attempts": "int", "error_code": "str", "completed_at": "datetime",
            "version": "bigint", "created_at": "datetime", "updated_at": "datetime",
        },
        operations=("get", "list", "create", "update"),
        readable_fields=(
            "id", "provider_key", "idempotency_key", "requested_by_user_id",
            "bootstrap_username", "bootstrap_password_secret_ref", "bootstrap_token_id",
            "bootstrap_token_name", "service_username", "service_password_secret_ref",
            "service_token_secret_ref", "service_token_id", "service_token_name", "state",
            "attempts", "error_code", "completed_at", "version", "created_at", "updated_at",
        ),
        writable_fields=(
            "provider_key", "requested_by_user_id", "bootstrap_username",
            "bootstrap_password_secret_ref", "bootstrap_token_id", "bootstrap_token_name",
            "service_username", "service_password_secret_ref", "service_token_secret_ref",
            "service_token_id", "service_token_name", "state", "attempts", "error_code",
            "completed_at",
        ),
        filters={
            "id": ("eq",), "provider_key": ("eq",), "idempotency_key": ("eq",),
            "state": ("eq", "in"), "updated_at": ("lte",),
            "service_token_secret_ref": ("ne",),
        },
        ordering=("created_at", "updated_at", "id"),
        idempotency_field="idempotency_key",
    )


def _user_mapping_host() -> FakeHost:
    """构造附加用户映射模型的数据仓储测试主机。"""
    return _host().declare_model(
        "GiteaUserMapping",
        fields={
            "id": "uuid", "user_id": "int", "gitea_user_id": "int", "username": "str",
            "display_name": "str", "email": "str", "state": "str", "last_synced_at": "datetime",
            "version": "bigint", "idempotency_key": "str", "created_at": "datetime", "updated_at": "datetime",
        },
        operations=("get", "list", "create", "update"),
        readable_fields=(
            "id", "user_id", "gitea_user_id", "username", "display_name", "email", "state",
            "last_synced_at", "version", "idempotency_key", "created_at", "updated_at",
        ),
        writable_fields=("user_id", "gitea_user_id", "username", "display_name", "email", "state", "last_synced_at"),
        filters={"user_id": ("eq",)},
        ordering=("id",),
        idempotency_field="idempotency_key",
    )


def _object_mapping_host() -> FakeHost:
    """构造附加对象映射模型的数据仓储测试主机。"""
    return _host().declare_model(
        "GiteaObjectMapping",
        fields={
            "id": "uuid", "owner_plugin_id": "str", "object_type": "str", "local_object_id": "str",
            "gitea_object_id": "int", "gitea_owner": "str", "gitea_name": "str", "metadata_json": "json",
            "version": "bigint", "idempotency_key": "str", "created_at": "datetime", "updated_at": "datetime",
        },
        operations=("get", "list", "create", "update"),
        readable_fields=(
            "id", "owner_plugin_id", "object_type", "local_object_id", "gitea_object_id", "gitea_owner",
            "gitea_name", "metadata_json", "version", "idempotency_key", "created_at", "updated_at",
        ),
        writable_fields=("owner_plugin_id", "object_type", "local_object_id", "gitea_object_id", "gitea_owner", "gitea_name", "metadata_json"),
        filters={"object_type": ("eq",), "local_object_id": ("eq", "in")},
        ordering=("id",),
        idempotency_field="idempotency_key",
    )


def _team_mapping_host() -> FakeHost:
    """构造附加团队映射模型的数据仓储测试主机。"""
    return _host().declare_model(
        "GiteaTeamMapping",
        fields={
            "id": "uuid", "project_id": "uuid", "organization_id": "int", "role": "str",
            "team_id": "int", "team_name": "str", "permission": "str", "last_synced_at": "datetime",
            "version": "bigint", "idempotency_key": "str", "created_at": "datetime", "updated_at": "datetime",
        },
        operations=("get", "list", "create", "update"),
        readable_fields=(
            "id", "project_id", "organization_id", "role", "team_id", "team_name", "permission",
            "last_synced_at", "version", "idempotency_key", "created_at", "updated_at",
        ),
        writable_fields=("project_id", "organization_id", "role", "team_id", "team_name", "permission", "last_synced_at"),
        filters={"project_id": ("eq",), "role": ("eq",)},
        ordering=("id",),
        idempotency_field="idempotency_key",
    )


def _repository_binding_host() -> FakeHost:
    """构造仅含仓库绑定模型的独立数据仓储测试主机。"""
    return FakeHost(plugin_id="scm-gitea").declare_model(
        "GiteaRepositoryBinding",
        fields={
            "id": "uuid", "owner_plugin_id": "str", "project_id": "uuid", "code_repository_id": "uuid",
            "gitea_repository_id": "int", "organization_name": "str", "repository_name": "str",
            "default_branch": "str", "https_clone_url": "str", "ssh_clone_url": "str", "webhook_id": "int",
            "webhook_secret_ref": "str", "state": "str", "last_commit": "str", "last_synced_at": "datetime",
            "version": "bigint", "idempotency_key": "str", "created_at": "datetime", "updated_at": "datetime",
        },
        operations=("get", "list", "create", "update"),
        readable_fields=(
            "id", "owner_plugin_id", "project_id", "code_repository_id", "gitea_repository_id", "organization_name",
            "repository_name", "default_branch", "https_clone_url", "ssh_clone_url", "webhook_id", "webhook_secret_ref",
            "state", "last_commit", "last_synced_at", "version", "idempotency_key", "created_at", "updated_at",
        ),
        writable_fields=(
            "owner_plugin_id", "project_id", "code_repository_id", "gitea_repository_id", "organization_name",
            "repository_name", "default_branch", "https_clone_url", "ssh_clone_url", "webhook_id", "webhook_secret_ref",
            "state", "last_commit", "last_synced_at",
        ),
        filters={
            "code_repository_id": ("eq",), "gitea_repository_id": ("eq",), "owner_plugin_id": ("eq",),
            "project_id": ("eq",), "state": ("eq", "in"),
        },
        ordering=("repository_name", "created_at", "id"),
        idempotency_field="idempotency_key",
    )


def _deploy_key_binding_host() -> FakeHost:
    """构造附加部署密钥绑定与 outbox 模型的独立测试主机。"""
    common = ("id", "version", "idempotency_key", "created_at", "updated_at")
    business = (
        "owner_plugin_id", "project_id", "code_repository_id",
        "consumer_resource_id", "purpose", "gitea_repository_id",
        "organization_name", "repository_name", "key_id", "title",
        "key_fingerprint", "read_only", "state",
    )
    return FakeHost(plugin_id="scm-gitea").declare_model(
        "GiteaDeployKeyBinding",
        fields={name: "str" for name in (*common, *business)},
        operations=("get", "list", "create", "update"),
        readable_fields=(*common, *business),
        writable_fields=business,
        filters={
            "owner_plugin_id": ("eq",),
            "code_repository_id": ("eq",),
            "consumer_resource_id": ("eq",),
            "purpose": ("eq",),
            "project_id": ("eq",),
            "state": ("eq",),
            "key_id": ("eq",),
        },
        ordering=("id",),
        idempotency_field="idempotency_key",
    ).declare_model(
        "GiteaDeployKeyOutbox",
        fields={
            name: "str"
            for name in (
                *common, "owner_plugin_id", "project_id", "code_repository_id",
                "consumer_resource_id", "purpose", "gitea_repository_id",
                "organization_name", "repository_name", "key_id", "operation",
                "title", "public_key", "read_only", "state", "attempts",
                "last_error", "available_at", "completed_at",
            )
        },
        operations=("get", "list", "create", "update"),
        readable_fields=(
            *common, "owner_plugin_id", "project_id", "code_repository_id",
            "consumer_resource_id", "purpose", "gitea_repository_id",
            "organization_name", "repository_name", "key_id", "operation",
            "title", "public_key", "read_only", "state", "attempts",
            "last_error", "available_at", "completed_at",
        ),
        writable_fields=(
            "owner_plugin_id", "project_id", "code_repository_id",
            "consumer_resource_id", "purpose", "gitea_repository_id",
            "organization_name", "repository_name", "key_id", "operation",
            "title", "public_key", "read_only", "state", "attempts",
            "last_error", "available_at", "completed_at",
        ),
        filters={
            "idempotency_key": ("eq",),
            "state": ("eq",),
            "operation": ("eq", "in"),
            "updated_at": ("lte",),
            "owner_plugin_id": ("eq",),
            "consumer_resource_id": ("eq",),
            "purpose": ("eq",),
            "available_at": ("lte",),
            "code_repository_id": ("eq",),
        },
        ordering=("available_at", "created_at", "updated_at", "id"),
        idempotency_field="idempotency_key",
    )


def _accounting_inventory_host() -> FakeHost:
    """构造附加对象映射模型的仓库绑定测试主机（计量盘点场景）。"""
    return _repository_binding_host().declare_model(
        "GiteaObjectMapping",
        fields={
            "id": "uuid", "owner_plugin_id": "str", "object_type": "str",
            "local_object_id": "str", "gitea_object_id": "int", "gitea_owner": "str",
            "gitea_name": "str", "metadata_json": "json", "version": "bigint",
            "idempotency_key": "str", "created_at": "datetime", "updated_at": "datetime",
        },
        operations=("get", "list", "create", "update"),
        readable_fields=(
            "id", "owner_plugin_id", "object_type", "local_object_id", "gitea_object_id",
            "gitea_owner", "gitea_name", "metadata_json", "version", "idempotency_key",
            "created_at", "updated_at",
        ),
        writable_fields=(
            "owner_plugin_id", "object_type", "local_object_id", "gitea_object_id",
            "gitea_owner", "gitea_name", "metadata_json",
        ),
        filters={"object_type": ("eq",), "local_object_id": ("eq", "in")},
        ordering=("id",),
        idempotency_field="idempotency_key",
    )


def test_v3_repository_applies_a_webhook_once_without_an_orm_model():
    """验证仓库 Webhook 只应用一次且无需 ORM 模型。"""
    from backend.repositories import ScmDataRepository

    host = _host()
    now = datetime(2026, 7, 14, 12, 0)
    with bind_context(host.context()):
        repository = ScmDataRepository()
        binding = repository.create_repository_binding({
            "gitea_repository_id": 900,
            "state": "active",
            "last_commit": "",
            "last_synced_at": None,
        })
        verified = {
            "delivery_id": "delivery-v3-1",
            "event": "push",
            "event_type": "push",
            "repository_id": 900,
            "payload_sha256": "a" * 64,
            "payload": {"after": "b" * 40},
        }
        first = repository.apply_webhook_delivery(verified, now=now)
        replay = repository.apply_webhook_delivery(verified, now=now)

    assert first["created"] is True
    assert replay["created"] is False
    assert first["binding"]["id"] == binding["id"]
    assert first["binding"]["last_commit"] == "b" * 40
    assert first["delivery"]["state"] == "processed"


def test_v3_repository_claims_outbox_with_cas_and_marks_matching_membership_synced():
    """验证以 CAS 认领 outbox 并将匹配的期望成员标记为已同步。"""
    from backend.repositories import ScmDataRepository

    host = _host()
    now = datetime(2026, 7, 14, 12, 0)
    with bind_context(host.context()):
        repository = ScmDataRepository()
        repository.save_desired_membership({
            "project_id": "project-1",
            "user_id": 7,
            "username": "sm-u-7",
            "desired_role": "write",
            "membership_version": 2,
            "state": "active",
        })
        queued = repository.enqueue_membership({
            "project_id": "project-1",
            "user_id": 7,
            "username": "sm-u-7",
            "desired_role": "write",
            "membership_version": 2,
            "operation": "upsert",
            "idempotency_key": "project-1:7:2",
            "available_at": now,
        })
        claimed = repository.claim_membership(now)
        repository.complete_membership(claimed["id"], now + timedelta(seconds=1))

    assert claimed["id"] == queued["id"]
    assert claimed["state"] == "processing"
    assert repository.claim_membership(now) is None
    desired = repository.get_desired_membership("project-1", 7)
    assert desired is not None
    assert desired["drift_state"] == "synced"
    assert desired["last_synced_version"] == 2


def test_v3_repository_claims_the_earliest_available_outbox_item():
    """验证认领最早可用的 outbox 条目。"""
    from backend.repositories import ScmDataRepository

    host = _host()
    now = datetime(2026, 7, 14, 12, 0)
    with bind_context(host.context()):
        repository = ScmDataRepository()
        later = repository.enqueue_membership({
            "project_id": "project-1", "user_id": 7, "username": "sm-u-7",
            "desired_role": "write", "membership_version": 1, "operation": "upsert",
            "idempotency_key": "project-1:7:1", "available_at": now + timedelta(minutes=2),
        })
        earlier = repository.enqueue_membership({
            "project_id": "project-2", "user_id": 8, "username": "sm-u-8",
            "desired_role": "read", "membership_version": 1, "operation": "upsert",
            "idempotency_key": "project-2:8:1", "available_at": now,
        })
        claimed = repository.claim_membership(now + timedelta(minutes=2))

    assert claimed is not None
    assert claimed["id"] == earlier["id"]
    assert claimed["id"] != later["id"]


def test_v3_repository_retries_failed_membership_and_marks_matching_desired_state():
    """验证重试失败的成员同步并标记匹配的期望状态。"""
    from backend.repositories import ScmDataRepository

    host = _host()
    now = datetime(2026, 7, 14, 12, 0)
    with bind_context(host.context()):
        repository = ScmDataRepository()
        repository.save_desired_membership({
            "project_id": "project-1", "user_id": 7, "username": "sm-u-7", "desired_role": "write",
            "membership_version": 2, "state": "active",
        })
        queued = repository.enqueue_membership({
            "project_id": "project-1", "user_id": 7, "username": "sm-u-7", "desired_role": "write",
            "membership_version": 2, "operation": "upsert", "idempotency_key": "project-1:7:2", "available_at": now,
        })
        claimed = repository.claim_membership(now)
        retry_at = now + timedelta(seconds=5)
        repository.fail_membership(claimed["id"], "upstream_error", retry_at)
        before_retry = repository.claim_membership(now + timedelta(seconds=4))
        retried = repository.claim_membership(retry_at)
        desired = repository.get_desired_membership("project-1", 7)

    assert queued["id"] == claimed["id"]
    assert before_retry is None
    assert retried is not None
    assert retried["attempts"] == 2
    assert desired is not None
    assert desired["drift_state"] == "failed"


def test_v3_repository_consumes_oauth_state_once():
    """验证 OAuth 状态只被消费一次。"""
    from backend.repositories import ScmDataRepository

    host = _host()
    now = datetime(2026, 7, 14, 12, 0)
    with bind_context(host.context()):
        repository = ScmDataRepository()
        created = repository.create_oauth_authorization_state({
            "state_hash": "a" * 64,
            "user_id": 7,
            "scope": "write:repository",
            "code_verifier_secret_ref": "plugin-secret://scm-gitea/oauth/test",
            "expires_at": now + timedelta(minutes=5),
            "consumed_at": None,
        })
        consumed = repository.consume_oauth_authorization_state("a" * 64, now=now)
        replay = repository.consume_oauth_authorization_state("a" * 64, now=now)

    assert created["state"]["id"] == consumed["id"]
    assert consumed["consumed_at"] == now
    assert replay is None


def test_v3_repository_lists_oauth_cleanup_candidates_without_deleting_secrets():
    """验证列出 OAuth 清理候选但不删除密钥。"""
    from backend.repositories import ScmDataRepository

    host = _host()
    now = datetime(2026, 7, 14, 12, 0)
    with bind_context(host.context()):
        repository = ScmDataRepository()
        expired = repository.create_oauth_authorization_state({
            "state_hash": "c" * 64, "user_id": 7, "scope": "read:repository",
            "code_verifier_secret_ref": "plugin-secret://scm-gitea/oauth/expired",
            "expires_at": now - timedelta(seconds=1), "consumed_at": None,
        })["state"]
        repository.create_oauth_authorization_state({
            "state_hash": "d" * 64, "user_id": 8, "scope": "read:repository",
            "code_verifier_secret_ref": "plugin-secret://scm-gitea/oauth/consumed",
            "expires_at": now + timedelta(minutes=5), "consumed_at": None,
        })
        repository.consume_oauth_authorization_state("d" * 64, now=now)
        candidates = repository.list_oauth_authorization_states_for_cleanup(now=now, limit=2)
        deleted = repository.delete_oauth_authorization_state(
            expired["id"],
            secret_ref="plugin-secret://scm-gitea/oauth/expired",
        )

    assert candidates == (
        {"id": expired["id"], "secret_ref": "plugin-secret://scm-gitea/oauth/expired"},
        {"id": candidates[1]["id"], "secret_ref": "plugin-secret://scm-gitea/oauth/consumed"},
    )
    assert deleted is True


def test_v3_repository_paginates_oauth_cleanup_candidates_to_requested_limit():
    """验证 OAuth 清理候选按请求上限分页。"""
    from backend.repositories import ScmDataRepository

    host = _host()
    now = datetime(2026, 7, 14, 12, 0)
    with bind_context(host.context()):
        repository = ScmDataRepository()
        for user_id in range(1, 502):
            repository.create_oauth_authorization_state({
                "state_hash": f"{user_id:064x}", "user_id": user_id, "scope": "read:repository",
                "code_verifier_secret_ref": f"plugin-secret://scm-gitea/oauth/{user_id}",
                "expires_at": now - timedelta(seconds=1), "consumed_at": None,
            })
        candidates = repository.list_oauth_authorization_states_for_cleanup(now=now, limit=501)

    assert len(candidates) == 501


def test_v3_repository_rejects_conflicting_webhook_replay():
    """验证拒绝冲突的 Webhook 重放。"""
    from backend.repositories import DeliveryConflictError, ScmDataRepository

    host = _host()
    with bind_context(host.context()):
        repository = ScmDataRepository()
        repository.record_webhook_delivery({
            "delivery_id": "delivery-v3-conflict",
            "event": "push",
            "event_type": "push",
            "gitea_repository_id": 900,
            "payload_sha256": "a" * 64,
            "state": "received",
        })
        with pytest.raises(DeliveryConflictError, match="payload"):
            repository.record_webhook_delivery({
                "delivery_id": "delivery-v3-conflict",
                "event": "push",
                "event_type": "push",
                "gitea_repository_id": 900,
                "payload_sha256": "b" * 64,
                "state": "received",
            })


def test_v3_repository_replaces_and_rotates_oauth_grant_with_compare_and_swap():
    """验证以比较并交换替换和轮换 OAuth 授权。"""
    from backend.repositories import ScmDataRepository, StaleOAuthGrantVersionError

    host = _oauth_host()
    now = datetime(2026, 7, 14, 12, 0)
    with bind_context(host.context()):
        repository = ScmDataRepository()
        first = repository.replace_oauth_user_grant({
            "user_id": 7,
            "scope": "write:repository",
            "refresh_secret_ref": "plugin-secret://scm-gitea/oauth/user-7-v1",
            "state": "active",
            "expires_at": now + timedelta(hours=24),
        })
        rotated = repository.rotate_oauth_user_grant(
            7,
            expected_version=1,
            changes={
                "refresh_secret_ref": "plugin-secret://scm-gitea/oauth/user-7-v2",
                "version": 2,
                "expires_at": now + timedelta(hours=48),
            },
        )

        with pytest.raises(StaleOAuthGrantVersionError):
            repository.rotate_oauth_user_grant(
                7,
                expected_version=1,
                changes={
                    "refresh_secret_ref": "plugin-secret://scm-gitea/oauth/user-7-v3",
                    "version": 2,
                    "expires_at": now + timedelta(hours=72),
                },
            )

    assert first["old_refresh_secret_ref"] == ""
    assert first["grant"]["version"] == 1
    assert rotated["version"] == 2
    assert rotated["refresh_secret_ref"].endswith("v2")


def test_v3_repository_creates_and_versionedly_revokes_credential_grant():
    """验证创建凭据授权并按版本撤销。"""
    from backend.repositories import ScmDataRepository

    host = _credential_host()
    now = datetime(2026, 7, 14, 12, 0)
    with bind_context(host.context()):
        repository = ScmDataRepository()
        grant = repository.create_credential_grant({
            "owner_plugin_id": "workspace-consumer",
            "workspace_id": "workspace-1",
            "project_id": "project-1",
            "user_id": 7,
            "repository_ids_json": ["repository-1"],
            "grant_kind": "oauth_shared",
            "scope": "write:repository",
            "token_hash": "a" * 64,
            "token_hash_prefix": "a" * 16,
            "refresh_secret_ref": "plugin-secret://scm-gitea/oauth/user-7",
            "oauth_application_id": None,
            "fencing_epoch": 1,
            "expires_at": now + timedelta(minutes=10),
            "residual_until": None,
            "revoked_at": None,
            "revoke_reason": "",
        })
        revoked = repository.mark_grant_revoked(
            grant["id"],
            revoked_at=now,
            residual_until=now + timedelta(minutes=10),
            revoke_reason="workspace_stopped",
        )

    assert revoked["version"] == 2
    assert revoked["owner_plugin_id"] == "workspace-consumer"
    assert revoked["revoked_at"] == now
    assert revoked["revoke_reason"] == "workspace_stopped"


def test_v3_repository_records_repeated_shared_oauth_token_issuances_separately():
    """同一 OAuth token 可被连续签发给同一工作区，不应触发幂等键冲突。"""
    from backend.repositories import ScmDataRepository

    host = _credential_host()
    now = datetime(2026, 7, 14, 12, 0)
    record = {
        "owner_plugin_id": "workspace-consumer",
        "workspace_id": "workspace-1",
        "project_id": "project-1",
        "user_id": 7,
        "repository_ids_json": ["repository-1"],
        "grant_kind": "oauth_shared",
        "scope": "write:repository",
        "token_hash": "a" * 64,
        "token_hash_prefix": "a" * 16,
        "refresh_secret_ref": "plugin-secret://scm-gitea/oauth/user-7",
        "oauth_application_id": None,
        "fencing_epoch": 1,
        "expires_at": now + timedelta(minutes=10),
        "residual_until": None,
        "revoked_at": None,
        "revoke_reason": "",
    }
    with bind_context(host.context()):
        repository = ScmDataRepository()
        first = repository.create_credential_grant(record)
        second = repository.create_credential_grant(record)

    assert first["id"] != second["id"]
    assert first["token_hash"] == second["token_hash"] == "a" * 64
    assert first["idempotency_key"] != second["idempotency_key"]


def test_v3_repository_atomically_consumes_sso_nonce_and_creates_assertion_once():
    """验证原子消费 SSO nonce 并只创建一次断言。"""
    from backend.repositories import ScmDataRepository

    host = _sso_nonce_host()
    now = 1_721_000_000
    with bind_context(host.context()):
        repository = ScmDataRepository()
        issued = repository.issue_sso_ticket_nonce({
            "nonce_hash": "a" * 64,
            "user_id": 7,
            "gitea_username": "sm-u-7",
            "audience": "gitea-sso",
            "issued_at": now,
            "expires_at": now + 60,
        })
        exchanged = repository.exchange_sso_ticket(
            nonce_hash="a" * 64,
            user_id=7,
            audience="gitea-sso",
            ticket_issued_at=now,
            now=now,
            assertion={
                "assertion_hash": "b" * 64,
                "user_id": 7,
                "gitea_username": "sm-u-7",
                "email": "user-7@example.test",
                "signing_key_fingerprint": "9" * 64,
                "expires_at": now + 7200,
            },
        )
        replay = repository.exchange_sso_ticket(
            nonce_hash="a" * 64,
            user_id=7,
            audience="gitea-sso",
            ticket_issued_at=now,
            now=now,
            assertion={
                "assertion_hash": "c" * 64,
                "user_id": 7,
                "gitea_username": "sm-u-7",
                "email": "user-7@example.test",
                "signing_key_fingerprint": "9" * 64,
                "expires_at": now + 7200,
            },
        )

    assert issued["id"] == exchanged["nonce"]["id"]
    assert exchanged["nonce"]["consumed_at"] == datetime.fromtimestamp(now, tz=timezone.utc)
    assert exchanged["assertion"]["assertion_hash"] == "b" * 64
    assert replay is None


def test_v3_repository_issues_finds_and_revokes_sso_assertions():
    """验证签发、查找和撤销 SSO 断言。"""
    from backend.repositories import ScmDataRepository

    host = _sso_assertion_host()
    now = 1_721_000_000
    with bind_context(host.context()):
        repository = ScmDataRepository()
        repository.issue_sso_ticket_nonce({
            "nonce_hash": "a" * 64,
            "user_id": 7,
            "gitea_username": "sm-u-7",
            "audience": "gitea-sso",
            "issued_at": now,
            "expires_at": now + 60,
        })
        exchanged = repository.exchange_sso_ticket(
            nonce_hash="a" * 64,
            user_id=7,
            audience="gitea-sso",
            ticket_issued_at=now,
            now=now,
            assertion={
            "assertion_hash": "b" * 64,
            "user_id": 7,
            "gitea_username": "sm-u-7",
            "email": "user-7@example.test",
            "signing_key_fingerprint": "9" * 64,
            "expires_at": now + 7200,
            },
        )
        active = repository.get_sso_assertion(assertion_hash="b" * 64, now=now)
        revoked = repository.apply_sso_revocation(
            user_id=7,
            event_id="11111111-1111-4111-8111-111111111111",
            reason="logout",
            occurred_at=datetime.fromtimestamp(now + 1, tz=timezone.utc),
        )
        after_revoke = repository.get_sso_assertion(assertion_hash="b" * 64, now=now + 2)

    assert active is not None
    assert active["id"] == exchanged["assertion"]["id"]
    assert revoked == 1
    assert after_revoke is None


def test_v3_repository_revocation_watermark_rejects_older_unexchanged_ticket():
    """验证撤销水位拒绝更早的未兑换票据。"""
    from backend.repositories import ScmDataRepository

    host = _sso_nonce_host()
    now = 1_721_000_000
    with bind_context(host.context()):
        repository = ScmDataRepository()
        repository.issue_sso_ticket_nonce({
            "nonce_hash": "e" * 64,
            "user_id": 7,
            "gitea_username": "sm-u-7",
            "audience": "gitea-sso",
            "issued_at": now,
            "expires_at": now + 60,
        })
        assert repository.apply_sso_revocation(
            user_id=7,
            event_id="22222222-2222-4222-8222-222222222222",
            reason="logout",
            occurred_at=datetime.fromtimestamp(now + 1, tz=timezone.utc),
        ) == 0

        exchanged = repository.exchange_sso_ticket(
            nonce_hash="e" * 64,
            user_id=7,
            audience="gitea-sso",
            ticket_issued_at=now,
            now=now + 2,
            assertion={
                "assertion_hash": "f" * 64,
                "user_id": 7,
                "gitea_username": "sm-u-7",
                "email": "user-7@example.test",
                "signing_key_fingerprint": "9" * 64,
                "expires_at": now + 7200,
            },
        )
        replay = repository.apply_sso_revocation(
            user_id=7,
            event_id="22222222-2222-4222-8222-222222222222",
            reason="logout",
            occurred_at=datetime.fromtimestamp(now + 1, tz=timezone.utc),
        )

    assert exchanged is None
    assert replay == 0


def test_v3_repository_cleans_expired_sso_records_with_one_global_limit():
    """验证以单一全局限额清理过期 SSO 记录。"""
    from backend.repositories import ScmDataRepository

    host = _sso_cleanup_host()
    now = 1_721_000_000
    with bind_context(host.context()):
        repository = ScmDataRepository()
        repository.issue_sso_ticket_nonce({
            "nonce_hash": "c" * 64,
            "user_id": 7,
            "gitea_username": "sm-u-7",
            "audience": "gitea-sso",
            "issued_at": now - 100,
            "expires_at": now - 1,
        })
        repository.exchange_sso_ticket(
            nonce_hash="c" * 64,
            user_id=7,
            audience="gitea-sso",
            ticket_issued_at=now - 100,
            now=now - 2,
            assertion={
                "assertion_hash": "d" * 64,
                "user_id": 7,
                "gitea_username": "sm-u-7",
                "email": "user-7@example.test",
                "signing_key_fingerprint": "9" * 64,
                "expires_at": now - 1,
            },
        )

        first_cleanup = repository.cleanup_sso(now=now, limit=1)
        retained_assertion = repository.get_sso_assertion(assertion_hash="d" * 64, now=now - 2)
        second_cleanup = repository.cleanup_sso(now=now, limit=2)
        missing_assertion = repository.get_sso_assertion(assertion_hash="d" * 64, now=now - 2)

    assert first_cleanup == {"tickets": 1, "assertions": 0}
    assert retained_assertion is not None
    assert second_cleanup == {"tickets": 0, "assertions": 1}
    assert missing_assertion is None


def test_v3_repository_bootstrap_operation_is_singleton_idempotent_and_claimable():
    """验证引导操作单例、幂等且可认领。"""
    from backend.repositories import ScmDataRepository

    now = datetime(2026, 7, 14, 12, 0, tzinfo=timezone.utc)
    host = _bootstrap_host()
    host.freeze_time(int(now.timestamp()))
    record = {
        "id": "11111111-1111-4111-8111-111111111111",
        "idempotency_key": "bootstrap-install-v3-0001",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": "plugin-secret://scm-gitea/bootstrap/admin-password-v3",
        "bootstrap_token_name": "sm-bootstrap-v3",
        "service_username": "sm-scm-service",
        "service_token_name": "tenon-provider",
    }
    with bind_context(host.context()):
        repository = ScmDataRepository()
        first, created = repository.create_bootstrap_operation(record)
        duplicate, duplicate_created = repository.create_bootstrap_operation(record)
        with pytest.raises(ValueError, match="already active"):
            repository.create_bootstrap_operation({
                **record,
                "idempotency_key": "bootstrap-install-v3-0002",
            })
        claimed = repository.claim_bootstrap_operation(first["id"], now=now)
        running_claim = repository.claim_bootstrap_operation(first["id"], now=now)
        host.freeze_time(int((now + timedelta(minutes=6)).timestamp()))
        stale_reconcile = repository.list_bootstrap_operation_ids_for_reconcile(
            now=now + timedelta(minutes=6),
        )
        completed = repository.update_bootstrap_operation(
            first["id"],
            bootstrap_token_id=11,
            service_token_id=22,
            service_token_secret_ref="plugin-secret://scm-gitea/bootstrap/temporary-service-token",
            state="completed",
            completed_at=now + timedelta(minutes=1),
            error_code="",
        )

        ready = repository.provider_ready()
        latest = repository.latest_bootstrap_operation()
        completed_reconcile = repository.list_bootstrap_operation_ids_for_reconcile(now=now)
        repository.update_bootstrap_operation(
            first["id"],
            service_token_secret_ref="",
        )
        reconcile = repository.list_bootstrap_operation_ids_for_reconcile(now=now)

    assert created is True
    assert duplicate_created is False
    assert duplicate["id"] == first["id"]
    assert first["id"] not in {"", record["id"]}
    assert claimed is not None
    assert claimed["state"] == "running"
    assert claimed["attempts"] == 1
    assert running_claim is None
    assert stale_reconcile == (first["id"],)
    assert completed["state"] == "completed"
    assert ready is True
    assert latest is not None
    assert latest["id"] == first["id"]
    assert completed_reconcile == (first["id"],)
    assert reconcile == ()


def test_v3_repository_parses_iso_timestamp_when_claiming_bootstrap_operation():
    """验证认领引导操作时解析 ISO 时间戳。"""
    from backend.repositories import _utc_aware_datetime

    assert _utc_aware_datetime("2026-07-14T12:00:00Z") == datetime(
        2026, 7, 14, 12, 0, tzinfo=timezone.utc,
    )


def test_v3_repository_upserts_user_mapping_by_natural_key_with_cas():
    """验证按自然键以 CAS upsert 用户映射。"""
    from backend.repositories import ScmDataRepository

    host = _user_mapping_host()
    with bind_context(host.context()):
        repository = ScmDataRepository()
        first = repository.save_user_mapping({
            "user_id": 7, "gitea_user_id": 701, "username": "sm-u-7",
            "display_name": "Initial", "email": "user-7@example.test", "state": "active",
            "last_synced_at": None,
        })
        updated = repository.save_user_mapping({
            "user_id": 7, "gitea_user_id": 701, "username": "sm-u-7",
            "display_name": "Updated", "email": "user-7@example.test", "state": "active",
            "last_synced_at": None,
        })
        found = repository.get_user_mapping(7)

    assert updated["id"] == first["id"]
    assert updated["version"] == 2
    assert found is not None
    assert found["display_name"] == "Updated"


def test_v3_repository_upserts_object_mapping_by_type_and_local_id():
    """验证按类型与本地 ID upsert 对象映射。"""
    from backend.repositories import ScmDataRepository

    host = _object_mapping_host()
    with bind_context(host.context()):
        repository = ScmDataRepository()
        first = repository.save_object_mapping({
            "owner_plugin_id": "workspace-consumer", "object_type": "organization",
            "local_object_id": "project-1", "gitea_object_id": 900, "gitea_owner": "sm-p-1",
            "gitea_name": "sm-p-1", "metadata_json": {"name": "Project One"},
        })
        updated = repository.save_object_mapping({
            "owner_plugin_id": "workspace-consumer", "object_type": "organization",
            "local_object_id": "project-1", "gitea_object_id": 900, "gitea_owner": "sm-p-1",
            "gitea_name": "sm-p-1", "metadata_json": {"name": "Renamed"},
        })
        found = repository.get_object_mapping("organization", "project-1")

    assert updated["id"] == first["id"]
    assert updated["version"] == 2
    assert found is not None
    assert found["owner_plugin_id"] == "workspace-consumer"
    assert found["metadata_json"] == {"name": "Renamed"}


def test_v3_repository_upserts_team_mapping_by_project_and_role():
    """验证按项目与角色 upsert 团队映射。"""
    from backend.repositories import ScmDataRepository

    host = _team_mapping_host()
    with bind_context(host.context()):
        repository = ScmDataRepository()
        first = repository.save_team_mapping({
            "project_id": "project-1", "organization_id": 900, "role": "write", "team_id": 701,
            "team_name": "sm-write", "permission": "write", "last_synced_at": None,
        })
        updated = repository.save_team_mapping({
            "project_id": "project-1", "organization_id": 900, "role": "write", "team_id": 702,
            "team_name": "sm-write", "permission": "write", "last_synced_at": None,
        })
        found = repository.get_team_mapping("project-1", "write")

    assert updated["id"] == first["id"]
    assert updated["version"] == 2
    assert found is not None
    assert found["team_id"] == 702


def test_v3_repository_saves_and_lists_repository_bindings_by_declared_owner_scope():
    """验证按声明的 owner 作用域保存和列出仓库绑定。"""
    from backend.repositories import ScmDataRepository

    host = _repository_binding_host()
    with bind_context(host.context()):
        repository = ScmDataRepository()
        first = repository.save_repository_binding({
            "owner_plugin_id": "workspace-consumer", "project_id": "project-1", "code_repository_id": "repo-1",
            "gitea_repository_id": 900, "organization_name": "sm-p-1", "repository_name": "zeta",
            "default_branch": "main", "https_clone_url": "https://git.example/zeta.git", "ssh_clone_url": "ssh://git/zeta.git",
            "webhook_id": None, "webhook_secret_ref": "", "state": "active", "last_commit": "", "last_synced_at": None,
        })
        updated = repository.save_repository_binding({
            **first,
            "webhook_id": 77, "webhook_secret_ref": "plugin-secret://scm-gitea/webhook/repo-1", "state": "active", "last_commit": "", "last_synced_at": None,
        })
        visible = repository.list_repository_bindings(owner_plugin_id="workspace-consumer", project_id="project-1")
        hidden = repository.list_repository_bindings(owner_plugin_id="other-plugin", project_id="project-1")

    assert updated["id"] == first["id"]
    assert updated["version"] == 2
    assert len(visible) == 1
    assert visible[0]["webhook_id"] == 77
    assert hidden == []


def test_v3_repository_upserts_deploy_key_binding_without_writing_technical_fields():
    """验证 upsert 部署密钥绑定不写技术字段。"""
    from backend.repositories import ScmDataRepository

    host = _deploy_key_binding_host()
    record = {
        "owner_plugin_id": "training-workspace",
        "project_id": "11111111-1111-4111-8111-111111111111",
        "code_repository_id": "22222222-2222-4222-8222-222222222222",
        "consumer_resource_id": "33333333-3333-4333-8333-333333333333",
        "purpose": "interactive_git",
        "gitea_repository_id": 900,
        "organization_name": "sm-p-1",
        "repository_name": "workspace-repository",
        "key_id": 701,
        "title": "workspace-interactive",
        "key_fingerprint": "SHA256:workspace",
        "read_only": False,
        "state": "active",
        "idempotency_key": "deploy-key:workspace:interactive",
    }
    with bind_context(host.context()):
        repository = ScmDataRepository()
        created = repository.save_deploy_key_binding(record)
        updated = repository.save_deploy_key_binding({
            **created,
            "title": "workspace-interactive-rotated",
            "key_id": 702,
        })
        found = repository.get_deploy_key_binding(
            owner_plugin_id="training-workspace",
            code_repository_id=record["code_repository_id"],
            consumer_resource_id=record["consumer_resource_id"],
            purpose="interactive_git",
        )

    assert updated["id"] == created["id"]
    assert updated["version"] == 2
    assert found is not None
    assert found["key_id"] == 702
    assert found["title"] == "workspace-interactive-rotated"
    assert found["idempotency_key"] == "deploy-key:workspace:interactive"


def test_v3_repository_enqueues_deploy_key_operation_without_writing_idempotency_field():
    """验证入队部署密钥操作不写幂等字段。"""
    from backend.repositories import ScmDataRepository

    host = _deploy_key_binding_host()
    record = {
        "owner_plugin_id": "training-workspace",
        "project_id": "11111111-1111-4111-8111-111111111111",
        "code_repository_id": "22222222-2222-4222-8222-222222222222",
        "consumer_resource_id": "33333333-3333-4333-8333-333333333333",
        "purpose": "interactive_git",
        "gitea_repository_id": 900,
        "organization_name": "sm-p-1",
        "repository_name": "workspace-repository",
        "key_id": 701,
        "operation": "revoke",
        "title": "workspace-interactive",
        "public_key": "",
        "read_only": False,
        "idempotency_key": "deploy-key-revoke:workspace:interactive",
        "available_at": datetime(2026, 7, 29, 12, 0, tzinfo=timezone.utc),
        "completed_at": None,
    }
    with bind_context(host.context()):
        repository = ScmDataRepository()
        repository.save_deploy_key_binding({
            **{key: record[key] for key in ('owner_plugin_id', 'project_id', 'code_repository_id', 'consumer_resource_id',
                'purpose', 'gitea_repository_id', 'organization_name', 'repository_name', 'key_id', 'title', 'read_only')},
            'state': 'active', 'key_fingerprint': 'SHA256:test-fixture',
        })
        created = repository.enqueue_deploy_key_operation(record)
        replay = repository.enqueue_deploy_key_operation(record)

    assert replay["id"] == created["id"]
    assert replay["idempotency_key"] == record["idempotency_key"]
    assert replay["state"] == "pending"
    assert replay["attempts"] == 0


def test_v3_repository_contains_no_legacy_database_surface():
    """验证仓储实现不含遗留数据库表面。"""
    plugin_root = Path(__file__).resolve().parents[1]
    source = (plugin_root / "backend" / "repositories.py").read_text(encoding="utf-8")

    assert not (plugin_root / "backend" / "services" / "store.py").exists()

    for forbidden in (
        ".objects",
        "get_database(",
        "select_for_update",
        "src.plugin_sdk.database",
        "transaction.atomic",
    ):
        assert forbidden not in source


def _membership_change(*, version=1, role="read"):
    """构造成员变更的期望记录与 outbox 条目对。"""
    desired = {
        "project_id": "123e4567-e89b-12d3-a456-426614174000",
        "user_id": 42, "username": "sm-u-42", "desired_role": role,
        "membership_version": version, "state": "removed" if role == "removed" else "active",
    }
    outbox = {
        **desired, "state": "pending", "attempts": 0,
        "operation": "delete" if role == "removed" else "upsert",
        "idempotency_key": f"{desired['project_id']}:42:{version}",
        "available_at": datetime(2026, 10, 24, tzinfo=timezone.utc),
    }
    return desired, outbox


def test_membership_change_rolls_back_desired_when_enqueue_fails(monkeypatch):
    """验证入队失败时期望记录回滚。"""
    from backend.repositories import ScmDataRepository
    from src.plugin_sdk.data import DataQuery

    host = _host()
    context = host.context()
    def reject(_self, _record, _transaction):
        """模拟 outbox 入队失败。"""
        raise RuntimeError("injected outbox failure")
    monkeypatch.setattr(ScmDataRepository, "_enqueue_membership", reject)
    with bind_context(context):
        repository = ScmDataRepository()
        with pytest.raises(RuntimeError, match="outbox failure"):
            repository.record_membership_change(*_membership_change())
        assert repository.get_desired_membership(_membership_change()[0]["project_id"], 42) is None
        assert context.data.repository("GiteaMembershipOutbox").list(DataQuery()).total == 0


def test_membership_change_replay_preserves_completed_drift_state():
    """验证成员变更重放保留已完成的漂移状态。"""
    from backend.repositories import ScmDataRepository

    host = _host()
    with bind_context(host.context()):
        repository = ScmDataRepository()
        desired, outbox = _membership_change()
        first = repository.record_membership_change(desired, outbox)
        claimed = repository.claim_membership(outbox["available_at"])
        repository.complete_membership(claimed["id"], outbox["available_at"])
        before = repository.get_desired_membership(desired["project_id"], 42)
        replay = repository.record_membership_change(desired, outbox)
        after = repository.get_desired_membership(desired["project_id"], 42)
    assert replay["id"] == first["id"]
    assert replay["state"] == "completed"
    assert after == before
    assert after["drift_state"] == "synced"


def test_membership_change_same_version_different_intent_is_rejected():
    """验证同版本不同意图的成员变更被拒绝。"""
    from backend.repositories import ScmDataRepository

    with bind_context(_host().context()):
        repository = ScmDataRepository()
        desired, outbox = _membership_change()
        repository.record_membership_change(desired, outbox)
        with pytest.raises(ValueError, match="intent"):
            repository.record_membership_change(*_membership_change(role="admin"))
        assert repository.get_desired_membership(desired["project_id"], 42)["desired_role"] == "read"


def test_membership_enqueue_conflict_rolls_back_newer_desired_version():
    """验证成员入队冲突回滚较新的期望版本。"""
    from backend.repositories import ScmDataRepository

    with bind_context(_host().context()):
        repository = ScmDataRepository()
        original, outbox = _membership_change()
        repository.record_membership_change(original, outbox)
        _, conflicting = _membership_change(version=2, role="admin")
        repository.enqueue_membership(conflicting)
        with pytest.raises(ValueError, match="idempotency"):
            repository.record_membership_change(*_membership_change(version=2, role="write"))
        desired = repository.get_desired_membership(original["project_id"], 42)
    assert desired["membership_version"] == 1
    assert desired["desired_role"] == "read"


@pytest.mark.parametrize("field,value", [
    ("project_id", "another-project"), ("user_id", 99), ("username", "sm-u-99"),
    ("desired_role", "admin"), ("membership_version", 2), ("operation", "delete"),
    ("state", "completed"), ("attempts", True), ("unexpected", "extra"),
])
def test_membership_change_rejects_mismatched_or_unknown_fields(field, value):
    """验证成员变更拒绝不匹配或未知字段。"""
    from backend.repositories import ScmDataRepository

    with bind_context(_host().context()):
        repository = ScmDataRepository()
        desired, outbox = _membership_change()
        with pytest.raises(ValueError):
            repository.record_membership_change(desired, {**outbox, field: value})
        assert repository.get_desired_membership(desired["project_id"], 42) is None
