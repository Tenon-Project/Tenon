"""scm-gitea 插件 Provider 引导测试：密码封存、worker 引导与服务令牌修复。"""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from uuid import UUID

import pytest


NOW = datetime(2026, 7, 13, 9, 0, tzinfo=timezone.utc)
OPERATION_ID = UUID("11111111-1111-4111-8111-111111111111")


class FakeBootstrapStore:
    """测试替身：记录引导操作的内存存储。"""

    def __init__(self):
        """初始化操作表与更新记录。"""
        self.rows = {}
        self.updates = []

    def provider_ready(self):
        """返回是否存在已完成的引导操作。"""
        return any(row["state"] == "completed" for row in self.rows.values())

    def latest_bootstrap_operation(self):
        """返回最近一条引导操作的副本，无记录时返回 None。"""
        if not self.rows:
            return None
        return deepcopy(next(reversed(self.rows.values())))

    def get_bootstrap_operation_by_idempotency(self, idempotency_key):
        """按幂等键查找引导操作，返回副本或 None。"""
        for row in self.rows.values():
            if row["idempotency_key"] == idempotency_key:
                return deepcopy(row)
        return None

    def create_bootstrap_operation(self, record):
        """按幂等键创建引导操作；已存在时返回既有记录。"""
        existing = self.get_bootstrap_operation_by_idempotency(record["idempotency_key"])
        if existing is not None:
            return existing, False
        row = {
            **deepcopy(record),
            "state": "queued",
            "attempts": 0,
            "error_code": "",
            "bootstrap_token_id": None,
            "service_password_secret_ref": "",
            "service_token_secret_ref": "",
            "service_token_id": None,
            "completed_at": None,
            "created_at": NOW,
            "updated_at": NOW,
        }
        self.rows[str(row["id"])] = row
        return deepcopy(row), True

    def get_bootstrap_operation(self, operation_id):
        """按操作 ID 返回引导操作副本，不存在时返回 None。"""
        row = self.rows.get(str(operation_id))
        return deepcopy(row) if row else None

    def claim_bootstrap_operation(self, operation_id, *, now):
        """认领操作：置为 running 并递增尝试次数；已完成的直接返回。"""
        row = self.rows[str(operation_id)]
        if row["state"] == "completed":
            return deepcopy(row)
        row["state"] = "running"
        row["attempts"] += 1
        row["updated_at"] = now
        return deepcopy(row)

    def update_bootstrap_operation(self, operation_id, **changes):
        """更新操作字段并记录变更内容。"""
        row = self.rows[str(operation_id)]
        row.update(deepcopy(changes))
        row["updated_at"] = NOW
        self.updates.append(deepcopy(changes))
        return deepcopy(row)


def test_bootstrap_request_seals_password_is_idempotent_and_returns_no_secret():
    """验证引导请求封存密码、幂等返回且不携带任何密钥信息。"""
    from backend.services.bootstrap import ProviderBootstrapControlPlane

    store = FakeBootstrapStore()
    sealed = []
    deleted = []
    dispatched = []

    def store_secret(namespace, key, value, **kwargs):
        """模拟密钥封存并记录调用参数。"""
        sealed.append((namespace, key, value, kwargs))
        return {"secret_ref": f"plugin-secret://scm-gitea/{namespace}/{key}"}

    service = ProviderBootstrapControlPlane(
        store=store,
        bootstrap_username="sm-bootstrap-admin",
        store_secret=store_secret,
        delete_secret=deleted.append,
        dispatch=dispatched.append,
        now=lambda: NOW,
        uuid4=lambda: OPERATION_ID,
    )

    result = service.request(
        requested_by_user_id=7,
        password="one-time-bootstrap-password-32",
        confirm="BOOTSTRAP",
        idempotency_key="bootstrap-install-0001",
    )
    duplicate = service.request(
        requested_by_user_id=7,
        password="must-not-be-sealed-on-idempotent-retry",
        confirm="BOOTSTRAP",
        idempotency_key="bootstrap-install-0001",
    )
    with pytest.raises(ValueError, match="already active"):
        service.request(
            requested_by_user_id=7,
            password="another-bootstrap-password-32",
            confirm="BOOTSTRAP",
            idempotency_key="bootstrap-install-0002",
        )

    assert result == duplicate
    assert result == {
        "operation_id": str(OPERATION_ID),
        "state": "queued",
        "ready": False,
        "attempts": 0,
        "error_code": "",
    }
    assert sealed == [(
        "bootstrap",
        f"admin-password-{OPERATION_ID.hex}",
        "one-time-bootstrap-password-32",
        {
            "expires_at": NOW.replace(day=14),
            "metadata": {
                "purpose": "gitea_provider_bootstrap_admin_password",
                "operation_id": str(OPERATION_ID),
            },
        },
    )]
    assert dispatched == [{"operation_id": str(OPERATION_ID)}]
    assert deleted == []
    assert "password" not in repr(result).lower()
    assert "plugin-secret" not in repr(result)


class FakeClient:
    """测试替身：按预置结果模拟 Gitea API 调用。"""

    def __init__(self, *, request_results=None, optional_results=None):
        """初始化常规与可选查询的预置结果表及调用记录。"""
        self.request_results = dict(request_results or {})
        self.optional_results = dict(optional_results or {})
        self.calls = []

    def request(self, method, path, *, json=None, params=None):
        """记录调用并返回预置结果副本；预置值为异常时抛出。"""
        self.calls.append((method, path, deepcopy(json), deepcopy(params)))
        result = self.request_results[(method, path)]
        if isinstance(result, Exception):
            raise result
        return deepcopy(result)

    def get_optional(self, path):
        """处理可选资源查询，返回预置结果副本或抛出预置异常。"""
        self.calls.append(("GET_OPTIONAL", path, None, None))
        result = self.optional_results[path]
        if isinstance(result, Exception):
            raise result
        return deepcopy(result)


def test_bootstrap_worker_persists_ids_revokes_bootstrap_and_promotes_service_secret():
    """验证 worker 持久化 ID、撤销引导凭据并提升服务密钥。"""
    from backend.services.bootstrap import ProviderBootstrapWorker

    store = FakeBootstrapStore()
    temporary_ref = (
        f"plugin-secret://scm-gitea/bootstrap/service-token-{OPERATION_ID.hex}"
    )
    store.rows[str(OPERATION_ID)] = {
        "id": OPERATION_ID,
        "idempotency_key": "bootstrap-install-0001",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": (
            "plugin-secret://scm-gitea/bootstrap/admin-password-op"
        ),
        "bootstrap_token_id": None,
        "bootstrap_token_name": "sm-bootstrap-1111111111114111",
        "service_username": "sm-scm-service",
        "service_password_secret_ref": "",
        "service_token_secret_ref": "",
        "service_token_id": None,
        "service_token_name": "tenon-provider",
        "state": "queued",
        "attempts": 0,
        "error_code": "",
        "completed_at": None,
        "created_at": NOW,
        "updated_at": NOW,
    }
    admin_basic = FakeClient(request_results={
        ("GET", "/users/sm-bootstrap-admin/tokens"): [],
        ("POST", "/users/sm-bootstrap-admin/tokens"): {
            "id": 11,
            "name": "sm-bootstrap-1111111111114111",
            "sha1": "bootstrap-pat-plain",
            "scopes": ["all"],
        },
        ("DELETE", "/users/sm-bootstrap-admin/tokens/11"): None,
    })
    service_basic = FakeClient(request_results={
        ("GET", "/users/sm-scm-service/tokens"): [],
        ("POST", "/users/sm-scm-service/tokens"): {
            "id": 22,
            "name": "tenon-provider",
            "sha1": "service-pat-plain",
            "scopes": ["all"],
        },
    })
    bootstrap_token_client = FakeClient(
        request_results={
            ("POST", "/admin/users"): {"id": 41, "login": "sm-scm-service"},
            ("PATCH", "/admin/users/sm-scm-service"): {
                "id": 41,
                "login": "sm-scm-service",
                "is_admin": True,
            },
        },
        optional_results={"/users/sm-scm-service": None},
    )
    service_token_client = FakeClient(
        request_results={
            ("GET", "/user"): {
                "id": 41,
                "login": "sm-scm-service",
                "is_admin": True,
            },
            ("DELETE", "/admin/users/sm-bootstrap-admin"): None,
        },
        optional_results={"/users/sm-bootstrap-admin": None},
    )
    secrets = {
        "plugin-secret://scm-gitea/bootstrap/admin-password-op": "admin-password",
    }
    stored = []
    deleted = []

    def store_secret(namespace, key, value, **kwargs):
        """模拟密钥存储：写入内存表并记录调用。"""
        ref = f"plugin-secret://scm-gitea/{namespace}/{key}"
        secrets[ref] = value
        stored.append((namespace, key, value, kwargs))
        return {"secret_ref": ref}

    def resolve_secret(ref):
        """从内存表解析密钥值。"""
        return secrets[ref]

    def delete_secret(ref):
        """模拟密钥删除：记录引用并从内存表移除。"""
        deleted.append(ref)
        secrets.pop(ref, None)

    def basic_client(username, password):
        """按用户名返回对应 Basic 客户端并校验密码。"""
        assert password in {"admin-password", "service-password-rotated"}
        return admin_basic if username == "sm-bootstrap-admin" else service_basic

    def token_client(token):
        """按令牌明文返回对应令牌客户端。"""
        if token == "bootstrap-pat-plain":
            return bootstrap_token_client
        if token == "service-pat-plain":
            return service_token_client
        raise AssertionError("unexpected token")

    result = ProviderBootstrapWorker(
        store=store,
        basic_client_factory=basic_client,
        token_client_factory=token_client,
        resolve_secret=resolve_secret,
        store_secret=store_secret,
        delete_secret=delete_secret,
        final_secret_namespace="service",
        final_secret_key="gitea-service-token",
        password_factory=lambda: "service-password-rotated",
        now=lambda: NOW,
    ).process(str(OPERATION_ID))

    assert result == {
        "operation_id": str(OPERATION_ID),
        "state": "completed",
        "ready": True,
        "attempts": 1,
        "error_code": "",
    }
    assert any(update.get("bootstrap_token_id") == 11 for update in store.updates)
    assert any(update.get("service_token_id") == 22 for update in store.updates)
    assert store.rows[str(OPERATION_ID)]["bootstrap_token_name"] == (
        "sm-bootstrap-1111111111114111"
    )
    assert store.rows[str(OPERATION_ID)]["service_token_name"] == (
        "tenon-provider"
    )
    assert secrets["plugin-secret://scm-gitea/service/gitea-service-token"] == (
        "service-pat-plain"
    )
    assert ("DELETE", "/users/sm-bootstrap-admin/tokens/11", None, None) in (
        admin_basic.calls
    )
    assert (
        "DELETE",
        "/admin/users/sm-bootstrap-admin",
        None,
        None,
    ) in service_token_client.calls
    assert "bootstrap-pat-plain" not in repr(result)
    assert "service-pat-plain" not in repr(result)
    assert all("pat-plain" not in repr(update) for update in store.updates)
    assert "plugin-secret://scm-gitea/bootstrap/admin-password-op" in deleted
    assert store.rows[str(OPERATION_ID)]["state"] == "completed"
    assert store.rows[str(OPERATION_ID)]["service_token_secret_ref"] == temporary_ref
    assert temporary_ref in secrets


def test_bootstrap_cleanup_failure_stays_not_ready_and_reconcile_completes():
    """验证清理失败时保持未就绪，重跑对账后完成。"""
    from backend.services.bootstrap import ProviderBootstrapWorker

    temporary_ref = "plugin-secret://scm-gitea/bootstrap/service-token-op"
    store = FakeBootstrapStore()
    store.rows[str(OPERATION_ID)] = {
        "id": OPERATION_ID,
        "idempotency_key": "bootstrap-install-0002",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": "",
        "bootstrap_token_id": 11,
        "bootstrap_token_name": "sm-bootstrap-1111111111114111",
        "service_username": "sm-scm-service",
        "service_password_secret_ref": "",
        "service_token_secret_ref": temporary_ref,
        "service_token_id": 22,
        "service_token_name": "tenon-provider",
        "state": "cleanup_pending",
        "attempts": 0,
        "error_code": "",
        "completed_at": None,
        "created_at": NOW,
        "updated_at": NOW,
    }
    failing = FakeClient(
        request_results={
            ("GET", "/user"): {
                "login": "sm-scm-service",
                "is_admin": True,
            },
            ("DELETE", "/admin/users/sm-bootstrap-admin"): RuntimeError("down"),
        },
    )
    healthy = FakeClient(
        request_results={
            ("GET", "/user"): {
                "login": "sm-scm-service",
                "is_admin": True,
            },
            ("DELETE", "/admin/users/sm-bootstrap-admin"): None,
        },
        optional_results={"/users/sm-bootstrap-admin": None},
    )
    clients = iter((failing, healthy))
    secrets = {temporary_ref: "service-pat-plain"}
    final_stores = []

    def store_secret(namespace, key, value, **kwargs):
        """模拟最终密钥存储：写入内存表并记录调用。"""
        final_stores.append((namespace, key, value, kwargs))
        ref = f"plugin-secret://scm-gitea/{namespace}/{key}"
        secrets[ref] = value
        return {"secret_ref": ref}

    def delete_secret(ref):
        """从内存表移除密钥。"""
        secrets.pop(ref, None)

    worker = ProviderBootstrapWorker(
        store=store,
        basic_client_factory=lambda *args: (_ for _ in ()).throw(
            AssertionError("Basic auth must not be reused after service token creation")
        ),
        token_client_factory=lambda token: next(clients),
        resolve_secret=lambda ref: secrets[ref],
        store_secret=store_secret,
        delete_secret=delete_secret,
        final_secret_namespace="service",
        final_secret_key="gitea-service-token",
        now=lambda: NOW,
    )

    first = worker.process(str(OPERATION_ID))
    second = worker.process(str(OPERATION_ID))

    assert first["state"] == "cleanup_pending"
    assert first["ready"] is False
    assert first["error_code"] == "bootstrap_cleanup_failed"
    assert final_stores == [(
        "service",
        "gitea-service-token",
        "service-pat-plain",
        {
            "metadata": {
                "purpose": "gitea_provider_service_token",
                "bootstrap_operation_id": str(OPERATION_ID),
                "gitea_token_id": 22,
                "gitea_token_name": "tenon-provider",
            },
        },
    )]
    assert second["state"] == "completed"
    assert second["ready"] is True
    assert store.provider_ready() is True


def test_service_token_prefers_named_secret_and_cleans_completed_bootstrap_fallback(monkeypatch):
    """验证服务令牌优先使用命名密钥，并清理已完成操作的引导回退。"""
    import backend

    temporary_ref = "plugin-secret://scm-gitea/bootstrap/service-token-op"
    store = FakeBootstrapStore()
    store.rows[str(OPERATION_ID)] = {
        "id": OPERATION_ID,
        "idempotency_key": "bootstrap-install-0003",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": "",
        "bootstrap_token_id": 11,
        "bootstrap_token_name": "sm-bootstrap-1111111111114111",
        "service_username": "sm-scm-service",
        "service_password_secret_ref": "",
        "service_token_secret_ref": temporary_ref,
        "service_token_id": 22,
        "service_token_name": "tenon-provider",
        "state": "completed",
        "attempts": 1,
        "error_code": "",
        "completed_at": NOW,
        "created_at": NOW,
        "updated_at": NOW,
    }
    deleted = []

    class SecretValue:
        """测试替身：包装密钥值对象。"""

        def __init__(self, value):
            """保存密钥值。"""
            self.value = value

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_data_repository", lambda: store)
    monkeypatch.setattr(
        plugin,
        "get_setting",
        lambda key, default=None: {
            "service_secret_namespace": "service",
            "service_secret_key": "gitea-service-token",
        }.get(key, default),
    )
    monkeypatch.setattr(
        plugin,
        "host_resolve_secret",
        lambda namespace, key: SecretValue("named-service-token"),
    )
    monkeypatch.setattr(
        plugin,
        "_resolve_plugin_secret_ref",
        lambda ref: (_ for _ in ()).throw(AssertionError("must not use fallback secret")),
    )
    monkeypatch.setattr(
        plugin,
        "_delete_plugin_secret_ref",
        lambda ref: deleted.append(ref),
    )
    monkeypatch.setattr(
        plugin,
        "host_store_secret",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("named secret already exists; must not repair")
        ),
    )

    token = plugin._service_token()

    assert token == "named-service-token"
    assert deleted == [temporary_ref]
    assert store.rows[str(OPERATION_ID)]["service_token_secret_ref"] == ""


def test_service_token_does_not_delete_named_secret_when_bootstrap_ref_is_named_secret(
    monkeypatch,
):
    """验证引导引用即命名密钥时不删除命名密钥。"""
    import backend

    named_ref = "plugin-secret://scm-gitea/service/gitea-service-token"
    store = FakeBootstrapStore()
    store.rows[str(OPERATION_ID)] = {
        "id": OPERATION_ID,
        "idempotency_key": "bootstrap-install-0005",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": "",
        "bootstrap_token_id": 11,
        "bootstrap_token_name": "sm-bootstrap-1111111111114111",
        "service_username": "sm-scm-service",
        "service_password_secret_ref": "",
        "state": "completed",
        "service_token_secret_ref": named_ref,
        "service_token_id": 22,
        "service_token_name": "tenon-provider",
        "attempts": 1,
        "error_code": "",
        "completed_at": NOW,
        "created_at": NOW,
        "updated_at": NOW,
    }
    class SecretValue:
        """测试替身：包装密钥值对象。"""

        def __init__(self, value):
            """保存密钥值。"""
            self.value = value

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_data_repository", lambda: store)
    monkeypatch.setattr(plugin, "get_setting", lambda key, default=None: default)
    monkeypatch.setattr(
        plugin,
        "host_resolve_secret",
        lambda namespace, key: SecretValue("named-token"),
    )
    deleted = []
    monkeypatch.setattr(plugin, "_delete_plugin_secret_ref", deleted.append)

    assert plugin._service_token() == "named-token"
    assert deleted == []
    assert store.rows[str(OPERATION_ID)]["service_token_secret_ref"] == named_ref


def test_service_token_repairs_named_secret_from_completed_bootstrap_fallback(monkeypatch):
    """验证从已完成操作的引导回退修复命名密钥。"""
    import backend

    temporary_ref = "plugin-secret://scm-gitea/bootstrap/service-token-op"
    store = FakeBootstrapStore()
    store.rows[str(OPERATION_ID)] = {
        "id": OPERATION_ID,
        "idempotency_key": "bootstrap-install-0004",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": "",
        "bootstrap_token_id": 11,
        "bootstrap_token_name": "sm-bootstrap-1111111111114111",
        "service_username": "sm-scm-service",
        "service_password_secret_ref": "",
        "service_token_secret_ref": temporary_ref,
        "service_token_id": 22,
        "service_token_name": "tenon-provider",
        "state": "completed",
        "attempts": 1,
        "error_code": "",
        "completed_at": NOW,
        "created_at": NOW,
        "updated_at": NOW,
    }
    deleted = []
    stored = []

    class SecretValue:
        """测试替身：包装密钥值对象。"""

        def __init__(self, value):
            """保存密钥值。"""
            self.value = value

    named_secret = {}
    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_data_repository", lambda: store)
    monkeypatch.setattr(
        plugin,
        "get_setting",
        lambda key, default=None: {
            "service_secret_namespace": "service",
            "service_secret_key": "gitea-service-token",
        }.get(key, default),
    )

    def resolve_secret(namespace, key):
        """按命名空间与键解析命名密钥，未找到时抛出 KeyError。"""
        secret_key = (namespace, key)
        if secret_key not in named_secret:
            raise KeyError("secret not found")
        return SecretValue(named_secret[secret_key])

    monkeypatch.setattr(plugin, "host_resolve_secret", resolve_secret)
    monkeypatch.setattr(plugin, "_resolve_plugin_secret_ref", lambda ref: "temporary-service-token")
    monkeypatch.setattr(plugin, "_delete_plugin_secret_ref", lambda ref: deleted.append(ref))

    def store_secret(namespace, key, value, **kwargs):
        """模拟命名密钥存储：写入内存表并记录调用。"""
        named_secret[(namespace, key)] = value
        stored.append((namespace, key, value, kwargs))
        return {"secret_ref": f"plugin-secret://scm-gitea/{namespace}/{key}"}

    monkeypatch.setattr(plugin, "host_store_secret", store_secret)

    token = plugin._service_token()

    assert token == "temporary-service-token"
    assert named_secret[("service", "gitea-service-token")] == "temporary-service-token"
    assert stored == [(
        "service",
        "gitea-service-token",
        "temporary-service-token",
        {
            "metadata": {
                "purpose": "gitea_provider_service_token_repair",
                "bootstrap_operation_id": str(OPERATION_ID),
                "gitea_token_id": 22,
                "gitea_token_name": "tenon-provider",
            },
        },
    )]
    assert deleted == [temporary_ref]
    assert store.rows[str(OPERATION_ID)]["service_token_secret_ref"] == ""
