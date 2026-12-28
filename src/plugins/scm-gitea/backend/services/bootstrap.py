"""Gitea Provider 引导（bootstrap）服务。

管理员提交一次确认后，worker 用引导管理员账号创建服务账号与
全权限 token，把最终 token 晋升到正式 Secret 命名空间，并清理
引导期的临时账号与凭据。
"""

from __future__ import annotations

import base64
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable

from ..client import (
    GITEA_EGRESS,
    GiteaApiError,
    _status_code,
    _validate_base_url,
    _validate_relative_api_path,
)


_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{7,127}")
_USERNAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,38}[A-Za-z0-9])?")
# 引导期临时 Secret 的存活时间（24 小时）。
_BOOTSTRAP_SECRET_TTL = timedelta(hours=24)


def _utc_now() -> datetime:
    """返回当前 UTC 时间。

    Returns:
        带 UTC 时区的当前 ``datetime``。
    """
    return datetime.now(timezone.utc)


def _secret_ref(result: object) -> str:
    """从 Secret Port 存储结果中提取插件 SecretRef 引用。

    Args:
        result: 存储回调的返回值（字典或带 ``secret_ref`` 属性的对象）。

    Returns:
        以 ``plugin-secret://`` 开头的引用字符串。

    Raises:
        RuntimeError: Secret Port 未返回插件 SecretRef。
    """
    if isinstance(result, dict):
        value = result.get("secret_ref")
    else:
        value = result.secret_ref
    ref = str(value or "")
    if not ref.startswith("plugin-secret://"):
        raise RuntimeError("Secret Port did not return a plugin SecretRef")
    return ref


def _public_operation(row: dict | None) -> dict | None:
    """把引导操作内部记录转换为对外公开视图。

    Args:
        row: 引导操作记录，``None`` 表示不存在。

    Returns:
        公开视图字典（operation_id/state/ready/attempts/error_code）；
        输入为 ``None`` 时返回 ``None``。
    """
    if row is None:
        return None
    return {
        "operation_id": str(row["id"]),
        "state": str(row["state"]),
        "ready": str(row["state"]) == "completed",
        "attempts": int(row.get("attempts") or 0),
        "error_code": str(row.get("error_code") or ""),
    }


class ProviderBootstrapControlPlane:
    """Provider 引导控制平面：校验管理员请求并创建引导操作。"""

    def __init__(
        self,
        *,
        store,
        bootstrap_username: str,
        store_secret: Callable[..., object],
        delete_secret: Callable[[str], object],
        dispatch: Callable[[dict[str, str]], object],
        now: Callable[[], datetime] = _utc_now,
        uuid4: Callable[[], uuid.UUID] = uuid.uuid4,
    ) -> None:
        """初始化控制平面并校验引导用户名。

        Args:
            store: 引导操作存储仓储。
            bootstrap_username: 引导管理员用户名，须以 ``sm-bootstrap-``
                开头且不得为 ``sm-scm-service``。
            store_secret: Secret 存储回调。
            delete_secret: Secret 删除回调。
            dispatch: worker 任务派发回调。
            now: 当前时间提供函数。
            uuid4: UUID 生成函数。

        Raises:
            ValueError: 引导用户名不合法。
        """
        username = str(bootstrap_username or "").strip()
        if (
            not _USERNAME.fullmatch(username)
            or not username.startswith("sm-bootstrap-")
            or username == "sm-scm-service"
        ):
            raise ValueError("bootstrap username is invalid")
        self._store = store
        self._bootstrap_username = username
        self._store_secret = store_secret
        self._delete_secret = delete_secret
        self._dispatch = dispatch
        self._now = now
        self._uuid4 = uuid4

    def status(self) -> dict[str, object]:
        """返回引导就绪状态与最近一次操作。

        Returns:
            含 ``ready`` 与 ``operation``（公开视图或 ``None``）的字典。
        """
        operation = self._store.latest_bootstrap_operation()
        return {
            "ready": bool(self._store.provider_ready()),
            "operation": _public_operation(operation),
        }

    def request(
        self,
        *,
        requested_by_user_id: int,
        password: str,
        confirm: str,
        idempotency_key: str,
    ) -> dict[str, object]:
        """受理管理员的引导请求：校验、存密、落库并派发 worker。

        Args:
            requested_by_user_id: 发起请求的管理员用户主键（正整数）。
            password: 引导管理员密码（16~255 字符，无控制字符）。
            confirm: 显式确认串，必须为 ``BOOTSTRAP``。
            idempotency_key: 幂等键（8~128 位安全字符）。

        Returns:
            引导操作的公开视图字典；Provider 已就绪或幂等命中时
            返回既有操作。

        Raises:
            PermissionError: 请求者不是已认证管理员。
            ValueError: 确认串、幂等键、密码非法，幂等键冲突，或
                引导已在进行中。
        """
        if isinstance(requested_by_user_id, bool) or not isinstance(
            requested_by_user_id,
            int,
        ):
            raise PermissionError("authenticated administrator is required")
        user_id = requested_by_user_id
        if user_id < 1:
            raise PermissionError("authenticated administrator is required")
        if not isinstance(confirm, str) or confirm != "BOOTSTRAP":
            raise ValueError("explicit bootstrap confirmation is required")
        if not isinstance(idempotency_key, str):
            raise ValueError("bootstrap idempotency key is invalid")
        key = idempotency_key.strip()
        if not _IDEMPOTENCY_KEY.fullmatch(key):
            raise ValueError("bootstrap idempotency key is invalid")
        if not isinstance(password, str):
            raise ValueError("bootstrap password is invalid")
        raw_password = password
        if (
            not 16 <= len(raw_password) <= 255
            or any(ord(char) < 32 or ord(char) == 127 for char in raw_password)
        ):
            raise ValueError("bootstrap password is invalid")

        if self._store.provider_ready():
            return _public_operation(self._store.latest_bootstrap_operation())
        existing = self._store.get_bootstrap_operation_by_idempotency(key)
        if existing is not None:
            if (
                int(existing["requested_by_user_id"]) != user_id
                or str(existing["bootstrap_username"]) != self._bootstrap_username
            ):
                raise ValueError("bootstrap idempotency key conflict")
            return _public_operation(existing)
        if self._store.latest_bootstrap_operation() is not None:
            raise ValueError("provider bootstrap is already active")

        operation_id = self._uuid4()
        current = self._now()
        secret_key = f"admin-password-{operation_id.hex}"
        password_ref = _secret_ref(self._store_secret(
            "bootstrap",
            secret_key,
            raw_password,
            expires_at=current + _BOOTSTRAP_SECRET_TTL,
            metadata={
                "purpose": "gitea_provider_bootstrap_admin_password",
                "operation_id": str(operation_id),
            },
        ))
        record = {
            "id": operation_id,
            "idempotency_key": key,
            "requested_by_user_id": user_id,
            "bootstrap_username": self._bootstrap_username,
            "bootstrap_password_secret_ref": password_ref,
            "bootstrap_token_name": f"sm-bootstrap-{operation_id.hex[:16]}",
            "service_username": "sm-scm-service",
            "service_token_name": "tenon-provider",
        }
        try:
            row, created = self._store.create_bootstrap_operation(record)
        except Exception:
            self._delete_secret(password_ref)
            raise
        if not created:
            self._delete_secret(password_ref)
            return _public_operation(row)
        self._dispatch({"operation_id": str(row["id"])})
        return _public_operation(row)


class ProviderBootstrapWorker:
    """Provider 引导 worker：创建服务账号、晋升 token 并清理引导凭据。"""

    def __init__(
        self,
        *,
        store,
        basic_client_factory: Callable[[str, str], object],
        token_client_factory: Callable[[str], object],
        resolve_secret: Callable[[str], str],
        store_secret: Callable[..., object],
        delete_secret: Callable[[str], object],
        final_secret_namespace: str,
        final_secret_key: str,
        password_factory: Callable[[], str] = lambda: secrets.token_urlsafe(48),
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        """初始化 worker 并校验最终 Secret 位置。

        Args:
            store: 引导操作存储仓储。
            basic_client_factory: 构造 HTTP Basic 认证客户端的工厂。
            token_client_factory: 构造 token 认证客户端的工厂。
            resolve_secret: 按引用解析 Secret 的回调。
            store_secret: 持久化 Secret 的回调。
            delete_secret: 删除 Secret 的回调。
            final_secret_namespace: 最终服务 token 的 Secret 命名空间。
            final_secret_key: 最终服务 token 的 Secret 键。
            password_factory: 服务账号密码生成函数。
            now: 当前时间提供函数。

        Raises:
            ValueError: 最终 Secret 命名空间或键为空。
        """
        self._store = store
        self._basic_client_factory = basic_client_factory
        self._token_client_factory = token_client_factory
        self._resolve_secret = resolve_secret
        self._store_secret = store_secret
        self._delete_secret = delete_secret
        self._final_namespace = str(final_secret_namespace or "").strip()
        self._final_key = str(final_secret_key or "").strip()
        self._password_factory = password_factory
        self._now = now
        if not self._final_namespace or not self._final_key:
            raise ValueError("final service Secret location is invalid")

    def process(self, operation_id: str) -> dict[str, object]:
        """认领并处理一条引导操作；失败时落 cleanup_pending/failed 状态。

        Args:
            operation_id: 引导操作 UUID。

        Returns:
            引导操作的公开视图字典。
        """
        row = self._store.claim_bootstrap_operation(
            str(operation_id),
            now=self._now(),
        )
        if row is None:
            existing = self._store.get_bootstrap_operation(str(operation_id))
            return _public_operation(existing)
        if row["state"] == "completed":
            return _public_operation(self._store.get_bootstrap_operation(operation_id))

        try:
            service_token = self._existing_service_token(row)
            if not service_token:
                service_token = self._provision_service_token(row)
                row = self._store.get_bootstrap_operation(operation_id)
            return self._cleanup_and_promote(row, service_token)
        except (KeyError, LookupError, RuntimeError, ValueError, GiteaApiError):
            current = self._store.get_bootstrap_operation(operation_id)
            state = "cleanup_pending" if current.get("service_token_secret_ref") else "failed"
            updated = self._store.update_bootstrap_operation(
                operation_id,
                state=state,
                error_code=(
                    "bootstrap_cleanup_failed"
                    if state == "cleanup_pending"
                    else "bootstrap_provision_failed"
                ),
            )
            return _public_operation(updated)

    def _existing_service_token(self, row: dict) -> str:
        """读取操作记录中已暂存的服务 token；无记录时返回空串。

        Args:
            row: 引导操作记录。

        Returns:
            已解析的服务 token；未暂存时返回 ``""``。
        """
        ref = str(row.get("service_token_secret_ref") or "")
        if not ref:
            return ""
        return str(self._resolve_secret(ref) or "")

    def _provision_service_token(self, row: dict) -> str:
        """创建服务账号与全权限 token：引导 token 用后即删。

        Args:
            row: 引导操作记录。

        Returns:
            新创建的服务账号 token 明文。

        Raises:
            RuntimeError: 引导管理员密码不可用、Gitea token 响应
                与请求不符或服务账号凭据异常。
        """
        operation_id = str(row["id"])
        admin_password = str(
            self._resolve_secret(str(row["bootstrap_password_secret_ref"])) or ""
        )
        if not admin_password:
            raise RuntimeError("bootstrap admin password is unavailable")
        admin_basic = self._basic_client_factory(
            str(row["bootstrap_username"]),
            admin_password,
        )
        self._delete_named_tokens(
            admin_basic,
            str(row["bootstrap_username"]),
            str(row["bootstrap_token_name"]),
        )
        bootstrap = admin_basic.request(
            "POST",
            f"/users/{row['bootstrap_username']}/tokens",
            json={"name": str(row["bootstrap_token_name"]), "scopes": ["all"]},
        )
        bootstrap_id, bootstrap_token = self._validated_token(
            bootstrap,
            expected_name=str(row["bootstrap_token_name"]),
        )
        self._store.update_bootstrap_operation(
            operation_id,
            bootstrap_token_id=bootstrap_id,
            error_code="",
        )

        try:
            bootstrap_client = self._token_client_factory(bootstrap_token)
            service_password, service_password_ref = self._service_password(row)
            service_username = str(row["service_username"])
            if bootstrap_client.get_optional(f"/users/{service_username}") is None:
                bootstrap_client.request(
                    "POST",
                    "/admin/users",
                    json={
                        "username": service_username,
                        "email": f"{service_username}@users.invalid",
                        "password": service_password,
                        "must_change_password": False,
                        "send_notify": False,
                        "restricted": False,
                        "visibility": "private",
                    },
                )
            bootstrap_client.request(
                "PATCH",
                f"/admin/users/{service_username}",
                json={
                    "source_id": 0,
                    "login_name": service_username,
                    "email": f"{service_username}@users.invalid",
                    "password": service_password,
                    "must_change_password": False,
                    "active": True,
                    "admin": True,
                    "allow_git_hook": False,
                    "allow_import_local": False,
                    "prohibit_login": False,
                    "allow_create_organization": True,
                    "restricted": False,
                    "visibility": "private",
                },
            )
            service_basic = self._basic_client_factory(service_username, service_password)
            self._delete_named_tokens(
                service_basic,
                service_username,
                str(row["service_token_name"]),
            )
            service = service_basic.request(
                "POST",
                f"/users/{service_username}/tokens",
                json={"name": str(row["service_token_name"]), "scopes": ["all"]},
            )
            service_id, service_token = self._validated_token(
                service,
                expected_name=str(row["service_token_name"]),
            )
            temp_ref = _secret_ref(self._store_secret(
                "bootstrap",
                f"service-token-{uuid.UUID(operation_id).hex}",
                service_token,
                expires_at=self._now() + _BOOTSTRAP_SECRET_TTL,
                metadata={
                    "purpose": "gitea_provider_bootstrap_service_token",
                    "operation_id": operation_id,
                },
            ))
            self._store.update_bootstrap_operation(
                operation_id,
                state="cleanup_pending",
                service_password_secret_ref=service_password_ref,
                service_token_id=service_id,
                service_token_secret_ref=temp_ref,
                error_code="",
            )
            return service_token
        finally:
            try:
                admin_basic.request(
                    "DELETE",
                    f"/users/{row['bootstrap_username']}/tokens/{bootstrap_id}",
                )
            except (KeyError, LookupError, RuntimeError, ValueError, GiteaApiError):
                pass

    def _service_password(self, row: dict) -> tuple[str, str]:
        """获取（或生成并持久化）服务账号密码。

        Args:
            row: 引导操作记录。

        Returns:
            ``(密码明文, Secret 引用)`` 二元组。

        Raises:
            RuntimeError: 生成的密码长度不足 24 字符。
        """
        ref = str(row.get("service_password_secret_ref") or "")
        if ref:
            value = str(self._resolve_secret(ref) or "")
            if value:
                return value, ref
        value = str(self._password_factory() or "")
        if len(value) < 24:
            raise RuntimeError("generated service password is too short")
        operation_id = str(row["id"])
        ref = _secret_ref(self._store_secret(
            "bootstrap",
            f"service-password-{uuid.UUID(operation_id).hex}",
            value,
            expires_at=self._now() + _BOOTSTRAP_SECRET_TTL,
            metadata={
                "purpose": "gitea_provider_bootstrap_service_password",
                "operation_id": operation_id,
            },
        ))
        self._store.update_bootstrap_operation(
            operation_id,
            service_password_secret_ref=ref,
        )
        return value, ref

    def _cleanup_and_promote(self, row: dict, service_token: str) -> dict[str, object]:
        """清理引导管理员账号并把服务 token 晋升到正式 Secret。

        Args:
            row: 引导操作记录。
            service_token: 服务账号 token 明文。

        Returns:
            状态更新为 completed 的引导操作公开视图。

        Raises:
            RuntimeError: 服务 token 不属于管理服务账号，或引导
                管理员账号仍存在。
        """
        operation_id = str(row["id"])
        client = self._token_client_factory(service_token)
        current_user = client.request("GET", "/user")
        if (
            not isinstance(current_user, dict)
            or current_user.get("login") != str(row["service_username"])
            or current_user.get("is_admin") is not True
        ):
            raise RuntimeError("service token does not belong to the admin service account")
        try:
            client.request(
                "DELETE",
                f"/admin/users/{row['bootstrap_username']}",
            )
        except GiteaApiError as exc:
            if exc.status_code != 404:
                raise
        if client.get_optional(f"/users/{row['bootstrap_username']}") is not None:
            raise RuntimeError("bootstrap administrator still exists")

        _secret_ref(self._store_secret(
            self._final_namespace,
            self._final_key,
            service_token,
            metadata={
                "purpose": "gitea_provider_service_token",
                "bootstrap_operation_id": operation_id,
                "gitea_token_id": int(row["service_token_id"]),
                "gitea_token_name": str(row["service_token_name"]),
            },
        ))
        for field in (
            "bootstrap_password_secret_ref",
            "service_password_secret_ref",
        ):
            ref = str(row.get(field) or "")
            if ref:
                self._delete_secret(ref)
        updated = self._store.update_bootstrap_operation(
            operation_id,
            state="completed",
            bootstrap_password_secret_ref="",
            service_password_secret_ref="",
            error_code="",
            completed_at=self._now(),
        )
        return _public_operation(updated)

    @staticmethod
    def _delete_named_tokens(client, username: str, token_name: str) -> None:
        """删除指定用户名下同名 token（幂等清理）。

        Args:
            client: Gitea API 客户端。
            username: token 所属用户名。
            token_name: 要删除的 token 名称。

        Raises:
            RuntimeError: token 列表响应非法或 token ID 非法。
        """
        rows = client.request(
            "GET",
            f"/users/{username}/tokens",
            params={"page": 1, "limit": 50},
        )
        if not isinstance(rows, list):
            raise RuntimeError("Gitea token list is invalid")
        for row in rows:
            if not isinstance(row, dict) or row.get("name") != token_name:
                continue
            token_id = row.get("id")
            if isinstance(token_id, bool) or not isinstance(token_id, int) or token_id < 1:
                raise RuntimeError("Gitea token ID is invalid")
            client.request("DELETE", f"/users/{username}/tokens/{token_id}")

    @staticmethod
    def _validated_token(value: object, *, expected_name: str) -> tuple[int, str]:
        """校验 Gitea token 创建响应并提取 (token ID, token 明文)。

        Args:
            value: token 创建响应。
            expected_name: 期望的 token 名称。

        Returns:
            ``(token_id, token)`` 二元组。

        Raises:
            RuntimeError: 响应不是字典、ID 非法、名称不符、token
                缺失/过短或 scopes 不为 ``["all"]``。
        """
        if not isinstance(value, dict):
            raise RuntimeError("Gitea token response is invalid")
        token_id = value.get("id")
        token = value.get("sha1")
        if (
            isinstance(token_id, bool)
            or not isinstance(token_id, int)
            or token_id < 1
            or value.get("name") != expected_name
            or not isinstance(token, str)
            or len(token) < 16
            or value.get("scopes") != ["all"]
        ):
            raise RuntimeError("Gitea token response differs from request")
        return token_id, token


class GiteaBasicClient:
    """Gitea 的 access-token 管理端点要求 HTTP Basic 认证。"""

    def __init__(
        self,
        *,
        request: Callable[..., object],
        username: str,
        password: str,
        base_url: str,
        timeout_seconds: int = 15,
    ) -> None:
        """初始化 Basic 认证客户端并校验凭据与 base URL。

        Args:
            request: 底层 HTTP 请求回调（插件 SDK 受控出口）。
            username: Basic 认证用户名。
            password: Basic 认证密码。
            base_url: Gitea API 基址。
            timeout_seconds: 请求超时秒数，钳制在 1~30。

        Raises:
            ValueError: 用户名不合法、密码为空或 base URL 非法。
        """
        self._request = request
        self._username = str(username or "")
        self._password = str(password or "")
        self._base_url = _validate_base_url(base_url)
        self._timeout = max(1, min(int(timeout_seconds), 30))
        if not _USERNAME.fullmatch(self._username) or not self._password:
            raise ValueError("Gitea Basic credentials are invalid")

    def request(self, method: str, path: str, *, json: object = None, params=None):
        """发起一次带 Basic 认证的 Gitea API 请求。

        Args:
            method: HTTP 方法，限 GET/POST/PATCH/DELETE。
            path: Gitea API 相对路径。
            json: 请求体 JSON 数据，``None`` 表示不带请求体。
            params: 查询参数字典，空或 ``None`` 时省略。

        Returns:
            响应 JSON 解析结果；204 无内容响应返回 ``None``。

        Raises:
            ValueError: HTTP 方法不受支持或路径不合法。
            GiteaApiError: 响应状态码不在 2xx、缺少状态码或响应体
                不是合法 JSON。
        """
        normalized_method = str(method or "").upper()
        if normalized_method not in {"GET", "POST", "PATCH", "DELETE"}:
            raise ValueError("method is not allowed")
        normalized_path = _validate_relative_api_path(path)
        encoded = base64.b64encode(
            f"{self._username}:{self._password}".encode("utf-8")
        ).decode("ascii")
        kwargs = {
            "egress": GITEA_EGRESS,
            "headers": {
                "Authorization": f"Basic {encoded}",
                "Accept": "application/json",
            },
            "timeout": self._timeout,
        }
        if json is not None:
            kwargs["json"] = json
        if params:
            kwargs["params"] = dict(params)
        response = self._request(
            normalized_method,
            f"{self._base_url}{normalized_path}",
            **kwargs,
        )
        status_code = _status_code(response)
        if status_code < 200 or status_code >= 300:
            raise GiteaApiError(
                f"Gitea bootstrap request failed: HTTP {status_code}",
                status_code=status_code,
            )
        if status_code == 204:
            return None
        try:
            return response.json()
        except Exception as exc:
            raise GiteaApiError("Gitea bootstrap returned invalid JSON") from exc

    def get_optional(self, path: str):
        """发起 GET 请求，资源不存在（404）时返回 ``None`` 而非抛错。

        Args:
            path: Gitea API 相对路径。

        Returns:
            响应 JSON；当响应为 404 时返回 ``None``。

        Raises:
            GiteaApiError: 除 404 以外的请求失败。
        """
        try:
            return self.request("GET", path)
        except GiteaApiError as exc:
            if exc.status_code == 404:
                return None
            raise


__all__ = [
    "GiteaBasicClient",
    "ProviderBootstrapControlPlane",
    "ProviderBootstrapWorker",
]
