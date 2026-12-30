"""插件网关访问授权与一次性票据签发服务：浏览器跳转意图校验、沙箱授权器调用与主体撤权。"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone as dt_timezone
import hashlib
import json
import secrets
import time
import uuid

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from src.apps.auth.service import get_permissions
from src.apps.core.authz.service import default_authorization_service
from src.apps.plugin.core.gateway_manifest import ServiceSpec, parse_services
from src.apps.plugin.core.sandbox import PluginSandbox
from src.apps.plugin.models import (
    GatewayGrantEpoch,
    GatewayPolicy,
    GatewayRoute,
    Plugin,
)
from src.apps.plugin.services.gateway.changes import (
    append_gateway_change,
    effective_route_state,
    schedule_change_publish_on_commit,
    serialize_grant_epoch_for_sync,
)
from src.apps.plugin.services.gateway.repository import (
    panel_public_scheme_and_host,
    write_gateway_audit,
)
from src.apps.user_manager.models import User
from src.plugin_sdk.errors import (
    PluginNotFoundError,
    PluginPermissionError,
    PluginUnavailableError,
    PluginValidationError,
)
from src.plugin_sdk.gateway import (
    AccessDecision,
    AccessRequest,
    VerifiedPrincipal,
)
from src.util.cache_keys import (
    CACHE_PREFIX_GW_SVC_INTENT,
    CACHE_PREFIX_GW_SVC_TICKET,
    CACHE_TTL_GW_SVC_INTENT,
    CACHE_TTL_GW_SVC_SESSION,
    CACHE_TTL_GW_SVC_TICKET,
)


AUTHORIZER_EXECUTION_TIMEOUT_SECONDS = 5


class GatewayIntentExpiredError(Exception):
    """浏览器跳转意图不存在、已过期或已使用（HTTP 410）。"""


def _raw_redis_client():
    """获取底层 Redis 连接以与 Go 网关读写纯 JSON 键值；非 Redis 测试回退 Django cache。"""
    try:
        from django_redis import get_redis_connection

        return get_redis_connection("default")
    except Exception:
        return None


def store_navigation_intent(
    *,
    route_id: str,
    route_version: int,
    host_ascii: str,
    path_prefix: str,
    return_path: str,
    browser_bind_hash: str,
    intent_id: str | None = None,
    ttl_seconds: int = CACHE_TTL_GW_SVC_INTENT,
) -> dict[str, object]:
    """写入与 Go 网关同构的浏览器访问跳转意图（仅存相对返回路径，禁止任意外链）。"""
    clean_return = str(return_path or "/").strip()
    if not clean_return.startswith("/") or clean_return.startswith("//") or "\\" in clean_return:
        raise PluginValidationError("意图返回路径必须是同源相对路径")
    generated_id = intent_id.strip() if (type(intent_id) is str and intent_id.strip()) else secrets.token_urlsafe(24)
    now_ms = int(time.time() * 1000)
    record: dict[str, object] = {
        "intent_id": generated_id,
        "route_id": str(uuid.UUID(str(route_id))),
        "route_version": int(route_version),
        "host_ascii": host_ascii.strip().lower(),
        "path_prefix": path_prefix,
        "return_path": clean_return,
        "browser_bind_hash": browser_bind_hash.strip(),
        "created_at_ms": now_ms,
        "expires_at_ms": now_ms + int(ttl_seconds) * 1000,
    }
    key = f"{CACHE_PREFIX_GW_SVC_INTENT}{generated_id}"
    raw_redis = _raw_redis_client()
    encoded = json.dumps(record, separators=(",", ":"))
    if raw_redis is not None:
        try:
            raw_redis.setex(key, int(ttl_seconds), encoded)
            return record
        except Exception:
            pass
    cache.set(key, record, timeout=int(ttl_seconds))
    return record


def load_navigation_intent(intent_id: str) -> dict[str, object]:
    """读取并校验浏览器访问跳转意图；缺失或已过期时抛出 ``GatewayIntentExpiredError``。"""
    clean_id = str(intent_id or "").strip()
    if not clean_id or len(clean_id) > 128:
        raise GatewayIntentExpiredError("intent_id 无效或已过期")
    key = f"{CACHE_PREFIX_GW_SVC_INTENT}{clean_id}"
    payload: Mapping[str, object] | None = None
    raw_redis = _raw_redis_client()
    if raw_redis is not None:
        try:
            raw_bytes = raw_redis.get(key)
            if raw_bytes is not None:
                text = raw_bytes.decode("utf-8") if isinstance(raw_bytes, bytes) else str(raw_bytes)
                decoded = json.loads(text)
                if isinstance(decoded, Mapping):
                    payload = decoded
        except Exception:
            payload = None
    if payload is None:
        cached = cache.get(key)
        if isinstance(cached, str):
            try:
                decoded = json.loads(cached)
                if isinstance(decoded, Mapping):
                    payload = decoded
            except ValueError:
                payload = None
        elif isinstance(cached, Mapping):
            payload = cached

    if payload is None:
        raise GatewayIntentExpiredError("访问意图不存在或已过期")
    now_ms = int(time.time() * 1000)
    expires_ms = payload.get("expires_at_ms")
    if type(expires_ms) is int and expires_ms <= now_ms:
        raise GatewayIntentExpiredError("访问意图已过期")
    return dict(payload)


def _store_one_time_ticket(ticket_token: str, record: Mapping[str, object], ttl_seconds: int) -> None:
    """以 SHA-256 摘要作键将一次性兑换票据存入 Redis（明文票据不落存储键、数据库或日志）。"""
    digest = hashlib.sha256(ticket_token.encode("utf-8")).hexdigest()
    key = f"{CACHE_PREFIX_GW_SVC_TICKET}{digest}"
    encoded = json.dumps(dict(record), separators=(",", ":"))
    raw_redis = _raw_redis_client()
    if raw_redis is not None:
        try:
            raw_redis.setex(key, int(ttl_seconds), encoded)
            return
        except Exception:
            pass
    cache.set(key, dict(record), timeout=int(ttl_seconds))


def _find_service_spec(plugin: Plugin, service_name: str) -> ServiceSpec:
    """从插件清单读取网关服务规格。"""
    manifest = plugin.manifest if isinstance(plugin.manifest, Mapping) else {}
    for spec in parse_services(manifest.get("gateway_services")):
        if spec.name == service_name:
            return spec
    raise PluginNotFoundError("网关服务未声明", details={"error_code": "service_not_declared"})


def _read_current_grant_epochs(policy_id: uuid.UUID, resource_id: str, user_id: int) -> tuple[int, int]:
    """读取用户级与资源通配级最低有效授权代次（缺省为 1）。"""
    rows = list(
        GatewayGrantEpoch.objects.filter(
            policy_id=policy_id,
            resource_id__in=[resource_id, "*"],
            subject_key__in=[f"user:{user_id}", "*"],
        )
    )
    user_epoch = 1
    wildcard_epoch = 1
    for row in rows:
        if row.subject_key == f"user:{user_id}":
            user_epoch = max(user_epoch, int(row.epoch))
        if row.subject_key == "*":
            wildcard_epoch = max(wildcard_epoch, int(row.epoch))
    return user_epoch, wildcard_epoch


def _parse_decision_expiry(raw_expiry: datetime | str | None, *, now: datetime, max_expiry: datetime) -> datetime:
    """解析插件返回的更短截止时间，禁止超过宿主允许的会话/租约上限。"""
    if raw_expiry is None:
        return max_expiry
    if isinstance(raw_expiry, datetime):
        parsed = raw_expiry if raw_expiry.tzinfo is not None else raw_expiry.replace(tzinfo=dt_timezone.utc)
    elif type(raw_expiry) is str:
        text = raw_expiry.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise PluginPermissionError("插件授权处理器返回的 expires_at 格式非法") from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt_timezone.utc)
    else:
        raise PluginPermissionError("插件授权处理器返回的 expires_at 类型非法")

    if parsed <= now:
        raise PluginPermissionError("插件授权处理器返回的会话期限已过期")
    return parsed if parsed < max_expiry else max_expiry


def _invoke_sandbox_resource_authorizer(
    *,
    plugin_id: str,
    authorizer_name: str,
    principal: VerifiedPrincipal,
    access_request: AccessRequest,
) -> AccessDecision:
    """在数据库事务外、插件沙箱超时预算内调用插件显式注册的资源授权处理器。"""
    from src.apps.plugin.core.manager import plugin_manager

    runtime_plugin = plugin_manager.ensure_plugin_runtime_loaded(plugin_id)
    if runtime_plugin is None:
        raise PluginUnavailableError("目标插件运行时未加载或不可用")

    try:
        invoker = runtime_plugin.invoke_gateway_authorizer
    except AttributeError as exc:
        raise PluginPermissionError("插件不支持网关资源授权契约") from exc

    context = runtime_plugin.context
    sandbox_disabled = bool(context.sandbox_disabled) if context is not None else False
    permissions = list(context.permissions) if context is not None else []
    plugin_dir = str(context.plugin_dir) if context is not None else ""

    def _call():
        return invoker(authorizer_name, principal, access_request)

    if sandbox_disabled:
        decision = _call()
    else:
        sandbox = PluginSandbox()
        previous_timeout = sandbox.get_timeout(plugin_id) if callable(getattr_safe_sandbox_get_timeout(sandbox)) else None
        sandbox.set_timeout(plugin_id, AUTHORIZER_EXECUTION_TIMEOUT_SECONDS)
        try:
            decision = sandbox.execute_safe(
                plugin_id,
                _call,
                permissions=permissions,
                plugin_dir=plugin_dir,
                sandbox_disabled=False,
            )
        finally:
            if previous_timeout is None:
                sandbox.reset_timeout(plugin_id)
            else:
                sandbox.set_timeout(plugin_id, int(previous_timeout))

    if not isinstance(decision, AccessDecision):
        raise PluginPermissionError("资源授权处理器未返回合法 AccessDecision")
    return decision


def getattr_safe_sandbox_get_timeout(sandbox: PluginSandbox):
    """不使用动态反射探测沙箱超时读取方法。"""
    try:
        return sandbox.get_timeout
    except AttributeError:
        return None


def _build_exchange_url(host_ascii: str, path_prefix: str) -> str:
    """构造目标主机上的保留一次性票据兑换端点地址。"""
    scheme, _ = panel_public_scheme_and_host()
    exchange_path = "/_gateway/exchange" if path_prefix == "/" else f"{path_prefix}/_gateway/exchange"
    return f"{scheme}://{host_ascii}{exchange_path}"


def issue_ticket(
    *,
    actor_user_id: int,
    route_id: str,
    intent_id: str,
) -> dict[str, object]:
    """为当前登录用户校验路由与资源权限并签发 30 秒有效的一次性兑换票据。

    注意：插件沙箱资源授权器必须在任何数据库事务之外调用，决策完成后再次复核路由、
    策略、端点版本与授权代次，防止并发撤销或换代在签票窗口内穿透。
    """
    try:
        route_uuid = uuid.UUID(str(route_id))
    except ValueError as exc:
        raise PluginNotFoundError("入口不存在或无权访问", details={"error_code": "route_not_found"}) from exc

    user = User.objects.filter(id=int(actor_user_id), disable=False).first()
    if user is None:
        raise PluginPermissionError("账号不存在或已禁用", details={"error_code": "account_disabled"})

    now = timezone.now()
    route = (
        GatewayRoute.objects.select_related("policy", "namespace", "endpoint")
        .filter(id=route_uuid)
        .first()
    )
    if route is None:
        raise PluginNotFoundError("入口不存在或无权访问", details={"error_code": "route_not_found"})

    eff_state = effective_route_state(route, now=now)
    if (
        not route.policy.enabled
        or not route.namespace.enabled
        or eff_state not in {"active", "pending"}
        or route.endpoint.revoked_at is not None
        or (route.endpoint.expires_at is not None and route.endpoint.expires_at <= now)
    ):
        raise PluginNotFoundError("入口不存在或已失效", details={"error_code": "route_not_found"})
    if eff_state == "pending":
        raise PluginUnavailableError("入口正在同步至网关副本，请稍后重试", details={"error_code": "route_syncing"})

    plugin = Plugin.objects.filter(name=route.policy.owner_plugin_id, status="enabled").first()
    if plugin is None:
        raise PluginNotFoundError("入口所属插件未启用", details={"error_code": "route_not_found"})

    spec = _find_service_spec(plugin, route.policy.service)
    intent = load_navigation_intent(intent_id)
    if (
        str(intent.get("route_id") or "") != str(route.id)
        or str(intent.get("host_ascii") or "").lower() != route.namespace.host_ascii
    ):
        # 意图与请求路由不匹配时按不可见资源拒绝，阻止跨实例替换 intent_id 或主机名
        raise PluginNotFoundError("入口与访问意图不匹配", details={"error_code": "intent_route_mismatch"})

    return_path = str(intent.get("return_path") or "/")
    if not return_path.startswith("/") or return_path.startswith("//") or "\\" in return_path:
        raise PluginValidationError("访问意图包含非法返回路径")

    snap_route_ver = int(route.version)
    snap_policy_ver = int(route.policy.version)
    snap_ep_id = route.endpoint_id
    snap_ep_gen = int(route.endpoint.generation)
    snap_user_epoch, snap_wild_epoch = _read_current_grant_epochs(
        route.policy_id,
        route.resource_id,
        int(user.id),
    )

    host_max_session_expiry = now + timedelta(seconds=CACHE_TTL_GW_SVC_SESSION)
    if route.expires_at is not None and route.expires_at < host_max_session_expiry:
        host_max_session_expiry = route.expires_at
    if route.endpoint.expires_at is not None and route.endpoint.expires_at < host_max_session_expiry:
        host_max_session_expiry = route.endpoint.expires_at
    session_expires_at = host_max_session_expiry

    is_super = bool(default_authorization_service.is_superuser(user))
    if route.access == "public":
        if not route.policy.allow_public:
            raise PluginPermissionError("公开访问未获策略批准", details={"error_code": "public_not_allowed"})
    elif route.access == "login":
        pass
    elif route.access == "permission":
        if not spec.permission_code:
            raise PluginPermissionError("服务缺少权限码声明", details={"error_code": "permission_denied"})
        allowed = is_super or bool(default_authorization_service.check_user_permission(user, spec.permission_code))
        if not allowed:
            write_gateway_audit(
                action_id="plugin.gateway.ticket_deny",
                actor=int(user.id),
                content=f"拒绝签发网关访问票据（缺少权限 {spec.permission_code}）: {route.id}",
                payload={
                    "route_id": str(route.id),
                    "owner_plugin_id": plugin.name,
                    "service": spec.name,
                    "resource_id": route.resource_id,
                    "reason": "permission_denied",
                },
            )
            raise PluginPermissionError("无权访问该服务入口", details={"error_code": "permission_denied"})
    elif route.access == "resource":
        user_perms = tuple(sorted(str(p) for p in (get_permissions(int(user.id)) or ())))
        principal = VerifiedPrincipal(
            user_id=int(user.id),
            username=str(user.userName or f"user-{user.id}"),
            is_superuser=is_super,
            permissions=user_perms,
            project_ids=(),
        )
        access_req = AccessRequest(
            service=spec.name,
            resource_id=route.resource_id,
            route_id=str(route.id),
            action="connect",
        )
        try:
            decision = _invoke_sandbox_resource_authorizer(
                plugin_id=plugin.name,
                authorizer_name=spec.authorize,
                principal=principal,
                access_request=access_req,
            )
        except Exception as exc:
            write_gateway_audit(
                action_id="plugin.gateway.ticket_deny",
                actor=int(user.id),
                content=f"网关资源授权器异常或拒绝: {route.id}",
                payload={
                    "route_id": str(route.id),
                    "owner_plugin_id": plugin.name,
                    "service": spec.name,
                    "resource_id": route.resource_id,
                    "reason": "authorizer_error",
                    "error_type": type(exc).__name__,
                },
            )
            raise PluginNotFoundError("入口不存在或无权访问", details={"error_code": "resource_access_denied"}) from exc

        if not decision.allow:
            write_gateway_audit(
                action_id="plugin.gateway.ticket_deny",
                actor=int(user.id),
                content=f"网关资源授权拒绝: {route.id}",
                payload={
                    "route_id": str(route.id),
                    "owner_plugin_id": plugin.name,
                    "service": spec.name,
                    "resource_id": route.resource_id,
                    "reason": "resource_denied",
                },
            )
            raise PluginNotFoundError("入口不存在或无权访问", details={"error_code": "resource_access_denied"})

        session_expires_at = _parse_decision_expiry(
            decision.expires_at,
            now=timezone.now(),
            max_expiry=host_max_session_expiry,
        )
    else:
        raise PluginPermissionError("未知访问认证模式")

    # 决策完成后二次复核数据库中的路由、策略、端点代次与主体授权代次
    post_now = timezone.now()
    refreshed = (
        GatewayRoute.objects.select_related("policy", "namespace", "endpoint")
        .filter(id=route.id)
        .first()
    )
    if (
        refreshed is None
        or not refreshed.policy.enabled
        or not refreshed.namespace.enabled
        or effective_route_state(refreshed, now=post_now) != "active"
        or int(refreshed.version) != snap_route_ver
        or int(refreshed.policy.version) != snap_policy_ver
        or refreshed.endpoint_id != snap_ep_id
        or int(refreshed.endpoint.generation) != snap_ep_gen
        or refreshed.endpoint.revoked_at is not None
    ):
        raise PluginUnavailableError(
            "授权期间路由或策略版本已更新，请重新发起访问",
            details={"error_code": "version_changed_during_auth"},
        )
    cur_user_epoch, cur_wild_epoch = _read_current_grant_epochs(
        refreshed.policy_id,
        refreshed.resource_id,
        int(user.id),
    )
    if cur_user_epoch != snap_user_epoch or cur_wild_epoch != snap_wild_epoch:
        raise PluginPermissionError(
            "授权期间访问权限已变更，请重新验证",
            details={"error_code": "grant_epoch_changed"},
        )
    if not Plugin.objects.filter(name=refreshed.policy.owner_plugin_id, status="enabled").exists():
        raise PluginNotFoundError("入口所属插件已停用", details={"error_code": "route_not_found"})

    ticket_token = secrets.token_urlsafe(32)
    ticket_expires_at = post_now + timedelta(seconds=CACHE_TTL_GW_SVC_TICKET)
    if session_expires_at < ticket_expires_at:
        ticket_expires_at = session_expires_at
    ttl_sec = max(1, int((ticket_expires_at - post_now).total_seconds()))

    ticket_record: dict[str, object] = {
        "intent_id": str(intent["intent_id"]),
        "user_id": int(user.id),
        "username": str(user.userName or f"user-{user.id}"),
        "owner_plugin_id": refreshed.policy.owner_plugin_id,
        "service": refreshed.policy.service,
        "resource_id": refreshed.resource_id,
        "route_id": str(refreshed.id),
        "route_version": snap_route_ver,
        "policy_id": str(refreshed.policy_id),
        "policy_version": snap_policy_ver,
        "endpoint_id": str(refreshed.endpoint_id),
        "endpoint_generation": snap_ep_gen,
        "user_grant_epoch": cur_user_epoch,
        "wildcard_grant_epoch": cur_wild_epoch,
        "host_ascii": refreshed.namespace.host_ascii,
        "path_prefix": refreshed.path_prefix,
        "return_path": return_path,
        "browser_bind_hash": str(intent.get("browser_bind_hash") or ""),
        "session_expires_at_ms": int(session_expires_at.timestamp() * 1000),
        "expires_at_ms": int(ticket_expires_at.timestamp() * 1000),
    }
    _store_one_time_ticket(ticket_token, ticket_record, ttl_sec)

    write_gateway_audit(
        action_id="plugin.gateway.ticket_issue",
        actor=int(user.id),
        content=f"签发插件网关访问票据: {refreshed.policy.owner_plugin_id}/{refreshed.policy.service} ({refreshed.id})",
        payload={
            "route_id": str(refreshed.id),
            "route_version": snap_route_ver,
            "policy_id": str(refreshed.policy_id),
            "policy_version": snap_policy_ver,
            "owner_plugin_id": refreshed.policy.owner_plugin_id,
            "service": refreshed.policy.service,
            "resource_id": refreshed.resource_id,
            "access": refreshed.access,
        },
    )
    return {
        "ticket": ticket_token,
        "exchange_url": _build_exchange_url(refreshed.namespace.host_ascii, refreshed.path_prefix),
        "expires_at": ticket_expires_at.isoformat(),
    }


def invalidate_subject(
    *,
    user_id: int,
    plugin_id: str | None = None,
    reason: str = "subject_invalidated",
) -> int:
    """当用户角色变更、账号禁用或项目成员移除时，批量推进该用户的网关授权代次并触发断连。"""
    if type(user_id) is not int or isinstance(user_id, bool) or user_id <= 0:
        raise PluginValidationError("user_id 必须是正整数")
    subject_key = f"user:{user_id}"
    with transaction.atomic():
        now = timezone.now()
        policies_qs = GatewayPolicy.objects.select_for_update().all()
        if plugin_id:
            policies_qs = policies_qs.filter(owner_plugin_id=plugin_id)
        policies = list(policies_qs.order_by("id"))
        updated_count = 0
        for policy in policies:
            row = (
                GatewayGrantEpoch.objects.select_for_update()
                .filter(policy=policy, resource_id="*", subject_key=subject_key)
                .first()
            )
            if row is None:
                row = GatewayGrantEpoch.objects.create(
                    policy=policy,
                    resource_id="*",
                    subject_key=subject_key,
                    epoch=2,
                )
            else:
                row.epoch = int(row.epoch) + 1
                row.save(update_fields=["epoch", "updated_at"])
            chg = append_gateway_change(
                kind="grant_revoked",
                object_id=row.id,
                object_version=int(row.epoch),
                payload={
                    "grant_epoch": serialize_grant_epoch_for_sync(row),
                    "subject_id": str(user_id),
                    "reason": reason,
                },
                now=now,
            )
            schedule_change_publish_on_commit(int(chg.revision))
            updated_count += 1
        return updated_count
