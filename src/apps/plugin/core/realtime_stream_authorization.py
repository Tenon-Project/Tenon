"""受声明保护的插件流的宿主侧实时授权校验。

编译后的声明本身绝不授予访问权限；每个受保护批次都要核对持久化
契约与精确的当前用户/租约授权。
"""
from __future__ import annotations

from src.apps.plugin.core.realtime_stream_policy import (
    StreamAuthorizationMatch, StreamPolicyError, compile_effective_stream_policies,
)


def current_declared_stream_match(plugin_id: str, local: str, *, has_binding: bool = False):
    """解析插件当前生效的流授权声明，并核对与钉住版本一致。

    Args:
        plugin_id: 目标插件标识。
        local: 流在本地的名称。
        has_binding: 该流是否携带租约绑定。

    Returns:
        当前生效的 StreamAuthorizationMatch；插件未声明该流时返回 None。

    Raises:
        StreamPolicyError: 授权上下文未加载、不可用或声明已变更。
    """
    from src.apps.plugin.core.manager import plugin_manager

    registry = plugin_manager.registry
    pinned = registry.get_stream_authorization(plugin_id)
    # 每个已部署的 ASGI/WSGI/worker 进程在服务前都会先加载已启用插件。
    # 越过该启动栅栏后，策略缺失意味着插件缺失或未加载，而不是普通流。
    # 启动前的直接初始化与仅适配器的底层调用方可能没有插件上下文。
    if pinned is None:
        from src.apps.plugin import startup

        if startup.plugins_loaded():
            raise StreamPolicyError("stream authorization context not loaded")
        return None
    context = registry.get_context(plugin_id)
    if context is None or type(context.manifest) is not dict:
        raise StreamPolicyError("stream policy context unavailable")
    try:
        current = compile_effective_stream_policies(
            plugin_id, context.manifest, effective_permissions=frozenset(context.permissions),
            registered_api_names=registry.get_plugin_api_names(plugin_id),
        )
    except Exception as exc:
        raise StreamPolicyError("stream authorization policy unavailable") from exc
    if current != pinned:
        raise StreamPolicyError("stream authorization policy changed")
    from src.apps.plugin import startup
    if startup.plugins_loaded():
        from src.apps.plugin.core.realtime_stream_contract import assert_stream_contract_current

        assert_stream_contract_current(current)
    return current.resolve(local, has_binding=has_binding)


def runtime_stream_lease_active(binding: object, *, owner_plugin_id: str) -> bool:
    """针对声明所有者的宿主侧精确资源/放置租约校验。

    Args:
        binding: 租约绑定字典，须含 workspace_id、lease_id、fencing_epoch 与 placement_version。
        owner_plugin_id: 声明该流的宿主插件标识。

    Returns:
        租约处于激活状态且归属匹配时返回 True；字段非法或发生异常均返回 False。
    """
    from uuid import UUID
    from django.utils import timezone
    from src.apps.plugin.core.sandbox import host_runtime_context

    try:
        if type(owner_plugin_id) is not str or not owner_plugin_id:
            return False
        if type(binding) is not dict or set(binding) != {"workspace_id", "lease_id", "fencing_epoch", "placement_version"}:
            return False
        if any(type(binding[key]) is not int or binding[key] <= 0 for key in ("fencing_epoch", "placement_version")):
            return False
        if any(type(binding[key]) is not str for key in ("workspace_id", "lease_id")):
            return False
        resource_id, lease_id = UUID(binding["workspace_id"]), UUID(binding["lease_id"])
        with host_runtime_context():
            from src.apps.core.runtime_control.models import RuntimeLease

            return RuntimeLease.objects.filter(
                pk=lease_id, resource_id=resource_id,
                fencing_epoch=binding["fencing_epoch"], placement_version=binding["placement_version"],
                state="active", expires_at__gt=timezone.now(), placement__is_current=True,
                placement__owner_plugin_id=owner_plugin_id,
                placement__version=binding["placement_version"],
            ).exists()
    except Exception:
        return False


def authorize_declared_stream(match: StreamAuthorizationMatch, local: str,
                              user_id: int, *, has_binding: bool = False,
                              binding=None) -> bool:
    """在每个输出批次上重新核对声明、主体、handler 与租约。

    Args:
        match: 已编译的流授权匹配结果。
        local: 流在本地的名称。
        user_id: 最终用户主键。
        has_binding: 该流是否携带租约绑定。
        binding: 租约绑定字典。

    Returns:
        授权全部通过时返回 True；任一环节失败返回 False。
    """
    if type(user_id) is not int or user_id <= 0:
        return False
    try:
        current = current_declared_stream_match(match.plugin_id, local, has_binding=has_binding)
        if current != match:
            return False
        if has_binding and (not match.lease_owner_plugin_id or not runtime_stream_lease_active(
                binding, owner_plugin_id=match.lease_owner_plugin_id)):
            return False
        if match.host_superuser:
            from src.apps.core.authz.service import default_authorization_service as authz
            from src.apps.user_manager.plugin_services import active_plugin_principal

            principal = active_plugin_principal(user_id)
            return bool(principal is not None and principal.is_superuser
                        and authz.check_principal(principal, "plugin.manage").allowed)
        from src.apps.plugin.core.invocation import create_invocation_context, InvocationContextManager
        from src.apps.plugin.core.manager import plugin_manager

        context = create_invocation_context(
            caller_plugin_id="system", target_plugin_id=match.plugin_id,
            capability="plugin.api", callable_name=match.api_name,
            actor_user_id=user_id,
        )
        with InvocationContextManager(context):
            outcome = plugin_manager.registry.call_plugin_api(
                "system", match.plugin_id, match.api_name, **dict(match.api_kwargs)
            )
        return type(outcome) is dict and len(outcome) == 1 and outcome.get("allowed") is True
    except Exception:
        return False


def declared_stream_policy_fingerprint(match: StreamAuthorizationMatch) -> str:
    """将票据绑定到精确的编译后授权事实（而非用户输入）。"""
    import hashlib
    import json
    from dataclasses import asdict

    return hashlib.sha256(json.dumps(asdict(match), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def declared_stream_ticket_claims(plugin_id: str, local: str, transport: str,
                                 user_id: int, binding: object | None) -> dict[str, str]:
    """使用原始调用身份校验流的票据契约。

    Args:
        plugin_id: 目标插件标识。
        local: 流在本地的名称。
        transport: 传输类型，受保护流仅允许 SSE。
        user_id: 最终用户主键。
        binding: 租约绑定对象；None 表示无绑定。

    Returns:
        票据声明字典；无声明的普通流返回空字典。

    Raises:
        StreamPolicyError: 传输/用户不满足受保护流要求，或调用方与租约绑定不一致。
    """
    from src.apps.plugin.core.invocation import get_current_invocation

    has_binding = binding is not None
    match = current_declared_stream_match(plugin_id, local, has_binding=has_binding)
    if match is None:
        # 没有具体声明时绝不签发租约绑定票据。
        if has_binding:
            raise StreamPolicyError("lease-bound stream requires a declared policy")
        return {}
    if transport != "sse" or type(user_id) is not int or user_id <= 0:
        raise StreamPolicyError("declared protected streams require SSE and a user")
    if has_binding:
        invocation = get_current_invocation()
        if (invocation is None or invocation.capability != "plugin.api" or
                invocation.caller_plugin_id != match.lease_owner_plugin_id or
                invocation.target_plugin_id != plugin_id or invocation.actor_user_id != user_id or
                not runtime_stream_lease_active(binding, owner_plugin_id=match.lease_owner_plugin_id)):
            raise StreamPolicyError("declared lease binding caller or lease differs")
    return {"stream_policy_fingerprint": declared_stream_policy_fingerprint(match)}
