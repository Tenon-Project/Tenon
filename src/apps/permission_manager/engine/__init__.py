from src.apps.permission_manager.engine.context_registry import (
    InvalidPermissionContextError,
    list_registered_contexts,
    register_plugin_context,
    unregister_plugin_contexts,
    validate_contexts,
)
from src.apps.permission_manager.engine.matcher import (
    InvalidPermissionNodeError,
    expand_node_against_catalog,
    is_wildcard_node,
    match_node_specificity,
    parse_signed_node,
    validate_node_pattern,
)
from src.apps.permission_manager.engine.resolver import (
    resolve_effective_codes,
    resolve_permission,
    resolve_permission_in_contexts,
)
from src.apps.permission_manager.engine.types import (
    CompiledMembership,
    CompiledRule,
    MatchedRuleTrace,
    PermissionDecision,
    UserPermissionSnapshot,
)


def compile_user_snapshot(*args, **kwargs):
    """惰性导入并调用编译模块的 ``compile_user_snapshot``。

    Args:
        *args: 转发给 ``compile_user_snapshot`` 的位置参数。
        **kwargs: 转发给 ``compile_user_snapshot`` 的关键字参数。

    Returns:
        编译后的用户权限快照 ``UserPermissionSnapshot``。
    """
    from src.apps.permission_manager.engine.compiler import compile_user_snapshot as _fn

    return _fn(*args, **kwargs)


def compile_group_snapshot(*args, **kwargs):
    """惰性导入并调用编译模块的 ``compile_group_snapshot``。

    Args:
        *args: 转发给 ``compile_group_snapshot`` 的位置参数。
        **kwargs: 转发给 ``compile_group_snapshot`` 的关键字参数。

    Returns:
        编译后的权限组权限快照 ``UserPermissionSnapshot``。
    """
    from src.apps.permission_manager.engine.compiler import compile_group_snapshot as _fn

    return _fn(*args, **kwargs)

__all__ = [
    "CompiledMembership",
    "CompiledRule",
    "InvalidPermissionContextError",
    "InvalidPermissionNodeError",
    "MatchedRuleTrace",
    "PermissionDecision",
    "UserPermissionSnapshot",
    "compile_group_snapshot",
    "compile_user_snapshot",
    "expand_node_against_catalog",
    "is_wildcard_node",
    "list_registered_contexts",
    "match_node_specificity",
    "parse_signed_node",
    "register_plugin_context",
    "resolve_effective_codes",
    "resolve_permission",
    "resolve_permission_in_contexts",
    "unregister_plugin_contexts",
    "validate_contexts",
    "validate_node_pattern",
]
