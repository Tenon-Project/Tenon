"""
插件调用上下文

提供跨插件调用的安全上下文，防止caller伪造。
使用contextvars.ContextVar保存冻结上下文，支持嵌套调用。
"""

import uuid
from contextlib import contextmanager
from contextvars import Token
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class PluginInvocationContext:
    """插件调用上下文（不可变）
    
    用于跨插件API/Hook调用时传递可信的调用者信息。
    防止handler信任payload自报来源。
    """
    caller_plugin_id: str
    target_plugin_id: str
    capability: str  # plugin.api / plugin.hook
    callable_name: str
    actor_user_id: Optional[int] = None
    project_ids: tuple[str, ...] = ()
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    delegation_id: str = ""

    def __post_init__(self):
        """校验项目标识与委托标识的类型和取值约束。"""
        if type(self.project_ids) is not tuple:
            raise TypeError("project_ids 必须是可信 tuple")
        if any(
            type(project_id) is not str
            or not project_id
            or project_id != project_id.strip()
            or len(project_id) > 128
            for project_id in self.project_ids
        ):
            raise ValueError("project_ids 包含无效项目标识")
        if len(self.project_ids) != len(set(self.project_ids)):
            raise ValueError("project_ids 不得重复")
        if type(self.delegation_id) is not str:
            raise TypeError("delegation_id 必须是宿主字符串")
    
    def to_dict(self) -> dict:
        """转换为字典（用于日志和审计）"""
        return {
            'caller_plugin_id': self.caller_plugin_id,
            'target_plugin_id': self.target_plugin_id,
            'capability': self.capability,
            'callable_name': self.callable_name,
            'actor_user_id': self.actor_user_id,
            'project_ids': list(self.project_ids),
            'request_id': self.request_id,
        }


# ContextVar用于保存当前调用上下文
_current_invocation: ContextVar[Optional[PluginInvocationContext]] = ContextVar(
    'current_invocation', default=None
)


@dataclass(frozen=True)
class AuthenticatedNodeActionOrigin:
    """宿主持有的传输层身份；绝不由插件 payload 构造。"""

    node_uuid: str
    action: str


_current_node_action_origin: ContextVar[Optional[AuthenticatedNodeActionOrigin]] = ContextVar(
    "authenticated_node_action_origin", default=None
)


@contextmanager
def bind_authenticated_node_action(node_uuid: str | None, action: str):
    """在上下文内绑定已通过认证的节点动作身份，结束时自动还原。

    Raises:
        ValueError: 节点身份或动作名非法时抛出。
    """
    origin = None
    if node_uuid is not None:
        if type(node_uuid) is not str or not node_uuid or node_uuid != node_uuid.strip() or len(node_uuid) > 128:
            raise ValueError("invalid authenticated node identity")
        if type(action) is not str or not action.startswith("plugin:") or len(action) > 200:
            raise ValueError("invalid authenticated node action")
        origin = AuthenticatedNodeActionOrigin(node_uuid, action)
    token = _current_node_action_origin.set(origin)
    try:
        yield origin
    finally:
        _current_node_action_origin.reset(token)


def get_authenticated_node_action_origin() -> Optional[AuthenticatedNodeActionOrigin]:
    """读取当前上下文中的已认证节点动作身份，未绑定时返回 None。"""
    return _current_node_action_origin.get()


@dataclass(frozen=True)
class ApprovedExecutionBinding:
    """已审批执行的委托绑定：把审批结论绑定到具体的调用与操作。"""

    approval_id: str
    caller_plugin_id: str
    final_user_id: int
    target_plugin_id: str
    hook_name: str
    operation_id: str
    hook_payload_digest: str
    system_service: str
    system_operation: str
    execution_task_uuid: str


_current_approved_execution: ContextVar[ApprovedExecutionBinding | None] = ContextVar(
    "current_approved_plugin_execution",
    default=None,
)


def get_current_approved_execution() -> ApprovedExecutionBinding | None:
    """读取当前上下文中的已审批执行绑定，未设置时返回 None。"""
    return _current_approved_execution.get()


def set_current_approved_execution(binding: ApprovedExecutionBinding) -> Token:
    """设置当前上下文的已审批执行绑定，返回用于还原的 token。

    Raises:
        TypeError: 绑定对象类型非法时抛出。
    """
    if not isinstance(binding, ApprovedExecutionBinding):
        raise TypeError("审批委托绑定无效")
    return _current_approved_execution.set(binding)


def reset_current_approved_execution(token: object) -> None:
    """用 set 返回的 token 还原已审批执行绑定。

    Raises:
        TypeError: token 类型非法时抛出。
    """
    if not isinstance(token, Token):
        raise TypeError("审批委托 token 无效")
    _current_approved_execution.reset(token)


def get_current_invocation() -> Optional[PluginInvocationContext]:
    """获取当前调用上下文
    
    Returns:
        当前PluginInvocationContext，如果没有则返回None
    """
    return _current_invocation.get()


def set_current_invocation(ctx: Optional[PluginInvocationContext]) -> None:
    """设置当前调用上下文
    
    Args:
        ctx: PluginInvocationContext实例，None表示清除
    """
    _current_invocation.set(ctx)


class InvocationContextManager:
    """调用上下文管理器（支持嵌套调用）
    
    使用示例：
        with InvocationContextManager(context):
            # 在此范围内，get_current_invocation()返回context
            pass
    """
    
    def __init__(self, ctx: PluginInvocationContext):
        """保存要绑定的调用上下文。"""
        self._ctx = ctx
        self._previous_ctx = None

    def __enter__(self):
        """保存上一层上下文并绑定新上下文。"""
        self._previous_ctx = get_current_invocation()
        set_current_invocation(self._ctx)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """退出时还原上一层调用上下文。"""
        set_current_invocation(self._previous_ctx)
        return False


def create_invocation_context(
    caller_plugin_id: str,
    target_plugin_id: str,
    capability: str,
    callable_name: str,
    actor_user_id: Optional[int] = None,
    project_ids: tuple[str, ...] | None = None,
    request_id: str = "",
    delegation_id: str = "",
) -> PluginInvocationContext:
    """创建调用上下文
    
    Args:
        caller_plugin_id: 调用者插件ID
        target_plugin_id: 目标插件ID
        capability: 能力类型（plugin.api / plugin.hook）
        callable_name: 被调用的函数/方法名
        actor_user_id: 操作用户ID（可选）
        request_id: 请求ID（可选，自动生成）
    
    Returns:
        新的PluginInvocationContext实例
    """
    parent = get_current_invocation()
    trusted_project_ids = (
        parent.project_ids
        if project_ids is None and parent is not None
        else (() if project_ids is None else project_ids)
    )
    return PluginInvocationContext(
        caller_plugin_id=caller_plugin_id,
        target_plugin_id=target_plugin_id,
        capability=capability,
        callable_name=callable_name,
        actor_user_id=actor_user_id,
        project_ids=trusted_project_ids,
        request_id=request_id or str(uuid.uuid4()),
        delegation_id=delegation_id,
    )


def trusted_plugin_invocation_identity(plugin_id: str):
    """把当前宿主调用上下文投影为固定的系统服务身份。

    Raises:
        PermissionError: 当前调用上下文与目标插件不匹配时抛出。
    """

    from src.apps.core.plugin_services.contracts import PluginInvocationIdentity

    target_plugin_id = str(plugin_id or "").strip()
    invocation = get_current_invocation()
    if invocation is not None and invocation.target_plugin_id != target_plugin_id:
        raise PermissionError("插件调用上下文与当前目标不匹配")
    source_by_capability = {
        "plugin.route": "http",
        "plugin.api": "plugin_api",
        "plugin.hook": "event",
        "plugin.websocket": "websocket",
        "plugin.worker": "worker",
    }
    return PluginInvocationIdentity(
        caller_plugin_id=target_plugin_id,
        final_user_id=invocation.actor_user_id if invocation is not None else None,
        project_ids=invocation.project_ids if invocation is not None else (),
        invocation_id=invocation.request_id if invocation is not None else str(uuid.uuid4()),
        source=source_by_capability.get(
            invocation.capability if invocation is not None else "",
            "event",
        ),
        delegation_id=invocation.delegation_id if invocation is not None else "",
    )


def validate_invocation_context(
    expected_caller: str,
    expected_target: str,
    expected_capability: str,
) -> bool:
    """验证当前调用上下文是否符合预期
    
    Args:
        expected_caller: 期望的调用者插件ID
        expected_target: 期望的目标插件ID
        expected_capability: 期望的能力类型
    
    Returns:
        是否验证通过
    """
    ctx = get_current_invocation()
    if ctx is None:
        return False
    
    return (
        ctx.caller_plugin_id == expected_caller
        and ctx.target_plugin_id == expected_target
        and ctx.capability == expected_capability
    )
