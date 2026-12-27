"""mcp 应用测试共享 fixtures 与 fixture 构造助手。

约定：
- 断言「worker 线程 / sync_to_async 线程里写的 ORM 行」的测试必须挂
  ``transactional_db``——pytest-django 的普通 ``django_db`` 每测试回滚主线程
  连接，而 ``sync_to_async`` 线程是独立连接，跨连接可见性只有事务式测试
  稳定（仓库既有教训，2026-11 事故基线）。
- 工具注册表是进程全局字典：``mcp_tool_guard`` 保存快照 + 还原，任何向
  注册表塞测试工具的测试必须声明该 fixture。
- 纯逻辑测试不挂 db。
"""
from __future__ import annotations

import uuid

import pytest
from django.core.cache import cache

from src.apps.agent.tools.base import (
    RiskLevel,
    ToolContext,
    ToolSpec,
)
from src.apps.agent.tools.registry import (
    RegisteredTool,
    register_tool_specs,
    restore_registry,
    registered_tools,
)
from src.apps.core.api_key.models import _RiskMax, ApiKey
from src.apps.core.api_key.services import keys as key_service
from src.apps.mcp.services import auth as mcp_auth
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.user_manager.models import User

_GUARD_MODULE = "__mcp_test__"


def _new_subject(username: str) -> User:
    """新建执行主体用户（独立命名避免唯一键冲突）。

    Args:
        username: 期望的用户名；为空时自动生成随机名称。

    Returns:
        新创建的 ``User`` 实例。
    """
    return User.objects.create(
        userName=username or f"mcp_subj_{uuid.uuid4().hex[:8]}",
        password="x",
        passwordSalt=f"mcp-salt-{uuid.uuid4().hex[:8]}",
        disable=False,
    )


def _grant_use_agent(user: User) -> None:
    """为执行主体授予 ``agent.use`` 权限（目录查询的前置条件）。

    Args:
        user: 目标 ``User`` 实例。
    """
    PermissionCode.objects.get_or_create(
        code="agent.use", defaults={"module_id": "agent", "active": True}
    )
    group, _ = PermissionGroup.objects.get_or_create(
        key="mcp_test_use_agent_group", defaults={"name": "MCP 测试 agent.use 权限组", "weight": 200}
    )
    GroupPermissionNode.objects.get_or_create(
        group=group,
        node="agent.use",
        context_hash="global",
        defaults={"value": True, "contexts": {}},
    )
    if not UserGroupMembership.objects.filter(user=user, group=group).exists():
        UserGroupMembership.objects.create(
            user=user, group=group, context_hash="global", contexts={}
        )
    try:
        from src.apps.auth.service import invalidate_all

        invalidate_all()
    except Exception:  # noqa: BLE001 - 权限缓存不可用时静默（avautouse fixture 兜底）
        pass


def _super_admin(user: User) -> None:
    """将执行主体设为超级管理员（绕过 ``agent.use`` 与权限过滤）。

    Args:
        user: 目标 ``User`` 实例。
    """
    group, _ = PermissionGroup.objects.get_or_create(
        key="super_admin", defaults={"name": "超级管理员", "weight": 1000, "builtin": True}
    )
    GroupPermissionNode.objects.get_or_create(
        group=group,
        node="*",
        context_hash="global",
        defaults={"value": True, "contexts": {}},
    )
    if not UserGroupMembership.objects.filter(user=user, group=group).exists():
        UserGroupMembership.objects.create(
            user=user, group=group, context_hash="global", contexts={}
        )
    try:
        from src.apps.auth.service import invalidate_all

        invalidate_all()
    except Exception:  # noqa: BLE001
        pass


def _make_api_key(
    subject: User,
    creator: User,
    *,
    risk_max: str = _RiskMax.SYSTEM,
    rate_limit: int = 300,
    max_concurrent: int = 4,
    active: bool = True,
    name: str = "mcp-test-key",
) -> tuple[ApiKey, str]:
    """经 ``keys.create_key`` 创建测试凭据（默认 ``risk_max=system``）。

    Args:
        subject: 凭据绑定的执行主体用户。
        creator: 创建凭据的用户。
        risk_max: 凭据允许的最高风险档位。
        rate_limit: 速率窗口内允许的最大请求数。
        max_concurrent: 最大并发槽位。
        active: 是否保持启用状态。
        name: 凭据名称。

    Returns:
        二元组 ``(key, plain)``，分别为凭据实例与明文密钥。
    """
    key, plain = key_service.create_key(
        creator_user=creator,
        subject_user=subject,
        name=name,
        risk_max=risk_max,
        rate_limit=rate_limit,
        rate_window_seconds=60,
        max_concurrent=max_concurrent,
        expires_at=None,
    )
    if not active:
        key.is_active = False
        key.save(update_fields=["is_active", "updated_at"])
    return key, plain


def _issue_identity(
    key: ApiKey,
    subject: User,
    *,
    level: str = _RiskMax.SYSTEM,
) -> mcp_auth.McpAuthIdentity:
    """签发并解析真实 MCP HS256 令牌以构造测试身份。

    Args:
        key: 关联的 ``ApiKey`` 实例。
        subject: 执行主体用户。
        level: 请求签发的最高风险档位（受 ``key.risk_max`` 限制）。

    Returns:
        解析后的 ``McpAuthIdentity`` 对象。
    """
    from src.apps.core.api_key.services import mcp_tokens

    scope = mcp_tokens.scopes_for_level(level, str(key.risk_max))
    raw = mcp_tokens.issue_token(
        client_id=key.client_id,
        subject_user_id=int(subject.pk),
        username=str(subject.userName),
        scope_str=scope,
        ttl_minutes=60,
        key_version=int(key.version),
    )
    token = mcp_tokens.parse_token(raw)
    return mcp_auth.McpAuthIdentity(token, str(key.risk_max))


def _call_spec(
    name: str,
    risk: RiskLevel,
    *,
    handler,
    timeout: int = 5,
    requires_approval: bool = False,
    required_permission: str = "",
) -> ToolSpec:
    """构造 MCP 测试注册用的宿主工具声明（单一字符串参数 schema）。

    Args:
        name: 工具名称。
        risk: 工具风险等级。
        handler: 工具执行回调；传 ``None`` 可模拟无实现工具。
        timeout: 工具超时时间（秒）。
        requires_approval: 是否显式声明需要人工审批。
        required_permission: 所需宿主权限码。

    Returns:
        构造好的 ``ToolSpec`` 实例。
    """
    schema: dict[str, object] = (
        {
            "type": "object",
            "properties": {"value": {"type": "string"}},
            "required": ["value"],
            "additionalProperties": False,
        }
        if handler is not None
        else {"type": "object"}
    )
    return ToolSpec(
        name=name,
        description=f"MCP 测试工具 {name}（风险档 {str(risk.value)}）",
        parameters_schema=schema,
        risk_level=risk,
        required_permission=required_permission,
        category="mcp_test",
        timeout_seconds=timeout,
        handler=handler,
        requires_approval=requires_approval,
    )


def _read_handler(_args, _context) -> dict:
    """READ 桩 handler：记录上下文身份供防伪造断言使用。

    Args:
        _args: 工具调用参数（忽略）。
        _context: 服务端派生的工具执行上下文。

    Returns:
        含回显标志与主体身份字段的字典。
    """
    return {"echo": "ok", "user_id": int(_context.user_id), "username": str(_context.username)}


def _write_handler(_args, _context) -> dict:
    """WRITE 桩 handler。

    Args:
        _args: 工具调用参数（忽略）。
        _context: 服务端派生的工具执行上下文。

    Returns:
        含写入回显与主体 ID 的字典。
    """
    return {"echo": "written", "user_id": int(_context.user_id)}


def _danger_handler(_args, _context) -> dict:
    """DANGER 桩 handler。

    Args:
        _args: 工具调用参数（忽略）。
        _context: 服务端派生的工具执行上下文。

    Returns:
        含高危回显与主体 ID 的字典。
    """
    return {"echo": "dangered", "user_id": int(_context.user_id)}


def _system_handler(_args: dict, _context) -> dict:
    """SYSTEM 桩 handler，可根据参数模拟失败、拒绝或超时分支。

    Args:
        _args: 工具调用参数字典，``value`` 可取 ``raise``/``deny``/``timeout``。
        _context: 服务端派生的工具执行上下文。

    Returns:
        含系统档回显与主体 ID 的字典。

    Raises:
        RuntimeError: 当 ``value == "raise"`` 时抛出。
        PermissionError: 当 ``value == "deny"`` 时抛出。
    """
    requested = str(_args.get("value") or "")
    if requested == "raise":
        raise RuntimeError("工具模拟失败")
    if requested == "deny":
        raise PermissionError("工具模拟对象级拒绝")
    if requested == "timeout":
        import time as _time

        _time.sleep(4)
    return {"echo": "systemed", "user_id": int(_context.user_id), "value": requested}


@pytest.fixture
def mcp_cache(db):
    """在用例前后清空 Django 缓存，避免限流、目录与快照跨用例泄漏。

    Args:
        db: pytest-django 数据库 fixture。

    Yields:
        已清空的 Django 默认缓存对象。
    """
    cache.clear()
    yield cache
    cache.clear()


@pytest.fixture
def mcp_tool_guard():
    """保存并还原全局工具注册表快照，避免测试间互相污染。

    Yields:
        ``None``，仅负责进入与退出时的快照保护。
    """
    saved: dict[str, RegisteredTool] = dict(registered_tools())
    yield
    restore_registry(saved)


@pytest.fixture
def mcp_subject(mcp_cache):
    """创建具备 ``agent.use`` 权限的普通执行主体。

    Args:
        mcp_cache: 缓存隔离 fixture。

    Returns:
        普通执行主体 ``User`` 实例。
    """
    user = _new_subject("mcp_subj")
    _grant_use_agent(user)
    return user


@pytest.fixture
def mcp_subject_superuser(mcp_cache):
    """创建超级管理员执行主体。

    Args:
        mcp_cache: 缓存隔离 fixture。

    Returns:
        超级管理员 ``User`` 实例。
    """
    user = _new_subject("mcp_super")
    _super_admin(user)
    return user


@pytest.fixture
def mcp_key(mcp_subject, mcp_cache):
    """创建由测试主体拥有、``risk_max=system`` 的默认测试凭据。

    Args:
        mcp_subject: 普通执行主体 fixture。
        mcp_cache: 缓存隔离 fixture。

    Returns:
        二元组 ``(key, plain)``。
    """
    key, plain = _make_api_key(mcp_subject, mcp_subject)
    return key, plain


__all__ = [
    "mcp_cache",
    "mcp_key",
    "mcp_subject",
    "mcp_subject_superuser",
    "mcp_tool_guard",
]
