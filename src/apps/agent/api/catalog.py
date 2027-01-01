"""个人与全局 Skill/MCP 的请求适配与响应投影。"""
from __future__ import annotations

from collections.abc import Callable

from rest_framework.request import Request

from src.apps.agent import repositories as repo
from src.apps.agent.api.common import conflict, current_user, forbidden, invalid, not_found
from src.apps.agent.services import extensions as service
from src.util.response_serializers import api_success


def _skill_payload(skill) -> dict[str, object]:
    """技能投影（选择器用，不含提示词模板）。"""
    return {
        "id": str(skill.pk),
        "skill_key": skill.skill_key,
        "display_name": skill.display_name,
        "description": skill.description,
        "allowed_tools": list(skill.allowed_tools or ()),
        "is_system": skill.is_system,
        "version": int(skill.version or 1),
    }


def _skill_manage_payload(skill) -> dict[str, object]:
    """技能投影（管理页用，含模板与启用状态）。"""
    return {
        **_skill_payload(skill),
        "prompt_template": skill.prompt_template,
        "enabled": skill.enabled,
        "scope": skill.scope,
    }


def _mcp_payload(server) -> dict[str, object]:
    """MCP 连接投影（不含凭据引用）。"""
    return {
        "id": str(server.pk),
        "server_key": server.server_key,
        "display_name": server.display_name,
        "transport_type": server.transport_type,
        "endpoint_url": server.endpoint_url,
        "enabled": server.enabled,
        "version": int(server.version or 1),
    }


def _mcp_manage_payload(server) -> dict[str, object]:
    """MCP 连接投影（管理页用，含元数据）。"""
    from src.apps.agent.services.mcp_credentials import has_credential

    return {
        **_mcp_payload(server),
        "metadata": dict(server.metadata or {}),
        "scope": server.scope,
        "has_credential": has_credential(server),
    }


def _respond(action: Callable[[], object]):
    """统一映射扩展服务结果和预期业务失败。"""
    try:
        return api_success(action())
    except PermissionError:
        return forbidden("没有管理此范围扩展的权限")
    except repo.NotFound:
        return not_found("扩展不存在或无权访问")
    except repo.VersionConflict:
        return conflict("扩展已更新或名称重复，请刷新后重试")
    except ValueError as error:
        return invalid(str(error))


def skills(request: Request):
    """列出可用技能（所有登录用户）。"""
    user = current_user(request)
    return _respond(lambda: {"list": [_skill_payload(item) for item in service.available_skills(user)], "maxPage": 1, "currentPage": 1})


def skills_manage(request: Request):
    """列出或创建技能（管理员）。"""
    user = current_user(request)
    if request.method.upper() == "GET":
        return _respond(lambda: {"list": [_skill_manage_payload(item) for item in service.list_extensions(user, "skill", request.validated_data["scope"])], "maxPage": 1, "currentPage": 1})
    return _respond(lambda: _skill_manage_payload(service.create_extension(user, "skill", request.validated_data)))


def skill_manage_detail(request: Request, skill_id: str):
    """读取、更新或删除单个技能。"""
    user = current_user(request)
    method = request.method.upper()
    if method == "GET":
        return _respond(lambda: _skill_manage_payload(service.get_extension(user, "skill", skill_id)))

    data = request.validated_data
    if method == "DELETE":
        return _respond(lambda: service.delete_extension(user, "skill", skill_id, int(data["expected_version"])))

    if method != "PUT" and method != "PATCH":
        return invalid("请求方法无效")

    return _respond(lambda: _skill_manage_payload(service.update_extension(user, "skill", skill_id, data)))


def mcp_servers(request: Request):
    """列出或创建 MCP 连接。"""
    user = current_user(request)
    if request.method.upper() == "GET":
        return _respond(lambda: {"list": [_mcp_manage_payload(item) for item in service.list_extensions(user, "mcp", request.validated_data["scope"])], "maxPage": 1, "currentPage": 1})

    # 凭据三态在 service 的事务边界内应用（失败整体回滚，不留半安装态）。
    return _respond(lambda: _mcp_manage_payload(service.create_extension(user, "mcp", request.validated_data)))


def mcp_server_detail(request: Request, server_id: str):
    """读取、更新或删除单个 MCP 连接。"""
    user = current_user(request)

    method = request.method.upper()
    if method == "GET":
        return _respond(lambda: _mcp_manage_payload(service.get_extension(user, "mcp", server_id)))

    data = request.validated_data
    if method == "DELETE":
        return _respond(lambda: service.delete_extension(user, "mcp", server_id, int(data["expected_version"])))

    if method not in ("PUT", "PATCH"):
        return invalid("请求方法无效")

    return _respond(lambda: _mcp_manage_payload(service.update_extension(user, "mcp", server_id, data)))


def mcp_discovery(request: Request, server_id: str):
    from src.apps.agent.services.mcp_discovery import read, submit

    action = submit if request.method == "POST" else read
    return _respond(lambda: action(current_user(request), server_id, **request.validated_data))


def mcp_tools(request: Request):
    """列出已启用 MCP 连接声明的工具。

    只读本地的工具声明，**不**去远端抓取：抓取属于长耗时外部 IO，
    不能放在请求路径里。
    """
    user = current_user(request)
    items: list[dict[str, object]] = []
    try:
        servers = service.available_mcp_servers(user)
    except PermissionError:
        return forbidden("无权使用 Agent")
    for server in servers:
        tools = (server.metadata or {}).get("tools") or []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            items.append({
                "server_key": server.server_key,
                "server_name": server.display_name,
                "name": str(tool.get("name") or ""),
                "description": str(tool.get("description") or ""),
                "input_schema": dict(tool.get("input_schema") or {}),
            })
    return api_success({"list": items, "maxPage": 1, "currentPage": 1})


__all__ = [
    "mcp_server_detail",
    "mcp_servers",
    "mcp_tools",
    "skill_manage_detail",
    "skills",
    "skills_manage",
]
