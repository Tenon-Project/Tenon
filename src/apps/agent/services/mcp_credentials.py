"""MCP 连接凭据的加密存取。

与 `LLMProviderCredentialService` 对称：同一套加密服务，但以固定
逻辑身份参与密钥派生，与供应商凭据、插件密钥都不共享上下文。
凭据明文只在 `resolve_headers` 组装请求头时短暂存在，不落日志、
不进审计、不回显给前端（前端只看 `has_credential`）。
"""
from __future__ import annotations

from src.apps.agent.models import AgentMcpCredential, AgentMcpServer

#: 加密服务要求的逻辑实例标识；MCP 连接不属于任何插件，使用固定值。
LOGICAL_INSTANCE_ID = "host:agent-mcp"

#: 凭据在加密命名空间中的分区名。
CREDENTIAL_NAMESPACE = "mcp_connection"

#: 允许自定义的请求头名白名单（小写比较）：只放常见的鉴权头，避免把
#: 凭据注入任意头（如 `Host`、`Content-Length`）造成协议级绕过。
ALLOWED_HEADER_NAMES = frozenset({
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-mcp-token",
})

#: 请求头前缀白名单；空串表示不带前缀。
ALLOWED_HEADER_PREFIXES = frozenset({"", "Bearer", "Token", "Basic"})


class McpCredentialError(ValueError):
    """凭据输入不满足约束。"""


def _service():
    """取得宿主加密服务。"""
    from src.apps.plugin.core.secrets import get_secret_service

    return get_secret_service()


def store_credential(server: AgentMcpServer, plaintext: str, *, header_name: str = "Authorization", header_prefix: str = "Bearer") -> AgentMcpCredential:
    """加密保存（或轮换）连接的访问凭据。

    Args:
        server: 目标连接；凭据随连接删除一并删除。
        plaintext: 凭据明文；只在此处短暂存在。
        header_name: 注入的请求头名，必须在白名单内。
        header_prefix: 请求头值前缀；白名单内的固定值或空串。

    Returns:
        AgentMcpCredential：已保存的凭据行（只含加密值）。

    Raises:
        McpCredentialError: 明为空/过长或头名/前缀不在白名单。
    """
    value = str(plaintext or "")
    if not value.strip():
        raise McpCredentialError("凭据不能为空")
    if len(value) > 4096:
        raise McpCredentialError("凭据过长")
    if any(character in value for character in ("\r", "\n", "\x00")):
        # 头值注入：下游 HTTP 库会拒绝，但依赖库行为不如显式校验，
        # 且这里能在保存前给出可读原因。
        raise McpCredentialError("凭据不能包含换行或空字符")
    name = str(header_name or "").strip()
    if name.lower() not in ALLOWED_HEADER_NAMES:
        raise McpCredentialError("不支持的凭据请求头")
    prefix = str(header_prefix or "")
    if prefix not in ALLOWED_HEADER_PREFIXES:
        raise McpCredentialError("不支持的凭据前缀")

    from django.db import transaction

    prepared = _service().prepare_value(LOGICAL_INSTANCE_ID, CREDENTIAL_NAMESPACE, str(server.pk), value)
    with transaction.atomic():
        row = AgentMcpCredential.objects.select_for_update().filter(server=server).first()
        if row is None:
            row = AgentMcpCredential(server=server)
        row.encrypted_value = prepared.encrypted_value
        row.key_version = int(prepared.key_version or 0)
        row.value_fingerprint = prepared.value_fingerprint
        row.header_name = name
        row.header_prefix = prefix
        row.save()
    return row


def clear_credential(server: AgentMcpServer) -> bool:
    """删除连接的凭据。

    Args:
        server: 目标连接。

    Returns:
        bool：是否确实删除了一条记录。
    """
    deleted, _detail = AgentMcpCredential.objects.filter(server=server).delete()
    return bool(deleted)


def has_credential(server: AgentMcpServer) -> bool:
    """连接是否配置了凭据（不回显任何内容）。"""
    return AgentMcpCredential.objects.filter(server=server).exists()


def resolve_headers(server: AgentMcpServer) -> dict[str, str]:
    """组装凭据请求头；未配置凭据时返回空 dict。

    解密失败（密钥轮换或数据损坏）按「无凭据」处理并告警：调用方
    会因上游 401 明确失败，而不是把错误头发给上游。

    Args:
        server: 目标连接。

    Returns:
        dict[str, str]：请求头字典；无凭据或解密失败时为空。
    """
    row = AgentMcpCredential.objects.filter(
        server=server, server__version=server.version, server__endpoint_url=server.endpoint_url,
    ).first()
    if row is None:
        return {}
    try:
        plaintext = str(_service().decrypt(row.encrypted_value, int(row.key_version or 0)) or "")
    except Exception:
        from src.util.logger import Log

        Log.warning(f"MCP 连接 {server.pk} 的凭据解密失败，疑似密钥轮换或数据损坏")
        return {}
    if not plaintext:
        return {}
    value = f"{row.header_prefix} {plaintext}".strip() if row.header_prefix else plaintext
    return {row.header_name: value}


def redact_echo(value: str, headers: dict[str, str]) -> str:
    import json

    for header in headers.values():
        prefix, _, token = header.partition(" ")
        secret = token if prefix in ALLOWED_HEADER_PREFIXES and token else header
        for raw in (header, secret):
            if raw:
                value = value.replace(raw, "[REDACTED]").replace(json.dumps(raw, ensure_ascii=False)[1:-1], "[REDACTED]")
    return value


__all__ = [
    "redact_echo",
    "McpCredentialError",
    "clear_credential",
    "has_credential",
    "resolve_headers",
    "store_credential",
]
