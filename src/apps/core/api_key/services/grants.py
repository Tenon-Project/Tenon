"""高危工具授权 Grant 的签发与校验。

两种 kind（与调用通道一一绑定，跨通道拒收）：

- ``step_up``（MCP 通道专属）：OAuth Step-up consent——登录身份 + TOTP
  码验证（**不接受信任窗**）通过后签发，scope 档为 danger 或 system，
  TTL 10 分钟，**单次用途**：一次 consent 恰好授权一次该档工具调用。
  客户端在 403 insufficient_scope 后重新授权并重试，语义与 MCP 规范
  2025-11-25 §Step-Up Authorization 对齐。
- ``two_factor``（MCP 之外的一切通道）：请求体携带 TOTP 码，
  :func:`issue_two_factor_grant` 内联校验后签发；绑定 (subject, tool,
  args 摘要)，TTL 10 分钟，单次用途，由调用方显式传递 grant id 给
  工具体。

"消费"（``ToolGrant.consume``）是唯一的授权事实源：工具体执行前必须
原子消费掉对应 grant，重复消费恒失败 → 令牌重放/事件重复投递被天然
拒绝。
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import timedelta

from django.utils import timezone

from src.apps.core.api_key.models import GRANT_TTL_SECONDS, ToolGrant, _GrantKind
from src.util.logger import Log


class GrantError(Exception):
    """grant 签发/校验失败。

    ``code`` ∈ ``client_missing | kind_mismatch | expired | consumed |
    tool_mismatch | args_mismatch | invalid``。
    """

    def __init__(self, code: str) -> None:
        """记录 grant 失败错误码。"""
        self.code = code
        super().__init__(f"grant invalid: {code}")


def args_fingerprint(tool_name: str, args: dict) -> str:
    """计算 (工具名, 规范化参数) 的 SHA-256 摘要。

    规范化 = ``json.dumps(sort_keys=True, separators, ensure_ascii=False)``，
    与签名/审计侧使用同一形态。参数必须为有限 JSON：含 NaN/Inf 或非
    可序列化对象时拒绝（失败关闭）。
    """
    try:
        canonical = json.dumps(
            {"tool": str(tool_name), "args": dict(args or {})},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise GrantError("invalid") from exc
    if len(canonical.encode("utf-8")) > 65536:
        raise GrantError("invalid")
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def issue_step_up_grant(
    *,
    subject_user_id: int,
    client_id: str,
    api_key_id: uuid.UUID | None,
    scope_level: str,
    issued_by_user_id: int,
    metadata: dict | None = None,
) -> ToolGrant:
    """consent 通过后签发 step-up grant。

    前提（由 API 层保证，此处不重复校验，单测覆盖 API 层）：登录主体
    ``issued_by_user_id`` == key 的 subject；TOTP 码已通过
    ``verify_otp_for_request(allow_trust_window=False)``；scope_level 不
    超过 key.risk_max（API 层已收窄）。

    scope 档 dander/system 前缀固定两条
    （``mcp:read mcp:write`` + 对应 danger/system），工具执行侧按 token
    scope + grant 档双门校验。
    """
    scope_level = str(scope_level).strip().lower()
    if scope_level not in ("danger", "system"):
        raise GrantError("invalid")
    scope = "mcp:read mcp:write mcp:danger" if scope_level == "danger" else "mcp:read mcp:write mcp:danger mcp:system"
    grant = ToolGrant.objects.create(
        kind=_GrantKind.STEP_UP,
        api_key_id=api_key_id,
        client_id=client_id[:24],
        subject_user_id=subject_user_id,
        scope=scope[:128],
        tool_name="",
        args_hash="",
        jti=f"smg_{uuid.uuid4()}",
        expires_at=timezone.now() + timedelta(seconds=GRANT_TTL_SECONDS),
        metadata={
            "scope_level": scope_level,
            "issued_by": int(issued_by_user_id),
        },
    )
    Log.info(
        f"[grant] step-up 签发 jti={grant.jti} client={client_id} "
        f"subject={subject_user_id} level={scope_level}"
    )
    return grant


def issue_two_factor_grant(
    *,
    request,
    code: str,
    subject_user,
    client_id: str,
    api_key: object | None,
    tool_name: str,
    args: dict,
) -> ToolGrant:
    """非 MCP 通道：内联 TOTP 校验通过后签发 two_factor grant。

    校验失败抛 :class:`GrantError(code="invalid")` 并由 API 层统一映射
    401（不泄漏"码错/未绑定"的细节）。TTL 与 step-up 一致，工具绑定 +
    args 摘要绑定，单次用途。
    """
    from src.apps.auth.utils.otpUtils import verify_otp_for_request

    # strict=True：未绑定 2FA 的用户一律判失败（fail-closed）。
    if not verify_otp_for_request(request, str(code or ""), allow_trust_window=False, strict=True):
        raise GrantError("invalid")
    fingerprint = args_fingerprint(tool_name, args)
    grant = ToolGrant.objects.create(
        kind=_GrantKind.TWO_FACTOR,
        api_key_id=str(api_key.pk) if api_key is not None else None,
        client_id=str(client_id or "")[:24],
        subject_user=subject_user,
        scope="mcp:read mcp:write mcp:danger mcp:system",
        tool_name=str(tool_name)[:100],
        args_hash=fingerprint,
        jti=f"smg_{uuid.uuid4()}",
        expires_at=timezone.now() + timedelta(seconds=GRANT_TTL_SECONDS),
        metadata={"channel": "two_factor"},
    )
    Log.info(
        f"[grant] two_factor 签发 jti={grant.jti} client={client_id or '-'} "
        f"subject={subject_user.id} tool={tool_name}"
    )
    return grant


def validate_and_consume(
    grant_id: uuid.UUID | str,
    *,
    kind: str,
    client_id: str,
    subject_user_id: int,
    tool_name: str,
    args: dict | None = None,
    required_level: str = "danger",
) -> ToolGrant:
    """工具体执行前校验并原子消费 grant；任何失败抛 :class:`GrantError`。

    全部条件 AND 后才消费：kind 匹配（防跨通道混用）、过期、主题一致
    （subject + client）、档级达标（step-up 的 scope 必须覆盖 required
    档）、two_factor 额外要求 tool+args 指纹一致。消费走
    ``ToolGrant.consume`` 条件 UPDATE，并发重复调用只有一方成功。

    Parameters
    ----------
    grant_id:
        grant 主键（string 不容许畸形 UUID → ``invalid``）。
    kind:
        调用通道要求的 kind（MCP 传 ``step_up``，其他通道传 ``two_factor``）。
    client_id:
        当前请求凭据的 client_id；two_factor 无凭据时传空串。
    subject_user_id:
        当前请求执行主体 id。
    tool_name:
        本次执行的工具名。
    args:
        本次执行的参数（two_factor 必须提供且与签发一致）。
    required_level:
        工具所需最低风险档（``danger``/``system``）。
    """
    try:
        pk = uuid.UUID(str(grant_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise GrantError("invalid") from exc

    grant = ToolGrant.objects.filter(pk=pk).first()
    if grant is None:
        raise GrantError("invalid")
    if grant.kind != kind:
        raise GrantError("kind_mismatch")
    if grant.is_consumed:
        raise GrantError("consumed")
    if grant.is_expired_at():
        raise GrantError("expired")
    if int(grant.subject_user_id) != int(subject_user_id):
        raise GrantError("subject_mismatch")
    if str(grant.client_id or "") != str(client_id or ""):
        raise GrantError("client_mismatch")

    if kind == _GrantKind.TWO_FACTOR:
        if str(grant.tool_name) != str(tool_name):
            raise GrantError("tool_mismatch")
        fingerprint = args_fingerprint(tool_name, args or {})
        if grant.args_hash != fingerprint:
            raise GrantError("args_mismatch")
    else:
        # step-up：scope 必须覆盖 required 档。
        required = str(required_level).strip().lower()
        if required not in ("danger", "system"):
            raise GrantError("invalid")
        if f"mcp:{required}" not in (grant.scope or "").split(" "):
            raise GrantError("invalid")

    if not ToolGrant.consume(grant.pk):
        # 并发下另一方抢先消费：视为已消费（幂等失败），不泄漏时序。
        raise GrantError("consumed")

    Log.info(
        f"[grant] 消费 jti={grant.jti} kind={grant.kind} "
        f"subject={subject_user_id} tool={tool_name}"
    )
    return grant


__all__ = [
    "GrantError",
    "args_fingerprint",
    "issue_step_up_grant",
    "issue_two_factor_grant",
    "validate_and_consume",
]
