"""API Key 管理面业务逻辑（创建/轮换/吊销/列表/详情/调用记录）。

权限口径（视图层再用 ``api_permission(manageOpenApi)`` 校验）：
- 创建/轮换：一律强制 2FA 码（``verify_otp_for_request(allow_trust_window=False)``）；
- 创建时 subject 选 ``danger``/``system`` 档要求 subject 已绑定 TOTP
  （高危档的 step-up consent 必须可输入 2FA 码，没绑定的 subject 签发
  出来也永远是空头支票——明拒比运行时报错好定位）；
- 可见范围：``manageOpenApi`` 持有者且**创建者本人**只看自己的凭据；
  超管看全部。调用记录同理按凭据归属过滤（IDOR 防线在 service 内
  收口，视图层不另判）。
"""
from __future__ import annotations

from datetime import datetime

from django.utils import timezone

from src.apps.core.api_key.models import ApiKey, _RiskMax
from src.apps.core.api_key.services import keys as key_service
from src.apps.user_manager.models import User
from src.util.i18n_tools import i18n_text
from src.util.messages import (
    MSG_PERMISSION_DENIED,
    MSG_TWO_FACTOR_STEPUP_CODE_REQUIRED,
    MSG_TWO_FACTOR_VERIFY_FAILED,
)
from src.util.response_serializers import api_fail, i18n_text
from src.util.logger import Log


class ManagementError(Exception):
    """管理面业务错误；``http_status`` + ``code`` 由视图层映射统一信封。"""

    def __init__(self, code: str, message: str, http_status: int = 400) -> None:
        """保存错误码、消息与 HTTP 状态码。"""
        self.code = code
        self.message = message
        self.http_status = http_status
        super().__init__(message)


def _bounded_int(value: object, default: int, min_v: int, max_v: int, message: str) -> int:
    """把请求体里的数值字段转为 int 并限制取值域。

    空值（缺省/None/空串）走默认值；非空值必须能解析为 int 且落在
    ``[min_v, max_v]`` 内，否则 ``INVALID_RATE``。不能用 ``or`` 兜底：
    ``0`` 等 falsy 但合法的输入会被静默吞掉（边界值回归已验证）。
    """
    if value is None or value == "":
        return default
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ManagementError("INVALID_RATE", message) from exc
    if not (min_v <= number <= max_v):
        raise ManagementError("INVALID_RATE", message)
    return number


def _resolve_created_by(request) -> User:
    """从请求解析创建者用户；未登录或用户不存在时抛 UNAUTHORIZED。"""
    user_id = int(getattr(request, "user_id") or 0)
    if user_id <= 0:
        raise ManagementError("UNAUTHORIZED", "未登录", 401)
    user = User.objects.filter(pk=user_id).first()
    if user is None:
        raise ManagementError("UNAUTHORIZED", "用户不存在", 401)
    return user


def _can_see_all(user_id: int) -> bool:
    """超管可见全部凭据；其他 manageOpenApi 持有者只看自己创建的。"""
    from src.apps.auth.service import is_super_admin_user
    return is_super_admin_user(user_id)


def _resolve_target(request, key: ApiKey) -> None:
    """非超管只能操作自己创建的凭据（IDOR 防线）。"""
    if _can_see_all(request.user_id):
        return
    if int(key.creator_user_id or 0) != int(request.user_id):
        raise ManagementError("FORBIDDEN", i18n_text(MSG_PERMISSION_DENIED, fallback="无权操作该凭据"), 403)


def create(request, payload: dict) -> dict:
    """创建凭据（2FA 强制 + subject TOTP 前置校验）。"""
    creator = _resolve_created_by(request)
    code = str(payload.get("code") or "")
    if not code:
        raise ManagementError("TWO_FACTOR_REQUIRED", i18n_text(MSG_TWO_FACTOR_STEPUP_CODE_REQUIRED, fallback="需要 2FA 验证码"), 403)
    from src.apps.auth.utils.otpUtils import verify_otp_for_request

    # strict=True：未绑定 2FA 的创建者一律判失败（fail-closed）——计划约束
    # 「创建一律强制 2FA」，无绑定态此入口不可用，不得以"未绑定免验"旁路。
    if not verify_otp_for_request(request, code, allow_trust_window=False, strict=True):
        raise ManagementError("TWO_FACTOR_INVALID", i18n_text(MSG_TWO_FACTOR_VERIFY_FAILED, fallback="2FA 验证码无效"), 403)

    name = str(payload.get("name") or "").strip()
    if not 2 <= len(name) <= 100:
        raise ManagementError("INVALID_NAME", "凭据名称需 2-100 字符")
    subject_id = int(payload.get("subject_user_id") or 0)
    if subject_id <= 0:
        raise ManagementError("INVALID_SUBJECT", "未指定执行主体用户")
    subject = User.objects.filter(pk=subject_id, disable=False).first()
    if subject is None:
        raise ManagementError("INVALID_SUBJECT", "执行主体用户不存在或已禁用", 404)

    risk_max = str(payload.get("risk_max") or _RiskMax.WRITE).strip().lower()
    if risk_max not in _RiskMax.ALL:
        raise ManagementError("INVALID_RISK", "风险上限非法")
    # 高危档 subject 必须已绑定 TOTP（step-up consent 的前提）。
    if _RiskMax.level(risk_max) >= _RiskMax.level(_RiskMax.DANGER):
        from src.apps.auth.services import two_factor as _twofactor

        if not _twofactor.user_has_two_factor(subject):
            raise ManagementError(
                "SUBJECT_TWO_FACTOR_REQUIRED",
                "执行主体未绑定二次验证（TOTP），无法签发危险/系统级凭据；请让用户先绑定 2FA",
            )

    # subject 必须持有 useAgent —— 否则 tools/list 恒空、tools/call 恒 403，
    # 签发出无可用工具的凭据是一个 silent trap，明拒。
    from src.apps.auth.service import get_permissions

    if "agent.use" not in get_permissions(subject.pk) and not _can_see_all(subject.pk):
        raise ManagementError(
            "SUBJECT_USE_AGENT_REQUIRED",
            "执行主体未获得 Agent 使用权限，该凭据将无可用工具",
        )

    rate_limit = _bounded_int(payload.get("rate_limit"), 60, 1, 600, "速率上限需 1-600")
    rate_window = _bounded_int(payload.get("rate_window_seconds"), 60, 1, 3600, "限流窗口需 1-3600 秒")
    max_concurrent = _bounded_int(payload.get("max_concurrent"), 4, 1, 16, "并发上限需 1-16")

    expires_at: datetime | None = None
    raw_exp = payload.get("expires_at")
    if raw_exp:
        # 长期（>90d）与"永久"在 UI 层已经强制 2FA 确认码；管理面这里再次
        # 校验上限：非空最长 90 天，超过直接拒绝（永久 = 显式传空）。
        try:
            expires_at = datetime.fromisoformat(str(raw_exp).replace("Z", "+00:00"))
        except ValueError:
            raise ManagementError("INVALID_EXPIRES", "过期时间格式非法")
        if expires_at.tzinfo is None:
            expires_at = timezone.make_aware(expires_at)
        if expires_at <= timezone.now():
            raise ManagementError("INVALID_EXPIRES", "过期时间需晚于当前")
        max_h = timezone.now() + timezone.timedelta(days=90)
        if expires_at > max_h:
            raise ManagementError("INVALID_EXPIRES", "非永久凭据最长 90 天；如需永久请留空")

    redirect_uri = str(payload.get("redirect_uri") or "").strip()
    if not 2 <= len(redirect_uri) <= 512:
        raise ManagementError("INVALID_REDIRECT", "Step-up 回跳地址需 2-512 字符")

    key, plain = key_service.create_key(
        creator_user=creator,
        subject_user=subject,
        name=name,
        risk_max=risk_max,
        rate_limit=rate_limit,
        rate_window_seconds=rate_window,
        max_concurrent=max_concurrent,
        expires_at=expires_at,
        redirect_uri=redirect_uri,
    )

    from src.apps.core.audit.actions import write_registered_audit

    write_registered_audit(
        action_id="api_key.create",
        actor=creator,
        request=request,
        payload={
            "client_id": key.client_id,
            "key_prefix": key.key_prefix,
            "name": key.name,
            "subject_user_id": subject.pk,
            "risk_max": risk_max,
            "expires_at": expires_at.isoformat() if expires_at else None,
        },
    )
    Log.info(f"[api_key] 创建 client={key.client_id} subject={subject.pk} risk_max={risk_max}")
    return {
        "key": plain,  # 仅此一次明文
        "key_prefix": key.key_prefix,
        "client_id": key.client_id,
        "id": str(key.pk),
        "created_at": key.created_at,
        "name": key.name,
    }


def key_to_public(key: ApiKey) -> dict:
    """列表/详情行（绝不输出 hash 或明文，只有 prefix/client_id）。"""
    return {
        "id": str(key.pk),
        "name": key.name,
        "client_id": key.client_id,
        "key_prefix": key.key_prefix,
        "risk_max": key.risk_max,
        "rate_limit": key.rate_limit,
        "rate_window_seconds": key.rate_window_seconds,
        "max_concurrent": key.max_concurrent,
        "redirect_uri": key.redirect_uri,
        "status": "expired" if key.is_expired else ("revoked" if not key.is_active else "active"),
        "is_active": key.is_active,
        "expires_at": key.expires_at,
        "last_used_at": key.last_used_at,
        "version": key.version,
        "created_at": key.created_at,
        "subject_user_id": key.subject_user_id,
        "subject_username": key.subject_user.userName if key.subject_user is not None else None,
        "creator_user_id": key.creator_user_id,
    }


def list_keys(request, *, page: int = 1, page_size: int = 20, q: str = "", status: str = "") -> dict:
    """分页列表 + 名称/主体搜索 + 状态过滤。"""
    user_id = int(getattr(request, "user_id") or 0)
    queryset = ApiKey.objects.select_related("subject_user", "creator_user").all()
    if not _can_see_all(user_id):
        queryset = queryset.filter(creator_user_id=user_id)
    if q.strip():
        from django.db.models import Q

        needle = q.strip()[:50]
        queryset = queryset.filter(
            Q(name__icontains=needle)
            | Q(client_id__icontains=needle)
            | Q(subject_user__userName__icontains=needle)
        )
    if status == "active":
        queryset = queryset.filter(is_active=True).exclude(expires_at__lt=timezone.now())
    elif status == "expired":
        queryset = queryset.filter(expires_at__lt=timezone.now())
    elif status == "revoked":
        queryset = queryset.filter(is_active=False)
    total = queryset.count()
    start = (max(1, page) - 1) * page_size
    rows = [key_to_public(k) for k in queryset.order_by("-created_at")[start: start + page_size]]
    return {"items": rows, "total": total, "page": max(1, page), "page_size": page_size}


def detail(request, key_id: str) -> dict:
    """凭据详情；不存在 404，跨创建者 403。"""
    key = ApiKey.objects.select_related("subject_user", "creator_user").filter(pk=key_id).first()
    if key is None:
        raise ManagementError("NOT_FOUND", "凭据不存在", 404)
    _resolve_target(request, key)
    return key_to_public(key)


def call_history(request, key_id: str, *, limit: int = 50) -> list[dict]:
    """该凭据最近工具调用（AgentToolCall.metadata 里 mcp:client_id 过滤）。

    每行附 ``duration_ms``（终态时间 - 创建时间，供前端展示耗时）与
    ``result_summary``（脱敏结果的首段文本摘要，≤200 字符，与 worker 落
    ``mcp.tool_call`` 事件用的同一套提取口径，见
    ``services.result_summary.extract_result_summary``）。
    """
    from django.db.models import Q

    from src.apps.agent.models import AgentToolCall
    from src.apps.core.api_key.services.result_summary import extract_result_summary

    key = ApiKey.objects.filter(pk=key_id).first()
    if key is None:
        raise ManagementError("NOT_FOUND", "凭据不存在", 404)
    _resolve_target(request, key)
    qs = (
        AgentToolCall.objects
        .filter(metadata__mcp_client_id=key.client_id)
        .order_by("-created_at")[: max(1, min(limit, 200))]
    )
    rows: list[dict] = []
    for row in qs:
        meta = row.metadata if isinstance(row.metadata, dict) else {}
        duration_ms = 0
        if row.updated_at is not None and row.created_at is not None:
            duration_ms = max(
                0, int((row.updated_at - row.created_at).total_seconds() * 1000)
            )
        rows.append(
            {
                "id": row.pk,
                "tool_name": row.tool_name,
                "operation_id": row.operation_id,
                "risk_level": row.risk_level,
                "status": row.status,
                "error_message": (row.error_message or "")[:300],
                "result_summary": extract_result_summary(row.result_redacted),
                "duration_ms": duration_ms,
                "mcp_task_id": str(meta.get("mcp_task_id") or ""),
                "created_at": row.created_at,
            }
        )
    return rows


def rotate(request, key_id: str, code: str) -> dict:
    """轮换（2FA 强制；旧明文当场失效）。

    检查序固定为 NOT_FOUND → FORBIDDEN → 2FA → KEY_REVOKED：409 放在
    2FA 之后，避免"已吊销凭据可拿有效 2FA 码探活存活凭据状态"的差分
    探测路径（与创建/吊销的凭据存在性绝不外泄口径一致）。
    """
    from src.apps.auth.utils.otpUtils import verify_otp_for_request

    key = ApiKey.objects.filter(pk=key_id).first()
    if key is None:
        raise ManagementError("NOT_FOUND", "凭据不存在", 404)
    _resolve_target(request, key)
    # strict=True：未绑定 2FA 的轮换者一律判失败（fail-closed，同创建）。
    if not code or not verify_otp_for_request(request, str(code), allow_trust_window=False, strict=True):
        raise ManagementError("TWO_FACTOR_INVALID", i18n_text(MSG_TWO_FACTOR_VERIFY_FAILED, fallback="2FA 验证码无效"), 403)
    # 撤销凭据不复活；仅允许对仍启用（或未撤销）的凭据轮换。
    if not key.is_active:
        raise ManagementError("KEY_REVOKED", "凭据已吊销，无法轮换；请新建一个", 409)
    plain = key_service.rotate_key(key)
    from src.apps.core.api_key.services import mcp_tokens as tokens
    from src.apps.core.audit.actions import write_registered_audit

    # ``rotate_key`` 已递增 version + 清理新/旧哈希的凭据快照缓存；存量
    # MCP token 由 kver 版本对账逐请求硬失效（base/step-up 一并），此处
    # 再清 token 状态缓存让 revoke/rotate 路径共享同一失效出口。
    tokens.invalidate_token_state(key.client_id)
    write_registered_audit(
        action_id="api_key.rotate",
        actor=_resolve_created_by(request),
        request=request,
        payload={"client_id": key.client_id, "key_prefix": key.key_prefix, "version": key.version},
    )
    # 轮换广播（订阅面=apps.mcp 目录缓存按主体失效）：与吊销同事件名，
    # 以 reason 区分。on_commit 内发布，回滚不广播。
    from django.db import transaction as _tx

    from src.apps.core.api_key.services.events import publish_revoke_event

    _credential_id, _client_id = key.pk, key.client_id
    _actor = int(getattr(request, "user_id") or 0) or None
    _tx.on_commit(
        lambda: publish_revoke_event(
            client_id=_client_id,
            credential_id=_credential_id,
            actor_user_id=_actor,
            reason="rotation",
        )
    )
    return {"key": plain, "client_id": key.client_id, "key_prefix": key.key_prefix, "refresh_at": timezone.now()}


def revoke(request, key_id: str) -> bool:
    """吊销：不可恢复，立即失效 base token + 所有 step-up 授权。"""
    key = ApiKey.objects.filter(pk=key_id).first()
    if key is None:
        raise ManagementError("NOT_FOUND", "凭据不存在", 404)
    _resolve_target(request, key)
    if not key.is_active:
        return True  # 幂等
    key.is_active = False
    key.version = int(key.version or 0) + 1
    key.save(update_fields=["is_active", "version", "updated_at"])
    key_service.invalidate_cache(key)
    from src.apps.core.api_key.services import mcp_tokens as tokens

    tokens.invalidate_token_state(key.client_id)

    from src.apps.core.audit.actions import write_registered_audit

    write_registered_audit(
        action_id="api_key.revoke",
        actor=_resolve_created_by(request),
        request=request,
        payload={"client_id": key.client_id, "key_prefix": key.key_prefix, "reason": "manual_revoke"},
    )
    # 凭据吊销广播（订阅面=apps.mcp 目录缓存按主体失效）：on_commit 内
    # 发布，回滚事务不广播"已失效"。token 即时失效不依赖事件——JWT
    # kver 版本对账逐请求硬校验；事件只承载缓存/广播类旁路失效。
    from django.db import transaction as _tx

    from src.apps.core.api_key.services.events import publish_revoke_event

    _credential_id, _client_id = key.pk, key.client_id
    _actor = int(getattr(request, "user_id") or 0) or None
    _tx.on_commit(
        lambda: publish_revoke_event(
            client_id=_client_id,
            credential_id=_credential_id,
            actor_user_id=_actor,
            reason="manual_revoke",
        )
    )
    Log.info(f"[api_key] 吊销 client={key.client_id}")
    return True


def issue_grant(request, *, code: str, tool_name: str, args: dict, client_id: str = "") -> dict:
    """非 MCP 通道的 2FA grant 签发（计划 §一「窄 API」）。

    语义边界（严格）：

    - **自授权**：请求者即为执行主体（subject = 当前登录用户）。不开放
      代授——避免"A 替 B 签发高危授权"的越权面；
    - **工具可用权前置**：``tool_name`` 必须在请求者当前可用的工具目录
      内（``available_tools(user, "full_access")``），否则
      ``TOOL_FORBIDDEN``（403 不泄漏工具名存在性差异——统一 403 文案）；
    - **TOTP 严格模式**：``verify_otp_for_request(strict=True,
      allow_trust_window=False)``——未绑定 2FA 一律拒绝（fail-closed）；
    - grant 单次用途 + 10min TTL；``args_hash`` 绑定参数，参数变动后
      消费侧不匹配（防"批准 A 参数执行 B 参数"）。

    本端点只**签发** grant；独立的工具执行端点不在本迭代范围（计划
    §一：CLI/REST 通道服务级预留，零新架构复用同一 grant 服务）。
    """
    user_id = int(getattr(request, "user_id") or 0)
    if user_id <= 0:
        raise ManagementError("UNAUTHENTICATED", "需要登录", 401)
    user = User.objects.filter(pk=user_id, disable=False).first()
    if user is None:
        raise ManagementError("UNAUTHENTICATED", "账户不可用", 401)

    tool_name = str(tool_name or "").strip()
    if not tool_name:
        raise ManagementError("INVALID_TOOL", "工具名必填")

    from src.apps.agent.services.tool_catalog import available_tools

    try:
        available = {spec.name for spec in available_tools(user, "full_access")}
    except Exception as exc:  # noqa: BLE001 - 目录不可用 fail-closed
        raise ManagementError("TOOL_UNAVAILABLE", "工具目录暂不可用") from exc
    if tool_name not in available:
        raise ManagementError("TOOL_FORBIDDEN", "无权授权该工具", 403)

    from src.apps.core.api_key.services.grants import GRANT_TTL_SECONDS, GrantError, issue_two_factor_grant

    try:
        grant = issue_two_factor_grant(
            request=request, code=str(code or ""), subject_user=user,
            client_id=client_id, api_key=None, tool_name=tool_name, args=dict(args or {}),
        )
    except GrantError as exc:
        if exc.code == "invalid":
            raise ManagementError(
                "TWO_FACTOR_INVALID",
                i18n_text(MSG_TWO_FACTOR_VERIFY_FAILED, fallback="2FA 验证码无效"),
                403,
            ) from exc
        raise ManagementError("GRANT_INVALID", "grant 签发失败", 400) from exc

    from src.apps.core.audit.actions import write_registered_audit

    write_registered_audit(
        action_id="api_key.grant_issue",
        actor=user,
        request=request,
        payload={
            "grant_jti": grant.jti,
            "tool_name": tool_name,
            "subject_user_id": user.pk,
            "client_id": client_id,
        },
    )
    Log.info(f"[api_key] two_factor grant 签发 jti={grant.jti} subject={user.pk} tool={tool_name}")
    return {
        "jti": grant.jti,
        "tool_name": tool_name,
        "subject_user_id": user.pk,
        "expires_at": grant.expires_at,
        "ttl_seconds": 600,
    }


__all__ = [
    "ManagementError",
    "call_history",
    "create",
    "detail",
    "issue_grant",
    "key_to_public",
    "list_keys",
    "revoke",
    "rotate",
]
