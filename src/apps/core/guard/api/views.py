"""Guard API 视图。"""
from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Mapping
from functools import wraps

from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response

from src.apps.core.guard.api.serializers import (
    BatchVoteSerializer,
    BreakGlassSerializer,
    CommentSerializer,
    ConfirmSerializer,
    ConfirmationListQuerySerializer,
    CosignSerializer,
    DryAssessSerializer,
    GrantCreateSerializer,
    GrantDeleteSerializer,
    GuardRuntimeSettingsSerializer,
    ImCallbackSerializer,
    LegacyArchiveQuerySerializer,
    PluginCardQuerySerializer,
    PolicyOverrideSerializer,
    PreflightSerializer,
    PresetApplySerializer,
    RequestListQuerySerializer,
    ReviseSerializer,
    TransferSerializer,
    VoteSerializer,
)
from src.apps.core.guard.approval import service as approval_service
from src.apps.core.guard.config import (
    get_im_callback_secret,
    get_im_callback_skew_seconds,
    get_preset,
    get_receipt_ttl_seconds,
    get_shell_mode,
)
from src.apps.core.guard.confirm.offline import consume_ticket, load_ticket
from src.apps.core.guard.contracts import (
    ActorKind,
    ConfirmStrength,
    ConfirmationStatus,
    GuardActor,
    GuardDenied,
    GuardIntent,
    GuardKindSpec,
    GuardReceipt,
    GuardUnresolvable,
    Mode,
    Outcome,
    PreflightResult,
    ReceiptInvalid,
    Risk,
    ScopeRef,
)
from src.apps.core.guard.models import GuardConfirmation, GuardGrant, GuardRequest
from src.apps.core.guard.presentation import (
    confirmation_phrase,
    plugin_card_ui_for_kind,
)
from src.apps.core.guard.services.policy import policy_from_dict
from src.apps.core.guard.registry import GuardRegistryError, default_guard_registry
from src.apps.core.guard.services import grants as grant_service
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.core.guard.services.plugin_cards import build_plugin_card_srcdoc
from src.apps.core.guard.services.policy import preset_diff
from src.apps.core.guard.services.preflight_authz import authorize_preflight
from src.apps.core.guard.services.step_up import confirm_for_request, step_up_info
from src.util.cache_keys import CACHE_PREFIX_GUARD_IM_CALLBACK_NONCE
from src.util.logger import Log


def guard_api(view):
    """把 Guard 领域异常转换为统一错误响应。"""

    @wraps(view)
    def wrapper(request, *args, **kwargs):
        """执行视图并把 Guard 领域异常映射为统一错误响应。"""
        try:
            return view(request, *args, **kwargs)
        except GuardUnresolvable as exc:
            return _error(exc.code, str(exc), status.HTTP_409_CONFLICT)
        except ReceiptInvalid as exc:
            return _error(exc.code, str(exc), status.HTTP_400_BAD_REQUEST)
        except GuardDenied as exc:
            return _error(exc.code, str(exc), status.HTTP_403_FORBIDDEN)
        except (GuardRegistryError, ValueError, TypeError) as exc:
            Log.warning(f"Guard 请求参数无效 {request.path}: {exc}")
            return _error("GUARD_INVALID", "请求参数无效", status.HTTP_400_BAD_REQUEST)

    return wrapper


def _ok(data: object, http_status: int = status.HTTP_200_OK) -> Response:
    """成功响应。"""
    return Response({"data": data}, status=http_status)


def models_q_owner_or_actor(user_id: int):
    """确认记录对发起人或自动化负责人可见。"""
    from django.db.models import Q

    return Q(actor_user_id=user_id) | Q(owner_user_id=user_id)


def _error(code: str, detail: str, http_status: int) -> Response:
    """错误响应。"""
    return Response({"code": code, "detail": detail}, status=http_status)


def _user_id(request: Request) -> int:
    """提取当前用户 ID。"""
    user = request.user
    return int(user.id)


def _allow_all(request: Request) -> bool:
    """是否拥有全量历史权限。"""
    from src.apps.core.authz.service import default_authorization_service as authz

    if authz.is_superuser(request.user):
        return True
    return authz.check_user_permission(request.user, "guard.history.read_all")


def _require_permission(request: Request, code: str) -> None:
    """要求当前用户拥有权限码。"""
    from src.apps.core.authz.service import default_authorization_service as authz

    if authz.is_superuser(request.user):
        return
    if not authz.check_user_permission(request.user, code):
        raise GuardDenied(f"缺少权限: {code}")


def _scope(raw: Mapping | None) -> ScopeRef | None:
    """解析范围输入。"""
    if not raw:
        return None
    parent = _scope(raw.get("parent")) if isinstance(raw.get("parent"), Mapping) else None
    return ScopeRef(
        kind=str(raw.get("kind") or ""),
        id=str(raw.get("id") or ""),
        parent=parent,
    )


def _actor(request: Request) -> GuardActor:
    """构造用户发起者。"""
    payload = request.jwt_payload
    session_ref = ""
    if payload is not None:
        session_ref = str(payload.session_id or payload.jti or "")
    return GuardActor(
        kind=ActorKind.USER,
        user_id=_user_id(request),
        session_ref=session_ref[:191],
    )


def _intent(serializer) -> GuardIntent:
    """构造 Guard 意图。"""
    data = serializer.validated_data
    declared = data.get("declared_risk")
    return GuardIntent(
        kind_id=str(data["kind_id"]),
        payload=dict(data["payload"]),
        scope=_scope(data.get("scope")),
        declared_risk=Risk.parse(declared) if declared is not None else None,
        reason=str(data.get("reason") or ""),
        idempotency_key=str(data.get("idempotency_key") or ""),
    )


def _verify_step_up(request: Request, data: Mapping, purpose: str, *, strict: bool = False) -> str:
    """校验二次验证码，返回验证方式；未提交验证码时返回空串。"""
    code = str(data.get("step_up_code") or "").strip()
    method = str(data.get("step_up_method") or "").strip()
    if not code:
        return ""
    from src.apps.auth.services.two_factor import verify_two_factor_for_request

    trust_seconds = data.get("trust_seconds")
    ok = verify_two_factor_for_request(
        request,
        code,
        purpose=purpose,
        method=method,
        trust_seconds=int(trust_seconds) if trust_seconds else None,
        allow_trust_window=purpose == "operation",
        strict=strict,
    )
    if not ok:
        raise GuardDenied("二次验证失败")
    return method or "totp"


def _serialize_receipt(receipt: GuardReceipt | None) -> dict[str, object] | None:
    """序列化回执。"""
    from src.apps.core.guard.presentation import receipt_to_dict

    return receipt_to_dict(receipt)


def _serialize_preflight(result: PreflightResult) -> dict[str, object]:
    """序列化预检结果。"""
    from src.apps.core.guard.presentation import preflight_to_dict

    return preflight_to_dict(result)


def _preview_dict(bundle) -> dict[str, object] | None:
    """序列化预览。"""
    if bundle is None:
        return None
    from src.apps.core.guard.presentation import preview_to_dict

    return preview_to_dict(bundle)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def preflight(request: Request) -> Response:
    """预检。"""
    serializer = PreflightSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    intent = _intent(serializer)
    registry = default_guard_registry()
    kind = registry.get_kind(intent.kind_id)
    authorize_preflight(
        request.user,
        kind,
        intent.payload,
        intent.scope,
        registry=registry,
    )
    result = GuardEntry(registry).preflight(intent, _actor(request))
    response = _serialize_preflight(result)
    if result.challenge_id:
        challenge = GuardConfirmation.objects.filter(id=result.challenge_id, owner_user_id=_user_id(request)).first()
        if challenge is not None:
            response.update(step_up_info(challenge, request))
    return _ok(response)


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
@guard_api
def confirm(request: Request, challenge_id: str) -> Response:
    """确认挑战。"""
    if request.method == "GET":
        challenge = GuardConfirmation.objects.filter(id=challenge_id, owner_user_id=_user_id(request),
            status=ConfirmationStatus.CHALLENGED.value, receipt_consumed_at__isnull=True).first()
        if challenge is None or (challenge.challenge_expires_at is not None and challenge.challenge_expires_at <= timezone.now()):
            raise GuardDenied("确认挑战已失效")
        return _ok(step_up_info(challenge, request))
    serializer = ConfirmSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    receipt = confirm_for_request(request, challenge_id, serializer.validated_data, confirmed_via="host_ui")
    return _ok(_serialize_receipt(receipt))


@api_view(["GET"])
@permission_classes([IsAuthenticated])
@guard_api
def list_confirmations(request: Request) -> Response:
    """列出我的确认记录。"""
    query = ConfirmationListQuerySerializer(data=request.query_params)
    query.is_valid(raise_exception=True)
    page = int(query.validated_data["page"])
    page_size = int(query.validated_data["pageSize"])
    queryset = GuardConfirmation.objects.filter(
        models_q_owner_or_actor(_user_id(request))
    ).order_by("-created_at")
    total = queryset.count()
    offset = (page - 1) * page_size
    now = timezone.now()
    viewer_id = _user_id(request)
    items = [
        {
            "id": str(item.id),
            "kind_id": item.kind_id,
            "status": item.status,
            "risk": item.risk,
            "strength": item.strength,
            "mode": item.mode,
            "summary": item.summary,
            "payload_hash": item.payload_hash,
            "created_at": item.created_at.isoformat(),
            "confirmed_at": item.confirmed_at.isoformat() if item.confirmed_at else None,
            "cooldown_until": item.cooldown_until.isoformat() if item.cooldown_until else None,
            "result": item.result,
            "undo_status": item.undo_status,
            "preview": item.preview,
            "challenge_expires_at": item.challenge_expires_at.isoformat() if item.challenge_expires_at else None,
            "can_cancel": item.receipt_consumed_at is None and item.status in {
                ConfirmationStatus.CHALLENGED.value,
                ConfirmationStatus.CONFIRMED.value,
                ConfirmationStatus.COOLING.value,
            },
            "can_reissue": (
                item.actor_user_id == viewer_id
                and item.mode == Mode.ASYNC.value
                and item.receipt_consumed_at is None
                and item.status == ConfirmationStatus.CHALLENGED.value
                and (item.challenge_expires_at is None or item.challenge_expires_at > now)
            ),
        }
        for item in queryset[offset : offset + page_size]
    ]
    return _ok({"items": items, "total": total, "page": page, "page_size": page_size})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def cancel_confirmation(request: Request, confirmation_id: str) -> Response:
    """取消冷静期内的确认。"""
    GuardEntry().cancel_confirmation(confirmation_id, _user_id(request))
    return _ok({"cancelled": True})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def reissue_confirmation_link(request: Request, confirmation_id: str) -> Response:
    """为当前用户处于 challenged 状态的异步确认重新签发一次性离线确认链接。"""
    data = GuardEntry().reissue_offline_ticket(str(confirmation_id), _user_id(request))
    return _ok(data)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
@guard_api
def list_requests(request: Request) -> Response:
    """审批列表。"""
    query = RequestListQuerySerializer(data=request.query_params)
    query.is_valid(raise_exception=True)
    box = str(query.validated_data["box"])
    if box == "review":
        _require_permission(request, "guard.review_degraded")
    data = approval_service.list_requests(
        box=box,
        user_id=_user_id(request),
        allow_all=_allow_all(request),
        page=int(query.validated_data["page"]),
        page_size=int(query.validated_data["pageSize"]),
    )
    return _ok(data)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
@guard_api
def request_detail(request: Request, request_id: str) -> Response:
    """审批详情。"""
    data = approval_service.get_request_detail(
        request_id,
        user_id=_user_id(request),
        allow_all=_allow_all(request),
    )
    return _ok(data)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def vote(request: Request, request_id: str) -> Response:
    """投票。"""
    serializer = VoteSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    step_up_method = _verify_step_up(request, serializer.validated_data, "approval_emergency", strict=True)
    grant_risk = serializer.validated_data.get("grant_max_risk")
    result = approval_service.vote(
        request_id,
        user_id=_user_id(request),
        decision=str(serializer.validated_data["decision"]),
        note=str(serializer.validated_data.get("note") or ""),
        step_up_method=step_up_method,
        grant_lifetime=str(serializer.validated_data.get("grant_lifetime") or ""),
        grant_max_risk=Risk.parse(grant_risk) if grant_risk is not None else None,
    )
    return _ok(result)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def batch_vote(request: Request) -> Response:
    """批量投票。"""
    serializer = BatchVoteSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    step_up_method = _verify_step_up(request, serializer.validated_data, "approval_emergency", strict=True)
    result = approval_service.batch_vote(
        request_ids=tuple(str(item) for item in serializer.validated_data["request_ids"]),
        user_id=_user_id(request),
        decision=str(serializer.validated_data["decision"]),
        note=str(serializer.validated_data.get("note") or ""),
        step_up_method=step_up_method,
    )
    return _ok({"items": result})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def comment(request: Request, request_id: str) -> Response:
    """评论。"""
    serializer = CommentSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    result = approval_service.comment(
        request_id,
        user_id=_user_id(request),
        body=str(serializer.validated_data["body"]),
    )
    return _ok(result)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def withdraw(request: Request, request_id: str) -> Response:
    """撤回。"""
    return _ok(approval_service.withdraw(request_id, user_id=_user_id(request)))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def nudge(request: Request, request_id: str) -> Response:
    """催办。"""
    return _ok(approval_service.nudge(request_id, user_id=_user_id(request)))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def revise(request: Request, request_id: str) -> Response:
    """修订。"""
    serializer = ReviseSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    result = approval_service.revise(
        request_id,
        user_id=_user_id(request),
        payload=dict(serializer.validated_data["payload"]),
        note=str(serializer.validated_data.get("note") or ""),
    )
    return _ok(result)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def transfer(request: Request, request_id: str) -> Response:
    """转交。"""
    serializer = TransferSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    result = approval_service.transfer(
        request_id,
        user_id=_user_id(request),
        to_user_id=int(serializer.validated_data["to_user_id"]),
        note=str(serializer.validated_data.get("note") or ""),
    )
    return _ok(result)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def cosign(request: Request, request_id: str) -> Response:
    """加签。"""
    serializer = CosignSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    result = approval_service.cosign(
        request_id,
        user_id=_user_id(request),
        target_user_id=int(serializer.validated_data["user_id"]),
    )
    return _ok(result)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def break_glass(request: Request, request_id: str) -> Response:
    """紧急审批。"""
    _require_permission(request, "guard.break_glass")
    serializer = BreakGlassSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    step_up_method = _verify_step_up(
        request,
        serializer.validated_data,
        "approval_emergency",
        strict=True,
    )
    result = approval_service.break_glass(
        request_id,
        user_id=_user_id(request),
        reason=str(serializer.validated_data["reason"]),
        step_up_method=step_up_method,
    )
    _audit(
        "guard.break_glass",
        _user_id(request),
        {"request_id": request_id, "reason": str(serializer.validated_data["reason"])},
    )
    return _ok(result)


@api_view(["GET", "POST", "DELETE"])
@permission_classes([IsAuthenticated])
@guard_api
def grants(request: Request) -> Response:
    """预授权列表、发放与撤销。"""
    if request.method == "GET":
        queryset = GuardGrant.objects.filter(revoked_at__isnull=True)
        if not _allow_all(request):
            queryset = queryset.filter(grantee_user_id=_user_id(request))
        return _ok(
            {
                "items": [
                    {
                        "id": str(item.id),
                        "kind_id": item.kind_id,
                        "scope_kind": item.scope_kind,
                        "scope_id": item.scope_id,
                        "match_fingerprint": item.match_fingerprint,
                        "grantee_user_id": item.grantee_user_id,
                        "grantee_automation_ref": item.grantee_automation_ref,
                        "lifetime": item.lifetime,
                        "expires_at": item.expires_at.isoformat() if item.expires_at else None,
                        "max_risk": item.max_risk,
                        "hit_count": item.hit_count,
                        "created_at": item.created_at.isoformat(),
                    }
                    for item in queryset.order_by("-created_at")[:200]
                ]
            }
        )
    if request.method == "DELETE":
        _require_permission(request, "guard.grant.manage")
        serializer = GrantDeleteSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        revoked = grant_service.revoke_grant(
            str(serializer.validated_data["grant_id"]),
            _user_id(request),
        )
        _audit(
            "guard.grant.revoke",
            _user_id(request),
            {"grant_id": str(serializer.validated_data["grant_id"])},
        )
        return _ok({"revoked": revoked})

    _require_permission(request, "guard.grant.manage")
    serializer = GrantCreateSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    if str(data["lifetime"]) == "forever" and get_preset() == "strict":
        raise GuardDenied("严格预设下不能发放永久预授权")
    kind_id = str(data["kind_id"])
    max_risk = Risk.parse(data["max_risk"])
    grant_scope = _scope(data.get("scope"))
    kind = default_guard_registry().get_kind(kind_id)
    from src.apps.core.guard.services.policy import resolve_policy

    if not resolve_policy(kind, max_risk, grant_scope).grantable:
        raise GuardDenied("该操作类型的当前风险等级不允许发放预授权")
    item = grant_service.issue_grant(
        kind_id=kind_id,
        scope=grant_scope,
        grantee_user_id=data.get("grantee_user_id"),
        grantee_automation_ref=str(data.get("grantee_automation_ref") or ""),
        lifetime=str(data["lifetime"]),
        max_risk=max_risk,
        issued_by=_user_id(request),
        issued_via="admin",
        session_ref=str(data.get("session_ref") or ""),
        expires_at=data.get("expires_at"),
        match_fingerprint=str(data.get("match_fingerprint") or ""),
    )
    _audit(
        "guard.grant.issue",
        _user_id(request),
        {
            "grant_id": str(item.id),
            "kind_id": item.kind_id,
            "grantee_user_id": item.grantee_user_id,
        },
    )
    return _ok({"id": str(item.id)}, status.HTTP_201_CREATED)


@api_view(["GET", "PUT"])
@permission_classes([IsAuthenticated])
@guard_api
def policies(request: Request) -> Response:
    """策略覆盖列表与保存。"""
    if request.method == "GET":
        _require_permission(request, "guard.policy.manage")
        registry = default_guard_registry()
        kinds = [
            {
                "id": kind.id,
                "owner": kind.owner,
                "label_key": kind.label_key,
                "scope_kind": kind.scope_kind,
                "base_risk": int(kind.base_risk),
                "undoable": kind.undoable,
                "revisable": kind.revisable,
            }
            for kind in sorted(registry.kinds.values(), key=lambda item: item.id)
        ]
        return _ok(
            {
                "items": approval_service.list_policy_overrides(),
                "kinds": kinds,
            }
        )

    _require_permission(request, "guard.policy.manage")
    serializer = PolicyOverrideSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    policy = policy_from_dict(dict(data["policy"]))
    risk = Risk.parse(data["risk"])
    if risk == Risk.CRITICAL and policy.grantable:
        step_up_method = _verify_step_up(
            request,
            data,
            "approval_emergency",
            strict=True,
        )
        if not step_up_method:
            raise GuardDenied("把 CRITICAL 设为可预授权覆盖需要二次验证")
        _audit(
            "guard.policy.critical_grantable",
            _user_id(request),
            {"kind_id": str(data["kind_id"])},
        )
    result = approval_service.save_policy_override(
        kind_id=str(data["kind_id"]),
        risk=risk,
        scope=_scope(data.get("scope")),
        policy=policy,
        user_id=_user_id(request),
    )
    return _ok(result)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
@guard_api
def presets(request: Request) -> Response:
    """预设列表与当前值。"""
    _require_permission(request, "guard.policy.manage")
    from src.apps.core.guard.services.policy import PRESET_POLICIES, policy_to_dict

    return _ok(
        {
            "current": get_preset(),
            "items": [
                {
                    "id": name,
                    "policies": {
                        str(int(risk)): policy_to_dict(policy)
                        for risk, policy in policies.items()
                    },
                }
                for name, policies in PRESET_POLICIES.items()
            ],
        }
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
@guard_api
def center_meta(request: Request) -> Response:
    """审批中心元信息：所有可访问中心的用户都可读取当前预设。"""
    _require_permission(request, "guard.center.access")
    return _ok({"preset": get_preset()})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
@guard_api
def preset_diff_view(request: Request, preset: str) -> Response:
    """预设切换差异预览。"""
    _require_permission(request, "guard.policy.manage")
    return _ok({"preset": preset, "changes": preset_diff(preset)})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def preset_apply(request: Request, preset: str) -> Response:
    """应用预设。"""
    _require_permission(request, "guard.policy.manage")
    serializer = PresetApplySerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    step_up_method = _verify_step_up(
        request,
        serializer.validated_data,
        "approval_emergency",
        strict=True,
    )
    if not step_up_method:
        raise GuardDenied("切换预设需要二次验证")
    return _ok(approval_service.apply_preset(preset, user_id=_user_id(request)))


@api_view(["GET", "PUT"])
@permission_classes([IsAuthenticated])
@guard_api
def runtime_settings(request: Request) -> Response:
    """读取或更新 Guard 运行期设置。"""
    _require_permission(request, "guard.policy.manage")
    from src.apps.core.guard.services.runtime_settings import (
        load_runtime_settings,
        save_runtime_settings,
    )

    if request.method == "GET":
        return _ok(_public_runtime_settings(load_runtime_settings()))

    serializer = GuardRuntimeSettingsSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    step_up_method = _verify_step_up(
        request,
        serializer.validated_data,
        "guard_settings",
        strict=True,
    )
    if not step_up_method:
        raise GuardDenied("修改运行期设置需要二次验证")
    payload = serializer.to_setting_keys(dict(serializer.validated_data))
    if not payload:
        raise ValidationError({"detail": "没有需要更新的设置"})
    try:
        saved = save_runtime_settings(payload, user_id=_user_id(request))
    except ValueError as exc:
        raise ValidationError({"detail": str(exc)}) from exc
    return _ok(_public_runtime_settings(saved))


def _public_runtime_settings(values: Mapping[str, object]) -> dict[str, object]:
    """把内部设置键转换为设置页使用的字段名。"""
    mapping = {
        "guard.receipt_ttl_seconds": "receipt_ttl_seconds",
        "guard.challenge_ttl_seconds": "challenge_ttl_seconds",
        "guard.offline_ticket_ttl_seconds": "offline_ticket_ttl_seconds",
        "guard.cooldown_default_seconds": "cooldown_default_seconds",
        "guard.personal_approval_force_mfa": "personal_approval_force_mfa",
        "guard.agent_risk_bump": "agent_risk_bump",
        "guard.grant_suggest_threshold": "grant_suggest_threshold",
        "guard.nudge_interval_minutes": "nudge_interval_minutes",
        "guard.daily_digest_time": "daily_digest_time",
        "guard.approval_backend": "approval_backend",
        "guard.approval_backend_by_kind": "approval_backend_by_kind",
        "guard.shell.danger_command_mode": "shell_danger_command_mode",
        "guard.shell.ai_enabled": "shell_ai_enabled",
        "guard.shell.ai_connector": "shell_ai_connector",
        "guard.shell.ai_model": "shell_ai_model",
        "guard.shell.ai_threshold": "shell_ai_threshold",
        "guard.shell.ai_timeout_s": "shell_ai_timeout_s",
    }
    result = {"preset": values.get("preset")}
    for source, target in mapping.items():
        result[target] = values.get(source)
    return result


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
@guard_api
def act(request: Request, ticket: str) -> Response:
    """离线确认页。"""
    data = load_ticket(ticket)
    if int(data.get("recipient_user_id") or 0) != _user_id(request):
        raise GuardDenied("确认链接不属于当前用户")
    guard_id = str(data.get("guard_id") or "")
    revision = int(data.get("revision") or 0)
    confirmation = GuardConfirmation.objects.filter(
        id=guard_id, owner_user_id=_user_id(request), revision=revision,
        status=ConfirmationStatus.CHALLENGED.value,
    ).first()
    if confirmation is None:
        raise GuardDenied("确认链接已失效")
    if request.method == "GET":
        registry = default_guard_registry()
        try:
            kind = registry.get_kind(confirmation.kind_id)
        except GuardRegistryError:
            kind = None
        phrase = ""
        if confirmation.strength == ConfirmStrength.TYPE_PHRASE.value:
            if kind is None:
                kind = registry.get_kind(confirmation.kind_id)
            phrase = confirmation_phrase(kind, confirmation.payload)
        return _ok(
            {
                "id": str(confirmation.id),
                "kind_id": confirmation.kind_id,
                "summary": confirmation.summary,
                "risk": confirmation.risk,
                "strength": confirmation.strength,
                "step_up_required": confirmation.step_up_required,
                "cooldown_seconds": confirmation.cooldown_seconds,
                "preview": confirmation.preview,
                "payload_hash": confirmation.payload_hash,
                "confirmation_phrase": phrase,
                "plugin_card_ui": plugin_card_ui_for_kind(kind),
                **step_up_info(confirmation, request),
            }
        )

    serializer = ConfirmSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    receipt = confirm_for_request(request, guard_id, serializer.validated_data,
        confirmed_via="offline_link", ticket_revision=revision)
    try:
        consume_ticket(ticket)
    except GuardDenied:
        pass
    return _ok(_serialize_receipt(receipt))


@api_view(["GET"])
@permission_classes([IsAuthenticated])
@guard_api
def plugin_card(request: Request) -> Response:
    """获取插件声明的确认卡片 srcdoc。"""
    query = PluginCardQuerySerializer(data=request.query_params)
    query.is_valid(raise_exception=True)
    return _ok(build_plugin_card_srcdoc(str(query.validated_data["kind_id"])))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def automation_dry_assess(request: Request) -> Response:
    """列出自动化任务可能触发的类型与风险。"""
    serializer = DryAssessSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    registry = default_guard_registry()
    items = []
    for kind_id in serializer.validated_data["kind_ids"]:
        kind: GuardKindSpec = registry.get_kind(kind_id)
        items.append(
            {
                "kind_id": kind.id,
                "label_key": kind.label_key,
                "base_risk": int(kind.base_risk),
                "scope_kind": kind.scope_kind,
                "grant_match_fields": list(kind.grant_match_fields),
            }
        )
    return _ok(
        {
            "items": items,
            "shell_mode": get_shell_mode(),
            "receipt_ttl_seconds": get_receipt_ttl_seconds(),
        }
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
@guard_api
def legacy_archives(request: Request) -> Response:
    """列出旧审批只读归档。"""
    _require_permission(request, "guard.history.read_all")
    query = LegacyArchiveQuerySerializer(data=request.query_params)
    query.is_valid(raise_exception=True)
    from src.apps.core.guard.models import GuardArchiveLegacy

    page = int(query.validated_data["page"])
    page_size = int(query.validated_data["pageSize"])
    queryset = GuardArchiveLegacy.objects.all().order_by("-archived_at")
    source_table = str(query.validated_data.get("source_table") or "").strip()
    if source_table:
        queryset = queryset.filter(source_table=source_table)
    total = queryset.count()
    offset = (page - 1) * page_size
    items = [
        {
            "id": str(item.id),
            "source_table": item.source_table,
            "source_id": item.source_id,
            "note": item.note,
            "archived_at": item.archived_at.isoformat(),
            "payload": item.payload,
        }
        for item in queryset[offset : offset + page_size]
    ]
    return _ok({"items": items, "total": total, "page": page, "page_size": page_size})


_UNDO_RETRY_REQUEST_STATUSES = (
    "rejected",
    "cancelled",
    "expired",
    "invalidated",
    "errored",
    "failed",
    "withdrawn",
)
_UNDO_RETRY_CONFIRMATION_STATUSES = ("cancelled", "expired", "invalidated", "failed")


def _claim_undo_confirmation(confirmation_id: str) -> bool:
    """原子占用撤销状态；已有进行中或已完成撤销时返回 False。"""
    return bool(
        GuardConfirmation.objects.filter(
            id=confirmation_id,
            status__in=("succeeded", "dispatched"),
            undo_status__in=("", "cancelled", "failed"),
        ).update(undo_status="pending", updated_at=timezone.now())
    )


def _undo_retry_count(derived_kind_id: str, base_key: str) -> int:
    """统计同一撤销目标的终态重试次数（审批单与确认单分别计数）。"""
    retried = GuardRequest.objects.filter(
        kind_id=derived_kind_id,
        idempotency_key__startswith=base_key,
        status__in=_UNDO_RETRY_REQUEST_STATUSES,
    ).count()
    retried += GuardConfirmation.objects.filter(
        kind_id=derived_kind_id,
        idempotency_key__startswith=base_key,
        status__in=_UNDO_RETRY_CONFIRMATION_STATUSES,
    ).count()
    return retried


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@guard_api
def undo_confirmation(request: Request, confirmation_id: str) -> Response:
    """对已执行的确认发起撤销（撤销本身重新进入 Guard 门控）。"""
    confirmation = GuardConfirmation.objects.filter(id=confirmation_id).first()
    if confirmation is None:
        return _error("GUARD_NOT_FOUND", "确认记录不存在", status.HTTP_404_NOT_FOUND)
    user_id = _user_id(request)
    if (
        confirmation.actor_user_id != user_id
        and confirmation.owner_user_id != user_id
        and not _allow_all(request)
    ):
        raise GuardDenied("无权撤销该确认")
    registry = default_guard_registry()
    kind = registry.get_kind(confirmation.kind_id)
    if not kind.undoable:
        raise GuardDenied("该操作类型不支持撤销")
    if confirmation.status not in {"succeeded", "dispatched"}:
        raise GuardDenied("当前状态无法撤销")
    if confirmation.undo_status in {"pending", "succeeded"}:
        raise GuardDenied("该确认已申请撤销")

    payload: dict[str, object] = {
        "undo_of": str(confirmation.id),
        "revision": int(confirmation.revision),
    }
    scope = (
        ScopeRef(kind=confirmation.scope_kind, id=confirmation.scope_id)
        if confirmation.scope_kind and confirmation.scope_id
        else None
    )
    if not _claim_undo_confirmation(str(confirmation.id)):
        raise GuardDenied("该确认已申请撤销")
    confirmation.undo_status = "pending"
    actor = _actor(request)
    derived_kind_id = f"{kind.id}.undo"
    base_key = f"undo:{confirmation.id}:{confirmation.revision}"
    # 上一轮撤销被拒/取消后允许用户重新发起；幂等键追加终态重试序号，
    # 避免 submit 命中旧终态请求把新操作静默吞掉。审批单与确认单都可能
    # 承载上一轮撤销，必须同时计数。
    retried = _undo_retry_count(derived_kind_id, base_key)
    undo_key = base_key if retried == 0 else f"{base_key}:retry{retried}"
    try:
        result = GuardEntry().submit(
            GuardIntent(
                kind_id=derived_kind_id,
                payload=payload,
                scope=scope,
                reason="user_undo",
            ),
            actor,
            idempotency_key=undo_key,
        )
    except Exception:
        GuardConfirmation.objects.filter(
            id=confirmation.id, undo_status="pending"
        ).update(undo_status="", updated_at=timezone.now())
        raise
    if result.outcome is Outcome.PASS:
        from src.apps.core.guard.canonical import payload_hash
        from src.apps.core.guard.contracts import ExecuteContext

        handlers = registry.handlers_for(registry.get_kind(derived_kind_id))
        # 预授权命中：与其它同步调用点一致，由当前请求直接执行领域动作。
        executed = handlers.execute(
            ExecuteContext(
                guard_id=result.guard_id,
                revision=1,
                kind_id=derived_kind_id,
                payload=payload,
                payload_hash=payload_hash(payload),
                actor=actor,
                approved_by=(),
                idempotency_key=f"undo:{confirmation.id}",
            )
        )
        return _ok({
            "undo": Outcome.PASS.value,
            "guard_id": result.guard_id,
            "executed": bool(executed.ok),
            "status": executed.status,
        })
    return _ok({
        "undo": "pending",
        "outcome": result.outcome.value,
        "guard_id": result.guard_id,
        "status": result.status,
    })


@api_view(["POST"])
@permission_classes([AllowAny])
def im_callback(request: Request, channel: str) -> Response:
    """IM 渠道审批回调：HMAC + 时间窗 + nonce 防重放。"""
    secret = get_im_callback_secret()
    if not secret:
        return _error("GUARD_IM_DISABLED", "IM 审批回调未启用", status.HTTP_404_NOT_FOUND)
    timestamp = str(request.headers.get("X-Guard-Timestamp") or "").strip()
    nonce = str(request.headers.get("X-Guard-Nonce") or "").strip()
    signature = str(request.headers.get("X-Guard-Signature") or "").strip()
    if not timestamp or not nonce or not signature:
        return _error("GUARD_IM_SIGNATURE", "缺少签名头", status.HTTP_401_UNAUTHORIZED)
    try:
        sent_at = int(timestamp)
    except (TypeError, ValueError):
        return _error("GUARD_IM_SIGNATURE", "时间戳无效", status.HTTP_401_UNAUTHORIZED)
    if abs(int(time.time()) - sent_at) > get_im_callback_skew_seconds():
        return _error("GUARD_IM_SIGNATURE", "回调时间戳超出允许窗口", status.HTTP_401_UNAUTHORIZED)
    body = request.body or b""
    signed = f"{timestamp}\n{nonce}\n".encode("utf-8") + body
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return _error("GUARD_IM_SIGNATURE", "回调签名无效", status.HTTP_401_UNAUTHORIZED)
    from django.core.cache import cache

    if not cache.add(
        f"{CACHE_PREFIX_GUARD_IM_CALLBACK_NONCE}{channel}:{nonce}",
        "1",
        timeout=600,
    ):
        return _error("GUARD_IM_REPLAY", "回调已处理", status.HTTP_409_CONFLICT)

    serializer = ImCallbackSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    from src.apps.user_manager.models import User

    actor = User.objects.filter(id=int(data["actor_user_id"]), disable=False).first()
    if actor is None:
        return _error("GUARD_IM_ACTOR", "回调审批人不存在或已停用", status.HTTP_403_FORBIDDEN)
    guard_id = str(data["guard_id"])
    action = str(data["action"])
    try:
        if action in {"approve", "reject"}:
            from src.apps.core.guard.approval import service as approval_service

            result = approval_service.vote(
                guard_id,
                user_id=actor.id,
                decision="approve" if action == "approve" else "reject",
                note=str(data.get("note") or ""),
            )
            return _ok({"status": result.get("status", ""), "guard_id": guard_id})
        step_up_code = str(data.get("step_up_code") or "").strip()
        step_up_method = str(data.get("step_up_method") or "email").strip()
        if step_up_method != "email":
            return _error("GUARD_IM_STEP_UP", "IM 回调只支持邮箱二次验证", status.HTTP_403_FORBIDDEN)
        from src.apps.auth.services.two_factor import verify_two_factor

        if not verify_two_factor(
            actor,
            step_up_code,
            purpose="guard_im",
            method=step_up_method,
            strict=True,
        ):
            return _error("GUARD_IM_STEP_UP", "二次验证失败", status.HTTP_403_FORBIDDEN)
        receipt = GuardEntry().confirm(
            guard_id,
            actor_user_id=actor.id,
            phrase=str(data.get("phrase") or ""),
            step_up_method=step_up_method,
            confirmed_via="im",
        )
        return _ok({"status": "confirmed", "guard_id": receipt.guard_id})
    except (GuardDenied, GuardUnresolvable) as exc:
        return _error(exc.code, str(exc), status.HTTP_403_FORBIDDEN)
    except (ReceiptInvalid, ValueError, TypeError) as exc:
        return _error("GUARD_INVALID", str(exc), status.HTTP_400_BAD_REQUEST)


def _audit(action_id: str, actor_user_id: int | None, payload: dict[str, object]) -> None:
    """写注册式审计。"""
    try:
        from src.apps.core.audit.publisher import default_audit_publisher

        default_audit_publisher.write(action_id=action_id, actor=actor_user_id, payload=payload)
    except Exception as exc:
        Log.warning(f"Guard API 审计写入失败 {action_id}: {exc}")
