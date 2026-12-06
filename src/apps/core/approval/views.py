"""DRF 视图 — 审批工作流 API。

替代原 plugins/approval-core/backend/services/api_handlers.py。
路由: /api/approval/
"""
from __future__ import annotations

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import BasePermission
from rest_framework.request import Request
from rest_framework.response import Response

from src.apps.core.approval.models import DangerLevel
from src.apps.core.approval.services.approval_service import ApprovalService
from src.apps.core.approval.serializers import ApprovalActionSerializer
from src.util.logger import Log


class HasApprovalReviewPermission(BasePermission):
    """检查用户是否拥有 approval.review 权限。"""

    def has_permission(self, request, view) -> bool:
        user = request.user
        if user is None:
            return False
        try:
            from src.apps.core.authz.service import default_authorization_service as authz
            return authz.is_superuser(user) or authz.check_user_permission(user, "approval.review")
        except Exception as exc:
            Log.warning(f"审批权限检查失败，按无权限处理: user={user.id} error={exc}")
            return False


def _get_user_id(request: Request) -> int | None:
    """从 JWT payload 提取用户 ID。"""
    payload = request.jwt_payload
    return payload.user_id if payload else None


def _get_service() -> ApprovalService:
    """获取审批服务实例。"""
    return ApprovalService()


def _is_superuser(request: Request) -> bool:
    from src.apps.core.authz.service import default_authorization_service as authz
    return authz.is_superuser(request.user)


def _verify_emergency_step_up(
    request: Request,
    code: str,
    method: str,
    trust_seconds: object = None,
) -> bool:
    """个人所有者紧急确认必须具备并通过真实二次验证。

    命中信任窗（此前 step-up 成功且窗口未过期）时免输码：频繁打断会让
    用户养成"闭眼输码"的习惯，反而削弱验证的意义。窗口按**用户**记账，
    因此会签场景下每个审批人各享自己的窗口——A 的验证不会替 B 免验。

    未绑定或未启用 2FA 时直接返回 False（失败关闭）：紧急确认必须有
    第二因子，不能用"没有因子所以不验"来兜底。

    Parameters
    ----------
    request:
        原始请求（含最终用户）。
    code:
        用户输入的验证码。
    method:
        验证方式 ID。
    trust_seconds:
        本次验证成功后要登记的窗口时长；None 用默认窗口。

    Returns
    -------
    bool
        是否通过。
    """
    from src.apps.auth.services.two_factor import get_two_factor_state, verify_two_factor
    from src.apps.core.approval.services.policy import get_approval_operating_mode
    from src.apps.core.two_factor.trust import trust_active

    user_id = int(getattr(request.user, "id", 0) or 0)
    if trust_active(user_id):
        Log.info(f"[Approval] 紧急确认命中信任窗 user={user_id}")
        return True

    state = get_two_factor_state(request.user, request=request, purpose="approval_emergency")
    if not state.get("enabled") or not state.get("bound"):
        if get_approval_operating_mode() == "solo_owner":
            Log.info(f"[Approval] 个人所有者模式未绑定 2FA，允许直接确认 user={user_id}")
            return True
        return False
    return verify_two_factor(
        request.user,
        code,
        request=request,
        purpose="approval_emergency",
        method=method,
        force_required=True,
        trust_seconds=trust_seconds,
    )


@api_view(["GET"])
@permission_classes([HasApprovalReviewPermission])
def list_requests(request: Request) -> Response:
    """列出审批请求。"""
    try:
        svc = _get_service()
        user_id = _get_user_id(request)
        requests = svc.get_pending_requests() if _is_superuser(request) else svc.get_pending_requests(user_id)
        return Response({"data": requests})
    except Exception as e:
        Log.error(f"获取审批请求列表失败: {e}")
        return Response({"detail": f"获取审批请求列表失败: {e}"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(["GET"])
@permission_classes([HasApprovalReviewPermission])
def pending_requests(request: Request) -> Response:
    """获取当前用户待处理的审批请求。"""
    user_id = _get_user_id(request)
    if not user_id:
        return Response({"detail": "未授权"}, status=status.HTTP_401_UNAUTHORIZED)

    try:
        svc = _get_service()
        requests = svc.get_pending_requests(reviewer_id=user_id)
        return Response({"data": requests})
    except Exception as e:
        Log.error(f"获取待处理审批请求失败: {e}")
        return Response({"detail": f"获取待处理审批请求失败: {e}"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(["GET"])
@permission_classes([HasApprovalReviewPermission])
def get_request(request: Request, request_id: str) -> Response:
    """获取审批请求详情。"""
    try:
        svc = _get_service()
        user_id = _get_user_id(request)
        detail = svc.get_request_detail(request_id) if _is_superuser(request) else svc.get_request_detail_for_reviewer(request_id, user_id)
        if not detail:
            return Response({"detail": "审批请求不存在"}, status=status.HTTP_404_NOT_FOUND)
        return Response({"data": detail})
    except Exception as e:
        Log.error(f"获取审批请求详情失败: {e}")
        return Response({"detail": f"获取审批请求详情失败: {e}"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(["POST"])
@permission_classes([HasApprovalReviewPermission])
def approve_request(request: Request, request_id: str) -> Response:
    """审批通过。"""
    user_id = _get_user_id(request)
    if not user_id:
        return Response({"detail": "未授权"}, status=status.HTTP_401_UNAUTHORIZED)

    serializer = ApprovalActionSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    note = serializer.validated_data.get("note", "")
    step_up_verified = False

    try:
        svc = _get_service()
        detail = svc.get_request_detail(request_id)
        if detail and detail["requires_step_up"]:
            step_up_verified = _verify_emergency_step_up(
                request,
                serializer.validated_data.get("two_factor_code", ""),
                serializer.validated_data.get("two_factor_method", ""),
                # 允许用户选择免重复验证时长（与会话内审批同一口径）：
                # 不传时后端用默认窗口。会签场景下每个审批人各享自己的窗口。
                serializer.validated_data.get("trust_seconds"),
            )
        result = svc.approve(request_id, user_id, note=note, step_up_verified=step_up_verified)
        return Response({"data": result, "message": result.get("msg", "")})
    except PermissionError as e:
        return Response({"detail": str(e)}, status=status.HTTP_403_FORBIDDEN)
    except ValueError as e:
        return Response({"detail": str(e)}, status=status.HTTP_400_BAD_REQUEST)
    except Exception as e:
        Log.error(f"审批操作失败: {e}")
        return Response({"detail": f"审批操作失败: {e}"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(["POST"])
@permission_classes([HasApprovalReviewPermission])
def reject_request(request: Request, request_id: str) -> Response:
    """审批拒绝。"""
    user_id = _get_user_id(request)
    if not user_id:
        return Response({"detail": "未授权"}, status=status.HTTP_401_UNAUTHORIZED)

    serializer = ApprovalActionSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    note = serializer.validated_data.get("note", "")

    try:
        svc = _get_service()
        result = svc.reject(request_id, user_id, note=note)
        return Response({"data": result, "message": result.get("msg", "")})
    except PermissionError as e:
        return Response({"detail": str(e)}, status=status.HTTP_403_FORBIDDEN)
    except ValueError as e:
        return Response({"detail": str(e)}, status=status.HTTP_400_BAD_REQUEST)
    except Exception as e:
        Log.error(f"审批拒绝操作失败: {e}")
        return Response({"detail": f"审批拒绝操作失败: {e}"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
