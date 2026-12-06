"""审批服务 — 审批请求的创建、批准、拒绝。

使用 Django ORM 替代原插件 raw SQL DAO + 事务保证。
"""
from __future__ import annotations

import json
import hashlib
from datetime import datetime

from django.db import transaction
from django.db.models import Q

from src.apps.core.approval.models import (
    ApprovalRequest,
    ApprovalReviewer,
    ApprovalStatus,
    DangerLevel,
)
from src.apps.core.approval.services.policy import (
    ApprovalPolicyResolver,
    get_approval_operating_mode,
)
from src.util.datetime_utils import datetime_to_iso8601
from src.util.logger import Log
from src.apps.user_manager.models import User


class ReviewerResolver:
    """解析审批人列表。"""

    def resolve_reviewer_ids(self, requester_id: int) -> list[int]:
        """查找拥有审批权限的用户，排除请求者本人。

        权限码从 plugin.approval-core.review 变更为 approval.review。
        """
        try:
            reviewer_ids = list(
                User.objects.filter(
                    disable=False,
                    role_assignments__role__disable=False,
                    role_assignments__role__permission_assignments__permission_code__active=True,
                    role_assignments__role__permission_assignments__permission_code__code__in=(
                        "approval.review",
                        "all",
                    ),
                )
                .exclude(id=requester_id)
                .values_list("id", flat=True)
                .distinct()
            )

            if not reviewer_ids:
                reviewer_ids = list(
                    User.objects.filter(
                        disable=False,
                        role_assignments__role__disable=False,
                        role_assignments__role__key="super_admin",
                    )
                    .exclude(id=requester_id)
                    .values_list("id", flat=True)
                    .distinct()
                )

            return reviewer_ids
        except Exception as e:
            Log.warning(f"解析审批人失败: {e}")
            return []


class ApprovalService:
    """审批工作流核心服务。

    不再依赖插件数据库适配器，直接使用 Django ORM。
    使用 transaction.atomic 保证请求和审批人记录的一致性。
    """

    def __init__(self):
        self.resolver = ReviewerResolver()

    @transaction.atomic
    def create_request(
        self,
        requester_id: int,
        subject_type: str,
        subject_id: str,
        shell: str = "",
        reason: str = "",
        danger_level: int = DangerLevel.NONE,
        detection_source: str = "rule",
        ai_risk_score: float | None = None,
        ai_explanation: str = "",
        ai_risk_categories: list[str] | None = None,
        pending_context: dict | None = None,
        execution_task_uuid: str = "",
        required_reviewers: int = 1,
        self_approval_allowed: bool = False,
        requires_step_up: bool = False,
        allow_solo_owner: bool = True,
        auto_approve: bool | None = None,
        mark_resumed_on_auto_approve: bool = True,
    ) -> dict:
        """创建审批请求。

        使用 Django ORM 事务保证请求和审批人记录的一致性。
        """
        if execution_task_uuid:
            existing = ApprovalRequest.objects.select_for_update().filter(
                execution_task_uuid=execution_task_uuid
            ).first()
            if existing is not None:
                return self._request_to_dict(existing)

        if required_reviewers < 1:
            raise ValueError("required_reviewers 必须大于等于 1")

        policy = ApprovalPolicyResolver().resolve(
            requested_reviewers=required_reviewers,
            allow_solo_owner=allow_solo_owner,
        )
        effective_required_reviewers = policy.required_reviewers
        effective_self_approval = self_approval_allowed or policy.self_approval_allowed
        effective_step_up = requires_step_up or policy.requires_step_up
        should_auto_approve = policy.auto_approve if auto_approve is None else auto_approve
        if should_auto_approve:
            effective_self_approval = True

        # 解析审批人。个人所有者或显式允许自确认时仅绑定请求者本人。
        reviewer_ids = (
            [requester_id]
            if effective_self_approval
            else self.resolver.resolve_reviewer_ids(requester_id)
        )
        if not reviewer_ids:
            raise ValueError("没有可用的审批人，请联系管理员配置 approval.review 权限")

        if effective_step_up and not effective_self_approval:
            raise ValueError("二次验证审批必须显式允许请求者自确认")
        if len(reviewer_ids) < effective_required_reviewers:
            raise ValueError("可用审批人数不足，请先配置足够的 approval.review 审批人")

        now = timezone_now()

        context_payload = _build_pending_context(pending_context, shell)
        context_json = json.dumps(context_payload, ensure_ascii=False)
        categories_str = json.dumps(ai_risk_categories or [], ensure_ascii=False)

        auto_note = "个人所有者模式免审批直接执行"
        request = ApprovalRequest.objects.create(
            subject_type=subject_type,
            subject_id=subject_id,
            requester_id=requester_id,
            status=ApprovalStatus.APPROVED if should_auto_approve else ApprovalStatus.PENDING,
            reason=reason,
            danger_level=danger_level,
            required_reviewers=effective_required_reviewers,
            self_approval_allowed=effective_self_approval,
            requires_step_up=effective_step_up,
            detection_source=detection_source,
            ai_risk_score=ai_risk_score,
            ai_explanation=ai_explanation,
            ai_risk_categories=categories_str,
            resolved_at=now if should_auto_approve else None,
            resolved_by_id=requester_id if should_auto_approve else None,
            resolution_note=auto_note if should_auto_approve else "",
            pending_context=context_json,
            execution_task_uuid=execution_task_uuid,
            resumed_at=now if (should_auto_approve and mark_resumed_on_auto_approve) else None,
        )

        for rid in reviewer_ids:
            ApprovalReviewer.objects.create(
                request=request,
                reviewer_id=rid,
                approved=True if should_auto_approve else None,
                note=auto_note if should_auto_approve else "",
                resolved_at=now if should_auto_approve else None,
            )

        Log.info(
            f"审批请求已创建: {request.uuid} "
            f"请求者={requester_id} 危险等级={DangerLevel.name(danger_level)} "
            f"审批人数={len(reviewer_ids)} 需要={effective_required_reviewers}"
            f"{' 自动通过=True' if should_auto_approve else ''}"
        )
        _write_approval_audit(
            "approval.request.create",
            actor=requester_id,
            request=request,
            payload={
                "subject_type": subject_type,
                "subject_id": subject_id,
                "danger_level": danger_level,
                "detection_source": detection_source,
                "required_reviewers": effective_required_reviewers,
                "has_command": bool(shell),
                "auto_approved": should_auto_approve,
            },
            content_params={
                "request_uuid": str(request.uuid),
                "subject_type": subject_type,
                "danger_level": DangerLevel.name(danger_level),
            },
        )
        if should_auto_approve:
            _write_approval_audit(
                "approval.request.approve",
                actor=requester_id,
                request=request,
                payload={
                    "request_uuid": str(request.uuid),
                    "subject_type": subject_type,
                    "subject_id": subject_id,
                    "approval_count": 1,
                    "required_reviewers": effective_required_reviewers,
                    "auto_approved": True,
                },
                content_params={
                    "request_uuid": str(request.uuid),
                    "approval_count": 1,
                    "required_reviewers": effective_required_reviewers,
                },
            )

        return self._request_to_dict(request)

    @transaction.atomic
    def approve(
        self,
        request_uuid: str,
        reviewer_id: int,
        note: str = "",
        step_up_verified: bool = False,
    ) -> dict:
        """审批通过。

        使用 select_for_update 防止并发审批冲突。
        幂等：已处理的审批人再次操作返回当前状态。
        """
        request = self._get_request_for_update(request_uuid)
        if not request:
            raise ValueError(f"审批请求不存在: {request_uuid}")

        if request.status != ApprovalStatus.PENDING:
            return {"status": request.status, "msg": f"请求已处于 {request.status} 状态"}

        solo_self = _can_solo_owner_act_on_own_request(request, reviewer_id)
        # 检查是否是请求者本人（非个人所有者模式下禁止自审批）
        if request.requester_id == reviewer_id and not request.self_approval_allowed and not solo_self:
            raise PermissionError("审批人不能是请求者本人")
        if request.requires_step_up and not step_up_verified:
            raise PermissionError("该审批需要完成二次验证")

        if not _record_reviewer_decision(
            request,
            reviewer_id,
            approved=True,
            note=note,
            solo_self=solo_self,
        ):
            return {"status": request.status, "msg": "您已处理过此审批"}

        approval_count = ApprovalReviewer.objects.filter(request=request, approved=True).count()
        required = request.required_reviewers

        if approval_count >= required:
            request.status = ApprovalStatus.APPROVED
            request.resolved_at = timezone_now()
            request.resolved_by_id = reviewer_id
            request.resolution_note = note
            request.save(update_fields=["status", "resolved_at", "resolved_by_id", "resolution_note"])
            Log.info(f"审批请求已批准: {request_uuid} 审批人={reviewer_id}")
            _write_approval_audit(
                "approval.request.approve",
                actor=reviewer_id,
                request=request,
                payload={
                    "request_uuid": str(request.uuid),
                    "subject_type": request.subject_type,
                    "subject_id": request.subject_id,
                    "approval_count": approval_count,
                    "required_reviewers": required,
                },
                content_params={
                    "request_uuid": str(request.uuid),
                    "approval_count": approval_count,
                    "required_reviewers": required,
                },
            )

            request_uuid_str = str(request.uuid)

            def _resume_after_commit():
                try:
                    from src.apps.core.approval.hooks import on_approval_granted
                    on_approval_granted({"request_uuid": request_uuid_str})
                except Exception as e:
                    Log.warning(f"触发审批通过 hook 失败: {e}")

            transaction.on_commit(_resume_after_commit)

            return {
                "status": ApprovalStatus.APPROVED,
                "msg": "审批已通过",
                "approval_count": approval_count,
                "required": required,
            }

        Log.info(f"审批已记录: {request_uuid} 审批人={reviewer_id} 进度={approval_count}/{required}")
        return {
            "status": ApprovalStatus.PENDING,
            "msg": f"审批已记录，等待其他审批人 ({approval_count}/{required})",
            "approval_count": approval_count,
            "required": required,
        }

    @transaction.atomic
    def reject(self, request_uuid: str, reviewer_id: int, note: str = "") -> dict:
        """审批拒绝。

        一个审批人拒绝即终止请求。
        """
        request = self._get_request_for_update(request_uuid)
        if not request:
            raise ValueError(f"审批请求不存在: {request_uuid}")

        if request.status != ApprovalStatus.PENDING:
            return {"status": request.status, "msg": f"请求已处于 {request.status} 状态"}

        solo_self = _can_solo_owner_act_on_own_request(request, reviewer_id)
        if request.requester_id == reviewer_id and not request.self_approval_allowed and not solo_self:
            raise PermissionError("审批人不能是请求者本人")

        if not _record_reviewer_decision(
            request,
            reviewer_id,
            approved=False,
            note=note,
            solo_self=solo_self,
        ):
            return {"status": request.status, "msg": "您已处理过此审批"}

        request.status = ApprovalStatus.REJECTED
        request.resolved_at = timezone_now()
        request.resolved_by_id = reviewer_id
        request.resolution_note = note
        request.save(update_fields=["status", "resolved_at", "resolved_by_id", "resolution_note"])

        Log.info(f"审批请求已拒绝: {request_uuid} 审批人={reviewer_id}")
        _write_approval_audit(
            "approval.request.reject",
            actor=reviewer_id,
            request=request,
            payload={
                "request_uuid": str(request.uuid),
                "subject_type": request.subject_type,
                "subject_id": request.subject_id,
            },
            content_params={"request_uuid": request_uuid},
        )

        # 审批终止后收敛依赖它的业务对象（维护窗口/预览/任务离开等待审批），
        # 与 approve 的 on_commit 恢复链对称：提交后再执行，避免同事务交叉。
        request_uuid_str = str(request.uuid)

        def _deny_after_commit():
            try:
                from src.apps.core.approval.hooks import on_approval_denied
                on_approval_denied({"request_uuid": request_uuid_str, "reason": "rejected"})
            except Exception as e:
                Log.warning(f"触发审批拒绝收敛 hook 失败: {e}")

        transaction.on_commit(_deny_after_commit)
        return {"status": ApprovalStatus.REJECTED, "msg": "审批已拒绝"}

    def get_pending_requests(self, reviewer_id: int | None = None) -> list[dict]:
        """获取待处理的审批请求。"""
        if reviewer_id is not None:
            qs = ApprovalRequest.objects.filter(status=ApprovalStatus.PENDING)
            reviewer_filter = Q(reviewers__reviewer_id=reviewer_id, reviewers__approved__isnull=True)
            if get_approval_operating_mode() == "solo_owner":
                reviewer_filter |= Q(requester_id=reviewer_id)
            qs = qs.filter(reviewer_filter).distinct().order_by("-created_at")
        else:
            qs = ApprovalRequest.objects.filter(status=ApprovalStatus.PENDING).order_by("-created_at")
        return [self._request_to_dict(r) for r in qs]

    def get_request_detail(self, request_uuid: str) -> dict | None:
        """获取审批请求详情（含审批人信息）。"""
        try:
            request = ApprovalRequest.objects.prefetch_related("reviewers").get(uuid=request_uuid)
        except ApprovalRequest.DoesNotExist:
            return None
        return self._request_to_dict(request)

    def get_request_detail_for_reviewer(self, request_uuid: str, reviewer_id: int) -> dict | None:
        reviewer_filter = Q(reviewers__reviewer_id=reviewer_id)
        if get_approval_operating_mode() == "solo_owner":
            reviewer_filter |= Q(requester_id=reviewer_id)
        request = (
            ApprovalRequest.objects.prefetch_related("reviewers")
            .filter(uuid=request_uuid)
            .filter(reviewer_filter)
            .distinct()
            .first()
        )
        if request is None:
            return None
        return self._request_to_dict(request)

    def _get_request_for_update(self, request_uuid: str) -> ApprovalRequest | None:
        """使用行锁获取审批请求。"""
        qs = ApprovalRequest.objects.select_for_update().filter(uuid=request_uuid)
        return qs.first()

    def _request_to_dict(self, request: ApprovalRequest) -> dict:
        """将 ORM 模型转换为字典（保持与原插件接口兼容）。"""
        operating_mode = get_approval_operating_mode()
        data = {
            "uuid": str(request.uuid),
            "subject_type": request.subject_type,
            "subject_id": request.subject_id,
            "requester_id": request.requester_id,
            "status": request.status,
            "reason": request.reason,
            "danger_level": request.danger_level,
            "danger_level_name": DangerLevel.name(request.danger_level),
            "required_reviewers": request.required_reviewers,
            "self_approval_allowed": request.self_approval_allowed,
            "requires_step_up": request.requires_step_up,
            "operating_mode": operating_mode,
            "step_up_allows_unbound": operating_mode == "solo_owner",
            "ai_risk_score": request.ai_risk_score,
            "ai_explanation": request.ai_explanation,
            "ai_risk_categories": _safe_json_list(request.ai_risk_categories),
            "detection_source": request.detection_source,
            "created_at": datetime_to_iso8601(request.created_at),
            "resolved_at": _str_or_none(request.resolved_at),
            "resolved_by_id": request.resolved_by_id,
            "resolution_note": request.resolution_note,
            "pending_context": request.pending_context,
            "execution_task_uuid": request.execution_task_uuid,
            "resumed_at": _str_or_none(request.resumed_at),
        }
        if "reviewers" in getattr(request, "_prefetched_objects_cache", {}):
            data["reviewers"] = [
                {
                    "reviewer_id": rv.reviewer_id,
                    "approved": rv.approved,
                    "note": rv.note,
                    "resolved_at": _str_or_none(rv.resolved_at),
                }
                for rv in request.reviewers.all()
            ]
        else:
            data["reviewers"] = []
        return data


def _can_solo_owner_act_on_own_request(request: ApprovalRequest, reviewer_id: int) -> bool:
    """个人所有者模式下，请求者本人可查看并确认自己的存量待审单。"""
    return request.requester_id == reviewer_id and get_approval_operating_mode() == "solo_owner"


def _record_reviewer_decision(
    request: ApprovalRequest,
    reviewer_id: int,
    *,
    approved: bool,
    note: str,
    solo_self: bool,
) -> bool:
    """写入单个审批人的同意/拒绝结果；已处理返回 False，未指派抛 PermissionError。"""
    existing = ApprovalReviewer.objects.filter(request=request, reviewer_id=reviewer_id).first()
    now = timezone_now()
    if existing is not None:
        if existing.approved is not None:
            return False
        existing.approved = approved
        existing.note = note
        existing.resolved_at = now
        existing.save(update_fields=["approved", "note", "resolved_at"])
        return True
    if solo_self:
        ApprovalReviewer.objects.create(
            request=request,
            reviewer_id=reviewer_id,
            approved=approved,
            note=note,
            resolved_at=now,
        )
        return True
    raise PermissionError("当前用户不是该审批请求的审批人")


def timezone_now() -> datetime:
    from django.utils import timezone
    return timezone.now()


def _build_pending_context(pending_context: dict | None, shell: str) -> dict:
    if isinstance(pending_context, dict):
        context = dict(pending_context)
    elif pending_context is None:
        context = {}
    else:
        context = {"value": pending_context}

    command = _command_metadata(shell)
    if command:
        context.setdefault("approval_command", command)
    return context


def _command_metadata(shell: str) -> dict:
    command = str(shell or "")
    if not command:
        return {}
    try:
        from src.apps.audit.services.redactor import redact
        preview = redact(command)
    except Exception:
        preview = command
    preview = preview.strip()
    if len(preview) > 500:
        preview = f"{preview[:497]}..."
    return {
        "sha256": hashlib.sha256(command.encode("utf-8")).hexdigest(),
        "preview": preview,
        "length": len(command),
    }


def _write_approval_audit(
    action_id: str,
    *,
    actor: int | None,
    request: ApprovalRequest | None,
    payload: dict,
    content_params: dict,
    target_type: str = "approval_request",
    target_id: str = "",
) -> None:
    try:
        from src.apps.core.audit.publisher import AuditPublisher
        AuditPublisher.write(
            action_id=action_id,
            actor=actor,
            payload=payload,
            content_params=content_params,
            target_type=target_type,
            target_id=target_id or (str(request.uuid) if request is not None else ""),
        )
    except Exception as exc:
        # 审计缺失属于数据完整性风险且无重试路径，必须默认可见
        Log.error(f"写入审批审计失败 action={action_id}: {exc}")


def _safe_json_list(value) -> list:
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, list) else []
        except json.JSONDecodeError:
            return []
    return []


def _str_or_none(value) -> str | None:
    if value is None:
        return None
    return datetime_to_iso8601(value)
