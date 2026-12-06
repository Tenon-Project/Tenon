"""磁盘操作的审批衔接：破坏性操作必须经审批才能下发。

可逆操作直接下发；破坏性操作创建审批请求并把操作置为
``waiting_approval``。审批通过后由 ``on_approval_granted`` 恢复下发。
"""
from __future__ import annotations

import json
import uuid

from django.db import transaction
from django.utils import timezone

from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.node_manager.models import (
    Node,
    NodeStorageOperation,
)
from src.apps.node_manager.services.storage import (
    OPERATION_TIERS,
    STORAGE_ACTION,
    StorageError,
    StorageOperationRequest,
    build_preview,
    require_global_switch,
    require_switch,
)
from src.util.logger import Log


SUBJECT_TYPE = "node_storage_operation"
#: 以阵列（而非单盘设备）为目标的破坏性操作。它们的确认码来自阵列稳定标识，
#: 而不是"设备指纹后 6 位"。
_RAID_OPERATIONS = frozenset({"create_raid", "destroy_raid", "create_zpool", "destroy_zpool"})
#: 创建类阵列操作：影响面与审批链未完整交付前置为禁用。
_RAID_CREATE_OPERATIONS = frozenset({"create_raid", "create_zpool"})


def _stable_raid_target(spec: StorageOperationRequest, preview: dict[str, object]) -> str:
    """从预览里取出被圈定的阵列稳定标识。

    优先 ``unique_id``；只有唯一匹配且无稳定 ID 时退回名称。返回空串表示
    无法确定稳定目标（此时调用方不应把请求当作可派发）。
    """
    related = preview.get("existing_raids") or []
    if not isinstance(related, list) or len(related) != 1:
        return ""
    raid = related[0]
    if not isinstance(raid, dict):
        return ""
    unique_id = str(raid.get("unique_id") or "").strip()
    if unique_id:
        return unique_id
    return str(raid.get("name") or "").strip()


def _raid_confirmation_seed(spec: StorageOperationRequest) -> str:
    """阵列操作的确认码。

    阵列没有"设备指纹"这一层，确认码必须绑到一个稳定标识上：销毁用阵列名，
    创建用参与设备。

    **必须让用户能自己算出来**（前端要在输入框旁提示），所以不能用哈希。
    规则：取**阵列名**中所有 ASCII 字母数字、转大写、截断 6 位、右补 ``0``。
    ``md0`` → ``MD0000``、``md/data`` → ``MDDATA``、``ab`` → ``AB0000``。

    **不因名字里没有 ASCII 字符就回退到成员或指纹**：那样同一阵列的确认码
    会随成员顺序变化，审批人无法核对，且改名成员后旧确认码就失效。中文名
    统一得 ``000000``——值固定，前端可原样提示。
    """
    seed = "".join(ch for ch in str(spec.payload.get("name") or "") if ch.isascii() and ch.isalnum())
    if not seed:
        # 名字里没有任何 ASCII 字母数字：用固定值，前端可原样提示。
        return "000000"
    return seed.upper()[:6].ljust(6, "0")
# 二次验证证据的有效期：超过此时长的验证不再被视为"当前意图"。
STEP_UP_VALIDITY = timezone.timedelta(hours=1)


def _storage_guard_payload(item: NodeStorageOperation) -> dict[str, object]:
    """构造与存储操作绑定的 Guard payload。"""
    preview = item.preview if isinstance(item.preview, dict) else {}
    device = preview.get("device") if isinstance(preview.get("device"), dict) else {}
    return {
        "operation_id": str(item.operation_id),
        "node_uuid": str(item.node_id),
        "operation": item.operation,
        "tier": item.tier,
        "target_fingerprint": item.target_fingerprint,
        "execution_digest": item.step_up_request_digest,
        "device_model": str(device.get("model") or ""),
        "device_path": str(device.get("device_path") or ""),
        "data_at_risk_bytes": int(preview.get("data_at_risk_bytes") or 0),
    }


def ensure_operation_approval(*, node: Node, actor, request, spec: StorageOperationRequest):
    """创建操作并按需创建审批。

    门控顺序：全局开关 → 节点 safe_flag → 确认码 → 落库 → 审批。
    全部前置检查都在创建记录之前完成，避免 API 返回 202 而节点实际拒绝，
    也避免操作行白占单节点互斥锁。

    :return: ``(operation, approval_request_id)``；无审批时第二个元素为 None
    """
    tier = spec.tier
    destructive = tier == "c_destructive"
    # 创建类阵列操作**暂停开放**：影响面（参与设备、后端级别、成员盘占用）
     # 的预览与审批链尚未完整冻结，前端也还没有创建表单。开放 API 入口会让
     # 一次未经完整影响面确认的创建直接下发到节点。
    if spec.operation in _RAID_CREATE_OPERATIONS:
        raise StorageError(
            "OPERATION_DISABLED",
            "阵列创建功能尚未开放（影响面预览与审批链未完整交付），请使用节点命令行",
            403,
        )
    key = spec.idempotency_key
    require_global_switch(destructive=destructive)
    require_switch(node, destructive=destructive)
    existing = NodeStorageOperation.objects.filter(
        node=node, requested_by=actor, idempotency_key=key,
    ).first()
    if existing is not None:
        return existing, existing.approval_request_id
    preview = build_preview(node, spec)
    # 预览报告目标不可用时必须拒绝提交：`target_not_found` 是"解析不到"，
    # `target_ambiguous` 是同名命中多个阵列——两者都不能把空/歧义的影响面
    # 交给审批人，也不能让节点自行挑一个执行。
    blocking = str(preview.get("blocking_reason") or "")
    if blocking in {"target_not_found", "target_ambiguous"}:
        raise StorageError(
            "TARGET_NOT_FOUND" if blocking == "target_not_found" else "TARGET_AMBIGUOUS",
            "目标不在最新磁盘清单中（或名称对不上任何阵列），请先刷新清单后重试"
            if blocking == "target_not_found"
            else "目标名称匹配到多个阵列，请改用阵列的稳定标识后重试",
            409,
        )
    if destructive:
        # 顺序：先确认目标真实存在且确认码匹配，最后才要二次验证码。
        # 反过来会出现"填了错指纹却先被要验证码"，既浪费用户一次验证，
        # 也让错误原因指向错的地方。
        #
        # 阵列操作的目标是阵列名而不是单盘设备：它靠 ``pending_context`` 里
        # 的预览绑定了成员清单，不能被"必须在设备表里找到这个指纹"挡住。
        if spec.operation in _RAID_OPERATIONS:
            if spec.confirmation != _raid_confirmation_seed(spec):
                raise StorageError("CONFIRMATION_MISMATCH", "阵列确认码与目标不匹配")
            # 把审批时的**稳定目标**冻结进 payload：阵列名可以被改名，改名后
            # 同一个名字可能指向另一个池。派发前必须比对这个冻结值，不能按
            # 未绑定的名字执行。
            stable = _stable_raid_target(spec, preview)
            if stable:
                spec.payload["resolved_unique_id"] = stable
        elif not preview.get("device_found"):
            # 目标必须能在最新快照里解析出来：确认码只能绑到一个真实设备，
            # 否则用户可以先用任意指纹提交、审批通过后再由节点解析到别的盘。
            raise StorageError("TARGET_NOT_FOUND", "目标设备不在最新磁盘清单中，请先刷新", 409)
        elif spec.confirmation != spec.target_fingerprint[-6:]:
            raise StorageError("CONFIRMATION_MISMATCH", "设备指纹确认码不匹配")
        # 破坏性操作在**落库前**要求请求人做一次 strict 二次验证：指纹确认码只
        # 证明"看得见这块盘"，不能证明"是本人有意为之"。strict=True 表示未绑定
        # 二次验证方式的账户一律拒绝（与 API Key 创建等提权路径同口径）。
        _require_step_up(request)

    approval_request_id = None
    # 一次性确定最终 payload（含 confirmation），提交与复核都用同一份，
    # 避免摘要输入不同导致正常请求恒报 STEP_UP_MISMATCH。
    final_payload = (
        {**spec.payload, "confirmation": spec.confirmation}
        if destructive else dict(spec.payload)
    )
    step_up_digest = (
        _execution_digest(
            node_uuid=str(node.uuid),
            operation=spec.operation,
            tier=tier,
            target=spec.target_fingerprint,
            request_payload=final_payload,
        )
        if destructive else ""
    )
    with transaction.atomic():
        item = NodeStorageOperation.objects.create(
            node=node,
            requested_by=actor,
            idempotency_key=key,
            tier=tier,
            operation=spec.operation,
            target_fingerprint=spec.target_fingerprint,
            # confirmation 只属于破坏性操作：B 档的节点 payload 白名单里
            # 没有这个字段，无条件塞入会让真实的 mount/unmount 请求被整条拒绝。
            request_payload=final_payload,
            step_up_actor_id=actor.pk if destructive else None,
            step_up_verified_at=timezone.now() if destructive else None,
            step_up_request_digest=step_up_digest,
            preview=preview,
            risk_connection=destructive,
            status=(
                NodeStorageOperation.Status.WAITING_APPROVAL
                if destructive
                else NodeStorageOperation.Status.PENDING
            ),
            deadline_at=timezone.now() + timezone.timedelta(minutes=30),
        )
        if destructive:
            from src.apps.core.guard.contracts import (
                ActorKind,
                GuardActor,
                GuardIntent,
                Outcome,
                ScopeRef,
            )
            from src.apps.core.guard.services.entry import GuardEntry

            guard_result = GuardEntry().submit(
                GuardIntent(
                    kind_id="node.storage.operate",
                    payload=_storage_guard_payload(item),
                    scope=ScopeRef(kind="node", id=str(node.uuid)),
                ),
                GuardActor(kind=ActorKind.USER, user_id=actor.id),
                idempotency_key=f"node-storage:{item.operation_id}",
            )
            item.approval_request_id = uuid.UUID(guard_result.guard_id)
            if guard_result.outcome is Outcome.PASS:
                item.status = NodeStorageOperation.Status.PENDING
                item.save(update_fields=["approval_request_id", "status"])
                transaction.on_commit(
                    lambda oid=str(item.operation_id): dispatch_approved(oid)
                )
            else:
                item.save(update_fields=["approval_request_id"])
        else:
            transaction.on_commit(lambda oid=str(item.operation_id): dispatch_approved(oid))
    if destructive:
        approval_request_id = item.approval_request_id
    return item, approval_request_id


def _execution_digest(
    *, node_uuid: str, operation: str, tier: str, target: str, request_payload: dict,
) -> str:
    """规范化执行请求摘要。

    输入**只取落库的 request_payload**：提交时与复核时都用它，避免"提交基于
    原始 payload、复核基于合并了 confirmation 的 payload"导致摘要恒不相等。
    覆盖 node / operation / tier / target 与完整 payload，任何一项被改写都会
    让摘要变化。
    """
    import hashlib

    material = json.dumps(
        {
            "node": node_uuid,
            "operation": operation,
            "tier": tier,
            "target": target,
            "payload": request_payload,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _require_step_up(request) -> str:
    """要求破坏性操作的请求人完成 strict 二次验证。

    只接受请求上下文里的验证码（``code`` 字段）；没有请求上下文（内部调用/
    测试）时不放行，而是要求调用方显式提供——静默跳过会让这条门控形同虚设。
    """
    if request is None:
        raise StorageError(
            "STEP_UP_REQUIRED",
            "破坏性磁盘操作需要二次验证，请在请求中提交验证码",
            403,
        )
    code = ""
    try:
        validated = getattr(request, "validated_data", None) or {}
        if isinstance(validated, dict):
            code = str(validated.get("code") or "")
        if not code:
            code = str(getattr(request, "data", {}).get("code") or "") if hasattr(request, "data") else ""
    except (AttributeError, TypeError):
        code = ""
    if not code:
        raise StorageError(
            "STEP_UP_REQUIRED",
            "破坏性磁盘操作需要二次验证，请在请求中提交验证码",
            403,
        )
    from src.apps.auth.utils.otpUtils import verify_otp_for_request

    if not verify_otp_for_request(request, code, strict=True):
        raise StorageError("STEP_UP_FAILED", "二次验证未通过", 403)
    return code


def _require_approval_evidence(item: NodeStorageOperation) -> None:
    """下发前核验破坏性操作确实拿到了针对**同一目标**的已通过审批。

    指纹确认码只能证明"调用方看得见这块盘"，不能替代第三方批准。这里回查
    审批记录：必须已通过、且 requester 与操作提交人一致、且审批上下文里的
    目标指纹与当前操作完全一致——三者任一不符即拒绝下发。
    """
    if not item.approval_request_id:
        raise StorageError("APPROVAL_REQUIRED", "破坏性操作缺少审批记录", 409)
    from src.apps.core.guard.canonical import payload_hash
    from src.apps.core.guard.models import (
        GuardConfirmation,
        GuardDecisionLog,
        GuardRequest,
    )

    item_payload = _storage_guard_payload(item)
    guard_request = GuardRequest.objects.filter(id=item.approval_request_id).first()
    if guard_request is not None:
        if guard_request.status not in {"approved", "dispatched", "succeeded"}:
            raise StorageError("APPROVAL_REQUIRED", "审批尚未通过", 409)
        if item.requested_by_id and guard_request.requester_user_id != item.requested_by_id:
            raise StorageError("APPROVAL_MISMATCH", "审批的请求人与操作提交人不一致", 409)
        payload = guard_request.payload if isinstance(guard_request.payload, dict) else {}
        if (
            payload.get("operation_id") != str(item.operation_id)
            or payload.get("target_fingerprint") != item.target_fingerprint
            or payload.get("execution_digest") != item.step_up_request_digest
        ):
            raise StorageError("APPROVAL_MISMATCH", "审批对应的执行请求与本次操作不一致", 409)
        return
    confirmation = GuardConfirmation.objects.filter(id=item.approval_request_id).first()
    if confirmation is not None:
        if confirmation.status not in {"confirmed", "dispatched", "succeeded"}:
            raise StorageError("APPROVAL_REQUIRED", "审批尚未通过", 409)
        if item.requested_by_id and confirmation.actor_user_id != item.requested_by_id:
            raise StorageError("APPROVAL_MISMATCH", "审批的请求人与操作提交人不一致", 409)
        payload = confirmation.payload if isinstance(confirmation.payload, dict) else {}
        if (
            payload.get("operation_id") != str(item.operation_id)
            or payload.get("target_fingerprint") != item.target_fingerprint
            or payload.get("execution_digest") != item.step_up_request_digest
        ):
            raise StorageError("APPROVAL_MISMATCH", "审批对应的执行请求与本次操作不一致", 409)
        return
    decision = GuardDecisionLog.objects.filter(id=item.approval_request_id).first()
    if decision is not None:
        if decision.outcome != "pass" or decision.payload_hash != payload_hash(item_payload):
            raise StorageError("APPROVAL_MISMATCH", "审批对应的执行请求与本次操作不一致", 409)
        return
    raise StorageError("APPROVAL_REQUIRED", "审批记录不存在", 409)


def _require_step_up_evidence(item: NodeStorageOperation) -> None:
    """下发前复核二次验证证据：申请人、时间、请求摘要三重一致且未消费。"""
    if item.step_up_consumed_at is not None:
        raise StorageError("STEP_UP_CONSUMED", "该二次验证已被使用，请重新验证", 409)
    if not item.step_up_actor_id or item.step_up_verified_at is None:
        raise StorageError("STEP_UP_REQUIRED", "缺少二次验证证据", 403)
    if item.requested_by_id and item.step_up_actor_id != item.requested_by_id:
        raise StorageError("STEP_UP_MISMATCH", "二次验证的申请人与操作提交人不一致", 403)
    # 验证证据有有效期：审批可能等很久，两小时前（或更早）的验证不能继续代表
    # "此刻本人有意执行"。窗口与审批自身的过期语义保持一致。
    if timezone.now() - item.step_up_verified_at > STEP_UP_VALIDITY:
        raise StorageError("STEP_UP_EXPIRED", "二次验证已过期，请重新验证", 409)
    # 用落库的 request_payload 重算：与提交时是同一份数据、同一个函数。
    expected = _execution_digest(
        node_uuid=str(item.node_id),
        operation=item.operation,
        tier=item.tier,
        target=item.target_fingerprint,
        request_payload=dict(item.request_payload),
    )
    if expected != item.step_up_request_digest:
        raise StorageError("STEP_UP_MISMATCH", "二次验证对应的请求内容已变化", 409)


def dispatch_approved(operation_id: str) -> None:
    """把已批准的操作下发到节点。

    下发前**重新复核**全部门控：审批可能等待数小时，期间全局开关、节点
    safe_flag、目标设备或确认码都可能变化。审批是对"当时的请求"的授权，
    不是对"现在的环境"的授权。
    """
    with transaction.atomic():
        item = (
            NodeStorageOperation.objects.select_for_update()
            .select_related("node")
            .filter(operation_id=operation_id)
            .first()
        )
        if item is None:
            return
        if item.status not in (
            NodeStorageOperation.Status.PENDING,
            NodeStorageOperation.Status.WAITING_APPROVAL,
        ):
            return
        destructive = item.tier == "c_destructive"
        try:
            # 创建类操作在等待审批期间被停用：历史审批不得继续派发。
            if item.operation in _RAID_CREATE_OPERATIONS:
                raise StorageError(
                    "OPERATION_DISABLED",
                    "阵列创建功能已停用，审批作废",
                    409,
                )
            # 协议版本：审批可能等待很久，节点期间可能降级到不支持的版本。
            require_switch(item.node, destructive=destructive)
            from src.apps.node_manager.services.storage import (
                REQUIRED_PROTOCOL_VERSION,
            )

            # 必须用**存储能力的最低协议**判定，不能用"注册表里存在该版本"：
            # 注册表接受 1–28，但 26 及以下根本没有存储 action，派发出去只会
            # 让节点收到未知 action。审批可能在队列里停留很久，节点期间完全
            # 可能被降级或回滚到这个区间。
            node_protocol = int(item.node.protocol_version or 0)
            if node_protocol < REQUIRED_PROTOCOL_VERSION:
                raise StorageError(
                    "NODE_PROTOCOL_UNSUPPORTED",
                    f"节点协议版本 {node_protocol} 低于存储管理最低要求 "
                    f"{REQUIRED_PROTOCOL_VERSION}，审批作废",
                    409,
                )
            require_global_switch(destructive=destructive)
            if destructive:
                _require_approval_evidence(item)
                _require_step_up_evidence(item)
            if destructive:
                fingerprint = str(item.target_fingerprint or "")
                confirmation = str(item.request_payload.get("confirmation") or "")
                spec = StorageOperationRequest(
                    operation=item.operation,
                    target_fingerprint=fingerprint,
                    payload=dict(item.request_payload),
                    idempotency_key=item.idempotency_key,
                    confirmation=confirmation,
                )
                if item.operation in _RAID_OPERATIONS:
                    # 阵列目标靠阵列名/成员校验，不能要求它出现在设备表里。
                    if not confirmation or confirmation != _raid_confirmation_seed(spec):
                        raise StorageError("CONFIRMATION_MISMATCH", "确认码与目标阵列不匹配")
                    preview = build_preview(item.node, spec)
                    blocking = str(preview.get("blocking_reason") or "")
                    if blocking:
                        raise StorageError(
                            "TARGET_NOT_FOUND" if blocking == "target_not_found"
                            else "TARGET_AMBIGUOUS",
                            "目标阵列已不在当前磁盘清单中"
                            if blocking == "target_not_found"
                            else "目标阵列名称匹配到多个池，请改用稳定标识",
                            409,
                        )
                    # 审批时冻结的稳定目标必须与当前解析结果一致：阵列改名后
                    # 同名目标可能已换成另一个池，此时不能按名字继续执行。
                    frozen = str(item.request_payload.get("resolved_unique_id") or "")
                    current = _stable_raid_target(spec, preview)
                    if frozen and current != frozen:
                        raise StorageError(
                            "TARGET_CHANGED",
                            "审批时的目标阵列与当前清单不一致（可能已被改名或替换），请重新提交",
                            409,
                        )
                else:
                    if not fingerprint or confirmation != fingerprint[-6:]:
                        raise StorageError("CONFIRMATION_MISMATCH", "确认码与目标设备不匹配")
                    preview = build_preview(item.node, spec)
                    if not preview.get("device_found"):
                        raise StorageError("TARGET_NOT_FOUND", "目标设备已不在当前磁盘清单中", 409)
        except StorageError as exc:
            item.status = NodeStorageOperation.Status.FAILED
            item.error_code = exc.code
            item.error_message = f"审批后复核未通过：{exc.message}"[:1024]
            item.completed_at = timezone.now()
            item.save(update_fields=["status", "error_code", "error_message", "completed_at"])
            Log.warning(
                f"磁盘操作审批后复核未通过 operation_id={item.operation_id} code={exc.code}"
            )
            return
        item.status = NodeStorageOperation.Status.SENT
        item.sent_at = timezone.now()
        if destructive:
            # 一次性消费：同一次验证不允许派发第二次。
            item.step_up_consumed_at = timezone.now()
            item.save(update_fields=["status", "sent_at", "step_up_consumed_at"])
        else:
            item.save(update_fields=["status", "sent_at"])
        payload = {
            "request_id": str(item.operation_id),
            "operation": item.operation,
            "tier": item.tier,
            "payload": item.request_payload,
        }
    try:
        # 必须消费返回值：背压等情况下总线是**返回** status=failed 而不是抛错，
        # 只 catch 异常会让操作停在 sent 直到超时。
        from src.apps.node_manager.services.storage import _check_dispatch_result

        _check_dispatch_result(default_node_command_bus.send_channel_message_sync(
            NodeChannelMessage(
                node_uuid=str(item.node_id),
                event_type="send.message",
                action=STORAGE_ACTION,
                payload=payload,
                payload_key="inline",
                request_id=str(item.operation_id),
            )
        ))
    except Exception as exc:  # noqa: BLE001 - 下发失败必须落终态
        Log.error(f"磁盘操作下发失败 operation_id={item.operation_id}: {exc}")
        NodeStorageOperation.objects.filter(
            operation_id=item.operation_id,
            status=NodeStorageOperation.Status.SENT,
        ).update(
            status=NodeStorageOperation.Status.FAILED,
            error_code="DISPATCH_FAILED",
            error_message="节点控制消息下发失败",
            completed_at=timezone.now(),
        )


def on_approval_granted(request_uuid: str) -> bool:
    """审批通过回调：恢复等待审批的磁盘操作。"""
    item = NodeStorageOperation.objects.filter(
        approval_request_id=request_uuid,
        status=NodeStorageOperation.Status.WAITING_APPROVAL,
    ).first()
    if item is None:
        return False
    dispatch_approved(str(item.operation_id))
    return True


def on_approval_denied(request_uuid: str) -> bool:
    """审批拒绝回调：把操作置为失败，避免长期占用单节点互斥。"""
    with transaction.atomic():
        item = NodeStorageOperation.objects.select_for_update().filter(
            approval_request_id=request_uuid,
            status=NodeStorageOperation.Status.WAITING_APPROVAL,
        ).first()
        if item is None:
            return False
        item.status = NodeStorageOperation.Status.FAILED
        item.error_code = "APPROVAL_DENIED"
        item.error_message = "审批被拒绝"
        item.completed_at = timezone.now()
        item.save(update_fields=["status", "error_code", "error_message", "completed_at"])
    return True


def operation_tier_or_fail(operation: str) -> str:
    """读取操作 tier，未登记即拒绝。"""
    tier = OPERATION_TIERS.get(operation)
    if tier is None:
        raise StorageError("INVALID_OPERATION", f"不支持的操作: {operation}")
    return tier


def subject_uuid(operation_id: str) -> uuid.UUID:
    """把操作 ID 规范化为 UUID。"""
    return uuid.UUID(str(operation_id))
