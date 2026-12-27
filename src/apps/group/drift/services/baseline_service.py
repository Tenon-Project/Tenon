"""基线服务 — 基线采集与管理。"""
from __future__ import annotations

from django.db import transaction
from django.utils import timezone

from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.group.drift.models import BaselineRequest, DriftBaseline, DriftProbe
from src.apps.group.drift.permissions import DRIFT_PROBE_NODE_PERMISSION
from src.apps.node_manager.models import Node
from src.apps.node_manager.rpc import default_diagnostics_rpc
from src.apps.user_manager.models import User
from src.apps.workers.task_queue import TaskQueue
from src.util.logger import Log


class BaselineService:
    """基线管理服务。"""

    @staticmethod
    @transaction.atomic
    def set_baseline_from_node(*, probe: DriftProbe, node: Node, actor: User) -> BaselineRequest:
        """创建基线采集请求并入队。

        Args:
            probe: 目标探针
            node: 参考节点
            actor: 操作者

        Returns:
            创建的 BaselineRequest

        Raises:
            PermissionError: 操作者无该集群的漂移写权限或无目标节点的采集执行权限
        """
        from src.apps.core.authz.resource import default_resource_authz_service

        # 基线采集会向节点下发命令：必须校验集群写权限与目标节点的采集执行权限，
        # 不得仅凭已登录身份向任意节点发起采集。
        if not default_resource_authz_service.can_group(actor, probe.profile.group_id, "drift.write"):
            raise PermissionError("无权为该集群采集基线")
        if not default_resource_authz_service.can_node(actor, node.uuid, DRIFT_PROBE_NODE_PERMISSION):
            raise PermissionError("无权在该节点执行基线采集（需要节点诊断执行权限）")

        request = BaselineRequest.objects.create(
            probe=probe,
            node=node,
            requester=actor,
            status=BaselineRequest.Status.PENDING,
        )

        # 入队任务，由后台任务进程下发采集命令
        TaskQueue.enqueue(
            queue="drift",
            task_type="drift:dispatch_baseline",
            payload={"request_uuid": str(request.uuid)},
        )

        Log.info(f"[BaselineService] 基线采集请求 {request.uuid} 已创建并入队")
        return request

    @staticmethod
    def dispatch_baseline_request(request_uuid: str) -> None:
        """后台任务方法：向节点发送探针采集命令。

        Args:
            request_uuid: 基线请求 UUID
        """
        try:
            req = BaselineRequest.objects.select_related("probe", "node", "probe__profile").get(
                uuid=request_uuid
            )
        except BaselineRequest.DoesNotExist:
            Log.error(f"[BaselineService] 基线请求 {request_uuid} 不存在")
            return

        if req.status != BaselineRequest.Status.PENDING:
            Log.warning(f"[BaselineService] 基线请求 {request_uuid} 状态非 pending: {req.status}")
            return

        # 入队到真正下发之间权限可能已被收回：下发前重新复核集群与节点权限
        from src.apps.core.authz.resource import default_resource_authz_service

        requester = req.requester
        authorization_error = ""
        if requester is None:
            authorization_error = "基线请求发起者已不存在"
        elif not default_resource_authz_service.can_group(
            requester, req.probe.profile.group_id, "drift.write"
        ):
            authorization_error = "发起者已无该集群的漂移检测权限"
        elif not default_resource_authz_service.can_node(
            requester, req.node.uuid, DRIFT_PROBE_NODE_PERMISSION
        ):
            authorization_error = "发起者已无该节点的采集执行权限"

        if authorization_error:
            req.status = BaselineRequest.Status.FAILED
            req.save(update_fields=["status"])
            Log.warning(f"[BaselineService] 基线请求 {request_uuid} 下发前授权复核未通过: {authorization_error}")
            return

        probe_config = _build_probe_payload(req.probe)
        try:
            resp = default_diagnostics_rpc.collect_drift_probe(
                str(req.node.uuid),
                run_uuid=str(req.uuid),
                request_id=str(req.uuid),
                probes=[probe_config],
                actor_user_id=req.requested_by_id,
            )
            req.status = BaselineRequest.Status.DISPATCHED
            req.save(update_fields=["status"])
            Log.info(f"[BaselineService] 基线请求 {request_uuid} 已下发到节点 {req.node.uuid}")
            results = resp.get("results") or []
            if results:
                first = results[0] if isinstance(results[0], dict) else {}
                value = str(first.get("actual_value", first.get("value", "")))
                BaselineService.process_baseline_result(
                    request_id=str(req.uuid),
                    node_uuid=str(req.node.uuid),
                    value=value,
                    verified_node=req.node,
                )
        except GatewayRpcError as e:
            req.status = BaselineRequest.Status.FAILED
            req.save(update_fields=["status"])
            Log.error(f"[BaselineService] 基线请求 {request_uuid} RPC 失败 code={e.code}: {e.message}")
        except Exception as e:
            req.status = BaselineRequest.Status.FAILED
            req.save(update_fields=["status"])
            Log.error(f"[BaselineService] 基线请求 {request_uuid} 下发失败: {e}")

    @staticmethod
    @transaction.atomic
    def process_baseline_result(
        *,
        request_id: str,
        node_uuid: str,
        value: str,
        verified_node: Node | None = None,
    ) -> DriftBaseline | None:
        """处理节点返回的基线采集结果。

        使用 select_for_update 保证并发安全。

        Args:
            request_id: 基线请求 UUID
            node_uuid: 返回结果的节点 UUID
            value: 采集到的值
            verified_node: 已验证的节点对象（可选，用于二次校验）

        Returns:
            创建或更新的 DriftBaseline，失败返回 None
        """
        try:
            req = BaselineRequest.objects.select_for_update().select_related(
                "probe", "node"
            ).get(uuid=request_id)
        except BaselineRequest.DoesNotExist:
            Log.error(f"[BaselineService] 基线请求 {request_id} 不存在")
            return None

        if str(req.node.uuid) != node_uuid:
            Log.error(f"[BaselineService] 节点不匹配: 期望 {req.node.uuid}, 收到 {node_uuid}")
            return None

        if verified_node is not None and str(verified_node.uuid) != node_uuid:
            Log.error(f"[BaselineService] verified_node 与 node_uuid 不匹配")
            return None

        if req.status == BaselineRequest.Status.COMPLETED:
            Log.warning(f"[BaselineService] 基线请求 {request_id} 已完成，忽略重复结果")
            try:
                return DriftBaseline.objects.get(probe=req.probe)
            except DriftBaseline.DoesNotExist:
                return None

        baseline, created = DriftBaseline.objects.update_or_create(
            probe=req.probe,
            defaults={
                "baseline_value": value,
                "reference_node": req.node,
            },
        )

        req.status = BaselineRequest.Status.COMPLETED
        req.completed_at = timezone.now()
        req.save(update_fields=["status", "completed_at"])

        Log.info(f"[BaselineService] 基线请求 {request_id} 完成: probe={req.probe_id}, created={created}")
        return baseline


def _build_probe_payload(probe: DriftProbe) -> dict:
    """构造下发到节点的探针配置载荷。

    Args:
        probe: 漂移探针对象

    Returns:
        下发给节点采集接口的探针配置字典
    """
    return {
        "probe_uuid": str(probe.uuid),
        "probe_type": probe.probe_type,
        "uuid": str(probe.uuid),
        "type": probe.probe_type,
        "config": probe.config,
    }
