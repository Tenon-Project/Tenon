from __future__ import annotations

import json
from uuid import UUID

from django.core.serializers.json import DjangoJSONEncoder

from src.apps.agent.tools.base import RiskLevel, ToolSpec
from src.apps.cluster_maintenance import operations
from src.apps.cluster_maintenance.serializers import ClusterMaintenanceCreateSerializer, ManualReleaseSerializer
from src.apps.node_manager.models import ClusterMaintenanceRun
from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceError, SUPPORTED_ACTIONS
from src.util.permissions import (
    PERM_EXECUTE_CLUSTER_MAINTENANCE, PERM_RELEASE_CLUSTER_MAINTENANCE, PERM_VIEW_CLUSTER_MAINTENANCE,
)

MODULE_ID = "host.maintenance"
DESCRIPTIONS = {
    "maintenance_list": "查询集群维护任务",
    "maintenance_detail": "查看维护任务详情",
    "maintenance_timeline": "查看维护事件时间线",
    "maintenance_submit": "提交集群维护任务",
    "maintenance_cancel": "取消集群维护任务",
    "maintenance_release": "手动放行维护批次",
}


def _list(args, user):
    items, cursor = operations.list_runs(user, cursor=args.get("cursor", 0), limit=args.get("limit", 20),
                                         status=args.get("status"))
    return {"items": items, "next_cursor": cursor}


def _detail(args, user):
    return operations.detail(user, UUID(args["run_id"]))


def _timeline(args, user):
    limit = args.get("limit", 50)
    events = operations.timeline(user, UUID(args["run_id"]), after_id=args.get("after_id", 0), limit=limit + 1)
    return {"items": events[:limit], "next_after_id": events[limit - 1]["audit_id"] if len(events) > limit else None}


def _submit(args, user):
    serializer = ClusterMaintenanceCreateSerializer(data=dict(args))
    serializer.is_valid(raise_exception=True)
    return operations.submit_run(user, serializer.validated_data)


def _cancel(args, user):
    return operations.cancel_run(user, UUID(args["run_id"]))


def _release(args, user):
    serializer = ManualReleaseSerializer(data={"reason": args["reason"]})
    serializer.is_valid(raise_exception=True)
    return operations.release_batch(user, UUID(args["run_id"]), UUID(args["batch_id"]), serializer.validated_data["reason"])


def _tool(name, action, properties, required=(), *, risk=RiskLevel.READ, permission=PERM_VIEW_CLUSTER_MAINTENANCE):
    def invoke(args, context):
        if context.scope_node_uuids is not None or context.scope_group_ids is not None:
            raise PermissionError("凭据范围不适用于集群维护")
        try:
            result = action(args, context.user)
        except ClusterMaintenanceError as error:
            if error.http_status == 403:
                raise PermissionError(error.message) from error
            raise ValueError(f"{error.code}: {error.message}") from error
        return json.loads(json.dumps(result, cls=DjangoJSONEncoder))

    return ToolSpec(
        name=name, description=DESCRIPTIONS[name], category="maintenance", required_permission=permission,
        risk_level=risk, plan_mode_allowed=risk == RiskLevel.READ, requires_approval=risk != RiskLevel.READ,
        requires_two_factor=risk == RiskLevel.SYSTEM, handler=invoke,
        parameters_schema={"type": "object", "additionalProperties": False, "properties": properties,
                           "required": list(required)},
    )


_UUID = {"type": "string", "format": "uuid"}
_RUN = {"run_id": _UUID}
_SIZE = {"type": "integer", "minimum": 1, "maximum": 100}
_CURSOR = {"type": "integer", "minimum": 0, "maximum": 2**31 - 1}
TOOLS = (
    _tool("maintenance_list", _list, {
        "cursor": _CURSOR, "limit": _SIZE, "status": {"type": "string", "enum": list(ClusterMaintenanceRun.Status.values)},
    }),
    _tool("maintenance_detail", _detail, _RUN, ["run_id"]),
    _tool("maintenance_timeline", _timeline, {**_RUN, "limit": _SIZE, "after_id": _CURSOR}, ["run_id"]),
    _tool("maintenance_submit", _submit, {
        "node_uuids": {"type": "array", "items": _UUID, "minItems": 1, "maxItems": 500, "uniqueItems": True},
        "action_type": {"type": "string", "enum": sorted(SUPPORTED_ACTIONS)},
        "action_snapshot": {"type": "object"},
        "batch_size": _SIZE, "batch_percentage": _SIZE, "max_concurrent": _SIZE, "max_unavailable": _SIZE,
        "canary": {"type": "boolean"}, "health_policy": {"type": "object"},
        "batch_interval_seconds": {"type": "integer", "minimum": 0, "maximum": 3600},
        "deadline_minutes": {"type": "integer", "minimum": 5, "maximum": 10080},
        "idempotency_key": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$"},
    }, ["node_uuids", "action_type", "action_snapshot", "batch_size", "max_unavailable", "deadline_minutes",
        "idempotency_key"], risk=RiskLevel.SYSTEM, permission=PERM_EXECUTE_CLUSTER_MAINTENANCE),
    _tool("maintenance_cancel", _cancel, _RUN, ["run_id"],
          risk=RiskLevel.DANGER, permission=PERM_EXECUTE_CLUSTER_MAINTENANCE),
    _tool("maintenance_release", _release, {
        **_RUN, "batch_id": _UUID, "reason": {"type": "string", "minLength": 1, "maxLength": 512},
    }, ["run_id", "batch_id", "reason"], risk=RiskLevel.SYSTEM, permission=PERM_RELEASE_CLUSTER_MAINTENANCE),
)
