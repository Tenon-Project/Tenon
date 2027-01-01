import uuid
from django.db import transaction

from src.apps.core.business_logs.contracts import LogEventV1, LogScope, LogQueryFilter
from src.apps.core.business_logs.service import BusinessLogService
from src.apps.core.business_logs.cursor import CursorInvalidError

from rest_framework import serializers

from src.apps.audit.api import auditAndLogger as logs
from src.apps.audit.models import Audit, Access_Log, FileChange_Log, System_Log, User_Session_Log, Node_Session_Log

SOURCES = {
    "operation": (Audit, logs._serialize_audit, ("user", "extension"), "operation"),
    "access": (Access_Log, logs._serialize_access, ("user",), "access"),
    "file": (FileChange_Log, logs._serialize_file_change, ("user",), "file"),
    "system": (System_Log, logs._serialize_system, (), "system"),
    "user": (User_Session_Log, logs._serialize_user_session, ("user",), "session"),
    "node": (Node_Session_Log, logs._serialize_node_session, ("node",), "session"),
}
LEVELS = {1: "info", 2: "warning", 3: "error"}
SALT = "audit.events.page"


class EventQuery(serializers.Serializer):
    """统一审计事件流的查询参数序列化器。"""

    pageSize = serializers.IntegerField(min_value=1, max_value=100, default=20)
    cursor = serializers.CharField(required=False, max_length=512)
    search = serializers.CharField(required=False, max_length=256)
    category = serializers.CharField(required=False, max_length=512)
    moduleId = serializers.CharField(required=False, max_length=2048)
    actionId = serializers.CharField(required=False, max_length=2048)
    severity = serializers.CharField(required=False, max_length=128)
    outcome = serializers.CharField(required=False, max_length=128)
    start = serializers.DateTimeField(required=False)
    end = serializers.DateTimeField(required=False)

    def validate(self, attrs):
        """拒绝序列化器未声明的未知查询参数。

        Args:
            attrs: DRF 校验后的字段字典。

        Returns:
            校验通过后的 ``attrs`` 字典。

        Raises:
            serializers.ValidationError: 存在未声明的查询参数键时抛出。
        """
        if set(self.initial_data) - self.fields.keys():
            raise serializers.ValidationError("未知查询参数")
        return attrs


def _render(source, obj, locale):
    """将历史审计模型实例转换为统一事件结构。

    Args:
        source: ``SOURCES`` 中定义的源表键名。
        obj: 从对应审计表加载的模型实例。
        locale: 目标响应语言标识。

    Returns:
        规范化后的审计事件字典。
    """
    _, serialize, _, category = SOURCES[source]
    row = serialize(obj, locale)
    actor = row.get("userId") or row.get("nodeUuid")
    kind = "node" if row.get("nodeUuid") else "user" if actor else "system"
    return {
        "eventId": f"{source}-{obj.pk}", "storageTier": "event", "isLegacy": True,
        "recordedAt": obj.time, "occurredAt": obj.time, "category": row.get("category") or category,
        "moduleId": row.get("moduleId") or source, "actionId": row.get("actionId") or "",
        "moduleLabel": row.get("module") or row.get("moduleId") or "",
        "actionLabel": row.get("actionText") or row.get("action") or row.get("actionId") or "",
        "message": row.get("content") or row.get("path") or row.get("nodeName") or "",
        "severity": row.get("severity") or LEVELS.get(row.get("level"), "info"),
        "outcome": "unknown", "actorKind": kind, "actorId": str(actor or ""),
        "actor": {"kind": kind, "id": str(actor or "")},
        "trace": {"traceId": "", "requestId": obj.request_id},
        "targetType": row.get("targetType", ""), "targetId": row.get("targetId", ""),
        "payload": row.get("payload", {}),
    }


def detail(event_id, locale):
    """根据复合事件 ID 查询并渲染单条统一审计事件。

    兼容 ``"<source>-<legacy_pk>"`` 与新业务日志 ``"<source>-<uuid>"`` 两种格式。
    """
    import uuid as _uuid

    source, _, key = str(event_id).partition("-")
    if source not in SOURCES or not key:
        return None
    if key.isascii() and key.isdigit() and len(key) <= 10:
        key = str(_legacy_id(source, int(key)))
    try:
        normalized_uuid = str(uuid.UUID(key))
    except ValueError:
        return None
    kind = KINDS[source]
    scope = LogScope(owner="audit", scope_id="global", kinds=(kind,), is_system=True)
    page_res = BusinessLogService().query(
        scope,
        LogQueryFilter(kinds=(kind,), event_id=normalized_uuid, direction="older", include_body=True),
        limit=1,
    )
    ev = next((item for item in page_res.items if item.event_id == normalized_uuid), None)
    if ev is None:
        return None
    return _render_event(source, ev)


def _render_event(source, ev):
    attrs = dict(ev.attrs or {})
    if "projection" in attrs:
        return {**attrs["projection"], "eventId": f"{source}-{ev.event_id}",
                "message": ev.body.decode("utf-8", errors="replace"),
                "recordedAt": ev.accepted_at, "occurredAt": ev.occurred_at}
    return {
        "eventId": f"{source}-{ev.event_id}",
        "storageTier": "event",
        "isLegacy": False,
        "recordedAt": ev.accepted_at,
        "occurredAt": ev.occurred_at,
        "category": SOURCES[source][3],
        "moduleId": attrs.get("module_id") or source,
        "actionId": attrs.get("action_id") or "",
        "moduleLabel": attrs.get("module_label") or attrs.get("module_id") or source,
        "actionLabel": attrs.get("action_label") or attrs.get("action_id") or "",
        "message": attrs.get("message") or ev.body.decode("utf-8", errors="replace"),
        "severity": attrs.get("severity") or "info",
        "outcome": attrs.get("outcome") or "unknown",
        "actorKind": attrs.get("actor_kind") or ("user" if ev.actor_ref else "system"),
        "actorId": str(ev.actor_ref or ""),
        "actor": {"kind": attrs.get("actor_kind") or "user", "id": str(ev.actor_ref or "")},
        "trace": {"traceId": attrs.get("trace_id", ""), "requestId": attrs.get("request_id", "")},
        "targetType": ev.resource_type,
        "targetId": ev.resource_id,
        "payload": attrs,
    }


KINDS = {"operation": "operation", "access": "access", "file": "file_change",
         "system": "system", "user": "user_session", "node": "node_session"}
SOURCES_BY_KIND = {kind: source for source, kind in KINDS.items()}


def _legacy_id(source, pk):
    tag = "legacy_audit" if source == "operation" else "legacy_" + source
    return uuid.uuid5(uuid.NAMESPACE_URL, f"tenon:{tag}:{pk}")


def audit_event(source, obj, *, legacy=False):
    from django.core.serializers.json import DjangoJSONEncoder
    import json
    projection = _render(source, obj, "zh")
    body = projection.pop("message")
    for name in ("recordedAt", "occurredAt", "eventId"):
        projection.pop(name, None)
    projection["isLegacy"] = legacy
    eid = obj.delivery_id if source == "operation" and obj.delivery_id else _legacy_id(source, obj.pk)
    return LogEventV1(
        event_id=str(eid), owner="audit", scope_id="global", kind=KINDS[source],
        occurred_at=obj.time, accepted_at=obj.time,
        resource_type=projection["targetType"] or source,
        resource_id=str(projection["targetId"] or obj.pk),
        actor_ref=projection["actorId"] or None, body=str(body).encode(),
        attrs={"projection": json.loads(json.dumps(projection, cls=DjangoJSONEncoder))},
    )


def stage_audits(source, objects):
    if not objects:
        return
    from src.apps.core.business_logs.models import LogRouting
    from src.apps.core.business_logs.staging import stage_events_atomic
    epoch = LogRouting.objects.filter(pk=1).values_list("epoch", flat=True).first() or 1
    results = stage_events_atomic([audit_event(source, obj) for obj in objects],
                                  target_epoch=epoch, reason="audit")
    if any(result.status != "staged" for result in results):
        raise ValueError("审计投递身份冲突")


@transaction.atomic
def create_audit_row(source, **fields):
    instance = SOURCES[source][0].objects.create(**fields)
    stage_audits(source, [instance])
    return instance


def page(query, locale):
    size = query["pageSize"]
    cursor = query.get("cursor")
    scope = LogScope("audit", "global", kinds=tuple(SOURCES_BY_KIND), is_system=True)
    filters = LogQueryFilter(time_from=query.get("start"), time_to=query.get("end"), direction="older")
    rows = []
    service = BusinessLogService()
    while len(rows) < size:
        try:
            result = service.query(scope, filters, cursor=cursor, limit=size - len(rows))
        except CursorInvalidError as exc:
            raise serializers.ValidationError("无效的分页游标") from exc
        for event in result.items:
            row = _render_event(SOURCES_BY_KIND[event.kind], event)
            if any(str(row[field]) not in query[field].split(",") for field in
                   ("category", "moduleId", "actionId", "severity", "outcome") if field in query):
                continue
            needle = query.get("search", "").casefold()
            if needle and not any(needle in str(value).casefold() for value in (
                row["message"], row["moduleLabel"], row["actionLabel"], row["actorId"], row["trace"]["requestId"]
            )):
                continue
            rows.append(row)
        if not result.next_cursor or cursor == result.next_cursor:
            cursor = None
            break
        cursor = result.next_cursor
    return {"list": rows, "nextCursor": cursor, "hasMore": bool(cursor)}
