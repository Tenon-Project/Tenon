from datetime import datetime

from django.core import signing
from django.db.models import Q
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

    def validate_cursor(self, value):
        """校验并解码签名后的分页游标字符串。

        Args:
            value: 查询字符串传入的签名游标令牌。

        Returns:
            三元组 ``(timestamp, source_name, primary_key)``。

        Raises:
            serializers.ValidationError: 游标签名或载荷无效时抛出。
        """
        try:
            stamp, source, pk = signing.loads(value, salt=SALT)
            return datetime.fromisoformat(stamp), source, pk
        except (signing.BadSignature, ValueError, TypeError) as exc:
            raise serializers.ValidationError("无效的分页游标") from exc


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

    Args:
        event_id: 形如 ``"<source>-<pk>"`` 的事件标识符。
        locale: 目标响应语言标识。

    Returns:
        规范化后的审计事件字典；ID 非法或记录不存在时返回 ``None``。
    """
    source, _, key = event_id.partition("-")
    if source not in SOURCES or not key.isascii() or not key.isdigit() or len(key) > 10:
        return None
    model, _, related, _ = SOURCES[source]
    obj = model.objects.select_related(*related).filter(pk=int(key)).first()
    return _render(source, obj, locale) if obj else None


def page(query, locale):
    """返回合并所有审计日志源后的游标分页结果。

    Args:
        query: 经 ``EventQuery`` 校验后的查询参数字典。
        locale: 目标响应语言标识。

    Returns:
        包含 ``list``、``nextCursor`` 和 ``hasMore`` 的字典。
    """
    size = query["pageSize"]
    rows = []
    for source, (model, _, related, category) in SOURCES.items():
        if "outcome" in query and "unknown" not in query["outcome"].split(","):
            break
        qs = model.objects.select_related(*related)
        if "cursor" in query:
            stamp, previous, pk = query["cursor"]
            bound = Q(time__lt=stamp)
            if source < previous:
                bound |= Q(time=stamp)
            elif source == previous:
                bound |= Q(time=stamp, pk__lt=pk)
            qs = qs.filter(bound)
        if "start" in query:
            qs = qs.filter(time__gte=query["start"])
        if "end" in query:
            qs = qs.filter(time__lte=query["end"])
        for name, field, default in (("category", "category", category), ("moduleId", "module_id", source),
                                     ("actionId", "action_id", ""), ("severity", "severity", "info")):
            if name not in query:
                continue
            values = query[name].split(",")
            if model is Audit:
                qs = qs.filter(**{field + "__in": values})
            elif model is System_Log and name == "severity":
                qs = qs.filter(level__in=[level for level, label in LEVELS.items() if label in values])
            elif default not in values:
                qs = qs.none()
        qs = logs._apply_search_filter(qs, model, query.get("search"))
        rows.extend((obj.time, source, obj.pk, obj) for obj in qs.order_by("-time", "-pk")[:size + 1])
    rows.sort(reverse=True)
    more = len(rows) > size
    cursor = None
    if more:
        stamp, source, pk, _ = rows[size - 1]
        cursor = signing.dumps((stamp.isoformat(), source, pk), salt=SALT)
    return {"list": [_render(source, obj, locale) for _, source, _, obj in rows[:size]],
            "nextCursor": cursor, "hasMore": more}
