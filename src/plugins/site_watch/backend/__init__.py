"""站点观测插件后端。

职责边界：

- 站点/端点/告警规则的持久化走插件私有数据仓储（``ctx.data``）；
- 连通性探测委托宿主 ``ctx.probe``（插件沙箱没有 socket/subprocess）；
- 探测耗时指标写入本插件声明的 telemetry 流；
- 状态变更通过插件实时流推送浏览器；
- 故障、恢复与证书到期通知经宿主消息中心投递；
- 周期任务由 manifest ``scheduler_jobs`` 驱动，只入队不内联执行。
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from src.plugin_sdk import (
    CreateRecord,
    DataFilter,
    DataQuery,
    DataSort,
    Plugin,
    RecordKey,
    UpdateRecord,
)
from src.plugin_sdk.logger import Log
from src.plugin_sdk.messages import (
    MSG_JSON_PARSE_FAILED,
    MSG_PARAMS_INCOMPLETE,
    MSG_PERMISSION_DENIED,
    MSG_REQUEST_INVALID,
)
from src.plugin_sdk.request import RequestLoadJson, RequestLoadQuery
from src.plugin_sdk.response import api_error, api_fail, api_success, i18n_text
from src.plugin_sdk.runtime import get_context
from src.plugin_sdk.telemetry import (
    MAX_PROBE_TIMEOUT_MS,
    ProbeResult,
    TelemetryMetricSample,
)
from src.plugin_sdk.time import ensure_aware_datetime


SITE_VIEW_PERMISSION = "plugin.site_watch.view"
SITE_MANAGE_PERMISSION = "plugin.site_watch.manage"
SITE_ALERT_PERMISSION = "plugin.site_watch.alert.manage"
SITE_MAINTENANCE_PERMISSION = "plugin.site_watch.maintenance.manage"

PROBE_CYCLE_TASK_TYPE = "site_watch.probe_cycle"
PROBE_EGRESS = "site_probe"
#: 实时流 id 必须是宿主强制前缀下的完整路径，插件不能只用局部名字。
PROBE_STREAM_LOCAL_ID = "plugin/site_watch/endpoint-status"
METRIC_STREAM = "probe_metrics"
#: 站点观测不归属任何训练项目；TDengine 的 project_id tag 不允许空串，
#: 因此用固定命名空间值占位，宿主仍会强制叠加 plugin_id 归属校验。
METRIC_PROJECT_ID = "site_watch_default"

STATUS_UP = "up"
STATUS_DOWN = "down"
STATUS_PENDING = "pending"
STATUS_MAINTENANCE = "maintenance"

KIND_HTTP = "http"
KIND_TCP = "tcp"
KIND_PING = "ping"
KIND_DNS = "dns"
KIND_TLS = "tls"
PROBE_KINDS = (KIND_HTTP, KIND_TCP, KIND_PING, KIND_DNS, KIND_TLS)

DEFAULT_PROBE_TIMEOUT_SECONDS = 10
DEFAULT_HEARTBEAT_SECONDS = 60
DEFAULT_FAILURE_THRESHOLD = 3
DEFAULT_CERT_WARNING_DAYS = 14
DEFAULT_MAX_CONCURRENCY = 16
MAX_PROBE_TIMEOUT_SECONDS = 60
MIN_HEARTBEAT_SECONDS = 10
MAX_HEARTBEAT_SECONDS = 86400
MAX_PAGE_SIZE = 200
MAX_CYCLE_ENDPOINTS = 500
#: 单轮探测时间预算：插件沙箱单次执行硬超时为 30 秒，留出落库与收尾余量。
PROBE_CYCLE_BUDGET_SECONDS = 20.0

plugin = Plugin("site_watch")


@plugin.lifecycle("load")
def on_load(_ctx):
    """注册周期任务处理器，并向大屏注册站点观测统计。"""
    _ctx.workers.register_handler(PROBE_CYCLE_TASK_TYPE, probe_cycle_worker)
    stats_holder = _ScreenStats(ctx=_ctx)
    _ctx.register_screen_hook(
        "transform_data",
        lambda data: _apply_screen_stats(data, stats_holder),
    )
    Log.info("站点观测插件已加载")


class _ScreenStats:
    """大屏统计聚合器：监控站点数 + 进行中故障数。

    大屏按 SSE/轮询节奏请求，聚合结果带短 TTL 可见性内存缓存（与现有
    大屏统计缓存策略同口径），避免高频请求反复查插件私有仓储。
    """

    TTL_SECONDS = 10.0

    def __init__(self, ctx):
        """初始化聚合器与空缓存槽位。

        Args:
            ctx: 插件宿主上下文。
        """
        self.ctx = ctx
        self._cached: tuple = (0.0, 0, 0)

    def fetch(self):
        """返回 ``(site_count, open_incident_count)``；仓储异常回落 0 值。"""
        now = time.monotonic()
        if now - self._cached[0] < self.TTL_SECONDS:
            return self._cached[1], self._cached[2]
        site_count = 0
        open_incident_count = 0
        try:
            page = self._count("Site", DataQuery(page=1, page_size=1))
            site_count = page
        except Exception as exc:  # noqa: BLE001 — 统计须有兜底，不能拖垮大屏
            Log.warning(f"大屏统计读取站点数失败: {exc}")
        try:
            open_incident_count = self._count(
                "Endpoint",
                DataQuery(
                    filters=(
                        DataFilter("active", "eq", True),
                        DataFilter("status", "eq", STATUS_DOWN),
                    ),
                    page=1,
                    page_size=1,
                ),
            )
        except Exception as exc:  # noqa: BLE001
            Log.warning(f"大屏统计读取进行中故障失败: {exc}")
        self._cached = (now, site_count, open_incident_count)
        return site_count, open_incident_count

    def _count(self, model: str, query: DataQuery) -> int:
        """通过宿主数据端口统计记录数（带模型级授权与最终用户身份）。

        优先走 count 端口（不回传记录）；宿主端口不支持 count 时回落到
        list 的过滤后总数，两者均失败才由调用方计入兜底。
        """
        repository = self.ctx.data.repository(model)
        try:
            return int(repository.count(query))
        except Exception:
            return int(repository.list(query).total)


def _apply_screen_stats(screen_data, holder) -> dict:
    """把站点监控统计写入大屏 ``top`` 段（不覆盖已有同名字段）。"""
    if not isinstance(screen_data, dict):
        return screen_data
    try:
        site_count, open_incident_count = holder.fetch()
    except Exception as exc:  # noqa: BLE001 — hook 不得中断大屏数据链
        Log.warning(f"大屏统计注入失败: {exc}")
        return screen_data
    top = dict(screen_data.get("top") or {})
    top.setdefault("monitor_site_count", site_count)
    top.setdefault("open_incident_count", open_incident_count)
    screen_data["top"] = top
    return screen_data


def _field(record, name):
    """读取仓储记录字段。"""
    return record.fields.get(name)


def _setting(ctx, key, default):
    """读取插件设置项，失败时回落到默认值。"""
    try:
        value = ctx.settings.get(key, default)
    except Exception as exc:  # noqa: BLE001 — 设置读取失败不应中断探测
        Log.warning(f"读取设置 {key} 失败，使用默认值: {exc}")
        return default
    return default if value is None else value


def _int_setting(ctx, key, default, *, minimum, maximum):
    """读取整型设置并夹到允许区间。"""
    try:
        value = int(_setting(ctx, key, default))
    except (TypeError, ValueError):
        return default
    return max(minimum, min(value, maximum))


def _positive_int(value, *, default):
    """把查询参数解析为正整数。"""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def _json_error(exc):
    """把 JSON 解析失败转换为统一错误响应。"""
    Log.error(exc)
    return api_error(
        message=i18n_text(MSG_JSON_PARSE_FAILED, fallback=f"JSON解析失败:{exc}", detail=str(exc))
    )


def _identity_error():
    """当前用户身份不可用时返回统一错误。"""
    return api_fail(message=i18n_text(MSG_PERMISSION_DENIED, fallback="当前用户身份不可用"), code="PERMISSION_DENIED")


def _actor(ctx):
    """读取当前最终用户身份；失败返回 None。"""
    try:
        user = ctx.users.get_current_profile()
        return {"id": int(user.user_id), "userName": user.username, "realName": user.real_name}
    except Exception:  # noqa: BLE001 — 无身份属正常分支
        return None


def _request_idempotency_key(request, *parts):
    """优先使用显式幂等键，否则由载荷摘要导出。"""
    headers = request.headers or {}
    supplied = str(headers.get("Idempotency-Key") or headers.get("idempotency-key") or "").strip()
    if supplied:
        return supplied[:128]
    payload = "|".join(str(item) for item in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _format_datetime(value):
    """把仓储返回的时间统一为 UTC ISO 字符串。"""
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        except ValueError:
            return str(value)
    return ensure_aware_datetime(parsed).astimezone(timezone.utc).isoformat()


def _now():
    """当前 UTC 时间。"""
    return datetime.now(timezone.utc)


def _parse_status_list(value):
    """解析逗号分隔的状态码白名单。"""
    codes = []
    for item in str(value or "").split(","):
        text = item.strip()
        if not text:
            continue
        try:
            codes.append(int(text))
        except ValueError:
            continue
    return tuple(codes)


def _resolve_endpoint_status(record):
    """读取端点当前状态。"""
    return str(_field(record, "status") or STATUS_PENDING)


# 站点 API
#
# 读写路由按方法拆分并分别绑定权限：仅持有 view 权限的用户不得创建、
# 修改或删除站点（宿主按每条路由的 required_permission 校验最终用户）。


@plugin.route("sites", methods=["GET"], required_permission=SITE_VIEW_PERMISSION)
def api_sites_list(ctx, request, **_kwargs):
    """站点列表。"""
    repository = ctx.data.repository("Site")
    query = RequestLoadQuery(request)
    page = _positive_int(query.get("page", 1), default=1)
    page_size = min(_positive_int(query.get("pageSize", 20), default=20), MAX_PAGE_SIZE)
    filters = []
    keyword = str(query.get("keyword") or "").strip()
    if keyword:
        filters.append(DataFilter("name", "contains", keyword))
    result = repository.list(
        DataQuery(
            filters=tuple(filters),
            ordering=(DataSort("created_at", "desc"), DataSort("id", "desc")),
            page=page,
            page_size=page_size,
        )
    )
    endpoint_repository = ctx.data.repository("Endpoint")
    endpoints = _endpoints_by_site(endpoint_repository, result.records)
    rows = [_site_to_dict(site, endpoints[str(site.key.id)]) for site in result.records]
    return api_success(data={
        "total": result.total,
        "maxPage": max(1, (result.total + page_size - 1) // page_size),
        "currentPage": page,
        "list": rows,
    })


@plugin.route("sites", methods=["POST"], required_permission=SITE_MANAGE_PERMISSION)
def api_sites_create(ctx, request, **_kwargs):
    """创建站点。"""
    repository = ctx.data.repository("Site")
    try:
        data = RequestLoadJson(request)
    except Exception as exc:  # noqa: BLE001 — 统一错误信封
        return _json_error(exc)
    actor = _actor(ctx)
    if actor is None:
        return _identity_error()
    name, domain = str(data.get("name") or "").strip(), str(data.get("domain") or "").strip()
    if not name or not domain:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    idempotency_key = _request_idempotency_key(request, "site", actor["id"], name, domain)
    record = repository.create(
        CreateRecord({
            "name": name[:256],
            "domain": domain[:2048],
            "description": str(data.get("description") or "")[:2048],
            "tags": json.dumps(data.get("tags") or []),
        }),
        idempotency_key=idempotency_key,
    )
    _audit(ctx, "site_watch.site.create", f"{name} ({domain})")
    return api_success(data={"id": record.key.id})


@plugin.route("sites/<str:site_id>", methods=["GET"], required_permission=SITE_VIEW_PERMISSION)
def api_site_detail(ctx, request, site_id, **_kwargs):
    """站点详情。"""
    repository = ctx.data.repository("Site")
    site = repository.get(key=RecordKey(str(site_id)))
    if site is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.siteNotFound", fallback="站点不存在"),
            http_status=404,
        )
    endpoint_repository = ctx.data.repository("Endpoint")
    return api_success(data=_site_to_dict(site, _site_endpoints(endpoint_repository, site.key.id)))


@plugin.route("sites/<str:site_id>", methods=["PUT"], required_permission=SITE_MANAGE_PERMISSION)
def api_site_update(ctx, request, site_id, **_kwargs):
    """更新站点。"""
    repository = ctx.data.repository("Site")
    site = repository.get(key=RecordKey(str(site_id)))
    if site is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.siteNotFound", fallback="站点不存在"),
            http_status=404,
        )
    try:
        data = RequestLoadJson(request)
    except Exception as exc:  # noqa: BLE001
        return _json_error(exc)
    changes = {}
    for name, limit in (("name", 256), ("domain", 2048), ("description", 2048)):
        if data.get(name) is not None:
            changes[name] = str(data[name])[:limit]
    if data.get("tags") is not None:
        changes["tags"] = json.dumps(data.get("tags") or [])
    if not changes:
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="没有可更新的字段"))
    repository.update(site.key, UpdateRecord(changes))
    _audit(ctx, "site_watch.site.update", f"{site.key.id}: {', '.join(sorted(changes))}")
    return api_success(message=i18n_text("api.plugin.site_watch.updated", fallback="更新成功"))


@plugin.route("sites/<str:site_id>", methods=["DELETE"], required_permission=SITE_MANAGE_PERMISSION)
def api_site_delete(ctx, request, site_id, **_kwargs):
    """删除站点及其全部端点。"""
    repository = ctx.data.repository("Site")
    site = repository.get(key=RecordKey(str(site_id)))
    if site is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.siteNotFound", fallback="站点不存在"),
            http_status=404,
        )
    endpoint_repository = ctx.data.repository("Endpoint")
    # 删除站点必须连带清理其端点，否则留下无归属的孤儿端点。
    endpoints = _site_endpoints(endpoint_repository, site.key.id)
    for endpoint in endpoints:
        endpoint_repository.delete(endpoint.key)
        # 级联删除的端点逐个留审计，避免"删站点"一条记录掩盖端点消失。
        _audit(ctx, "site_watch.endpoint.delete", f"{endpoint.key.id} (cascade of site {site.key.id})")
    repository.delete(site.key)
    _audit(ctx, "site_watch.site.delete", f"{site.key.id}（含 {len(endpoints)} 个端点）")
    return api_success(message=i18n_text("api.plugin.site_watch.deleted", fallback="删除成功"))


def _endpoints_by_site(repository, sites):
    """批量读取多个站点的端点，避免逐站点查询造成 N+1。

    Args:
        repository: 端点仓储。
        sites: 站点记录序列。

    Returns:
        站点主键到端点记录列表的映射；站点数过多导致总量超预算时，
        回退为逐站点查询以保证单站点结果完整。
    """
    grouped = {str(site.key.id): [] for site in sites}
    if len(grouped) <= 1:
        return {key: _site_endpoints(repository, key) for key in grouped}
    for page in range(1, len(grouped) + 1):
        result = repository.list(DataQuery(
            filters=(DataFilter("site_id", "in", tuple(grouped)),),
            ordering=(DataSort("name", "asc"), DataSort("id", "asc")),
            page=page, page_size=MAX_PAGE_SIZE,
        ))
        if result.total > MAX_PAGE_SIZE * len(grouped):
            return {key: _site_endpoints(repository, key) for key in grouped}
        for endpoint in result.records:
            items = grouped.get(_field(endpoint, "site_id"))
            if items is not None and len(items) < MAX_PAGE_SIZE:
                items.append(endpoint)
        if page * MAX_PAGE_SIZE >= result.total:
            break
    return grouped


def _site_endpoints(endpoint_repository, site_id):
    """读取某站点的全部端点记录。"""
    result = endpoint_repository.list(
        DataQuery(
            filters=(DataFilter("site_id", "eq", str(site_id)),),
            ordering=(DataSort("name", "asc"),),
            page_size=MAX_PAGE_SIZE,
        )
    )
    return result.records


def _site_to_dict(site, endpoints):
    """组装站点响应，含端点汇总状态。"""
    statuses = [_resolve_endpoint_status(item) for item in endpoints if _field(item, "active")]
    if not statuses:
        overall = STATUS_PENDING
    elif any(item == STATUS_DOWN for item in statuses):
        overall = STATUS_DOWN
    elif any(item == STATUS_PENDING for item in statuses):
        overall = STATUS_PENDING
    elif any(item == STATUS_MAINTENANCE for item in statuses):
        overall = STATUS_MAINTENANCE
    else:
        overall = STATUS_UP
    return {
        "id": site.key.id,
        "name": _field(site, "name"),
        "domain": _field(site, "domain"),
        "description": _field(site, "description"),
        "tags": _load_json(_field(site, "tags"), []),
        "status": overall,
        "endpointCount": len(endpoints),
        "downCount": sum(1 for item in statuses if item == STATUS_DOWN),
        "endpoints": [_endpoint_to_dict(item) for item in endpoints],
        "createdAt": _format_datetime(_field(site, "created_at")),
        "updatedAt": _format_datetime(_field(site, "updated_at")),
    }


def _load_json(value, default):
    """安全解析 JSON 字段。"""
    if isinstance(value, (list, dict)):
        return value
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


_ENDPOINT_WRITABLE_FIELDS = {
    "name": ("str", 256),
    "path": ("str", 2048),
    "description": ("text", 4096),
    "probe_kind": ("enum", PROBE_KINDS),
    "expected_status": ("str", 100),
    "keyword": ("str", 512),
    "dns_server": ("str", 256),
    "dns_record_type": ("str", 10),
}


_ENDPOINT_INT_FIELDS = {
    "heartbeat_interval": (MIN_HEARTBEAT_SECONDS, MAX_HEARTBEAT_SECONDS),
    "timeout_seconds": (1, MAX_PROBE_TIMEOUT_SECONDS),
    "max_retries": (0, 10),
    "retry_interval": (0, 300),
    "failure_threshold": (1, 20),
}

_ENDPOINT_BOOL_FIELDS = ("keyword_invert", "follow_redirects", "verify_tls", "active")

#: 前端使用驼峰命名；后端内部字段为下划线。两者都接受，避免配置静默失效。
_ENDPOINT_CAMEL_ALIASES = {
    "probeKind": "probe_kind",
    "heartbeatInterval": "heartbeat_interval",
    "timeoutSeconds": "timeout_seconds",
    "maxRetries": "max_retries",
    "retryInterval": "retry_interval",
    "expectedStatus": "expected_status",
    "keywordInvert": "keyword_invert",
    "customHeaders": "custom_headers",
    "followRedirects": "follow_redirects",
    "verifyTls": "verify_tls",
    "tcpPort": "tcp_port",
    "dnsServer": "dns_server",
    "dnsRecordType": "dns_record_type",
    "latencyThresholdMs": "latency_threshold_ms",
    "failureThreshold": "failure_threshold",
    "certExpiryDays": "cert_expiry_days",
    "certExpiryNotified": "cert_expiry_notified",
}


def _normalize_endpoint_payload(data):
    """把端点载荷的驼峰键折叠为内部字段名。"""
    return _normalize_camel_keys(data, _ENDPOINT_CAMEL_ALIASES)


#: 告警规则载荷的驼峰别名，语义与端点别名一致。
_ALERT_RULE_CAMEL_ALIASES = {
    "failureThreshold": "failure_threshold",
    "latencyThresholdMs": "latency_threshold_ms",
    "notifyOnRecovery": "notify_on_recovery",
}


def _normalize_camel_keys(data, aliases):
    """按别名表把驼峰键折叠为内部字段名；显式下划线键优先。

    Args:
        data: 请求载荷；非映射输入返回空字典。
        aliases: ``{驼峰键: 内部字段名}`` 映射。

    Returns:
        折叠后的载荷副本。
    """
    if not isinstance(data, Mapping):
        return {}
    normalized = dict(data)
    for camel, snake in aliases.items():
        if camel in data and snake not in data:
            normalized[snake] = data[camel]
        normalized.pop(camel, None)
    return normalized


def _endpoint_changes(data):
    """把请求载荷规范化为端点可写字段，并拒绝非法值。"""
    data = _normalize_endpoint_payload(data)
    changes = {}
    for name, (kind, limit) in _ENDPOINT_WRITABLE_FIELDS.items():
        if data.get(name) is None:
            continue
        value = str(data[name])
        if kind == "enum":
            if value not in PROBE_KINDS:
                raise ValueError(f"探测类型非法: {value}")
            changes[name] = value
        else:
            changes[name] = value[:limit] if isinstance(limit, int) else value
    for name, (minimum, maximum) in _ENDPOINT_INT_FIELDS.items():
        if data.get(name) is None:
            continue
        try:
            parsed = int(data[name])
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{name} 必须是整数") from exc
        if not minimum <= parsed <= maximum:
            raise ValueError(f"{name} 必须位于 {minimum}..{maximum}")
        changes[name] = parsed
    for name in _ENDPOINT_BOOL_FIELDS:
        if data.get(name) is not None:
            changes[name] = bool(data[name])
    for name in ("tcp_port", "latency_threshold_ms", "cert_expiry_days"):
        if name not in data:
            continue
        if data[name] is None:
            changes[name] = None
            continue
        try:
            parsed = int(data[name])
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{name} 必须是整数") from exc
        changes[name] = parsed
    if data.get("custom_headers") is not None:
        headers = data["custom_headers"]
        if not isinstance(headers, (dict, list)):
            raise ValueError("custom_headers 必须是对象")
        changes["custom_headers"] = json.dumps(headers, ensure_ascii=False)
    return changes


@plugin.route("endpoints", methods=["GET"], required_permission=SITE_VIEW_PERMISSION)
def api_endpoints_list(ctx, request, **_kwargs):
    """端点列表。"""
    repository = ctx.data.repository("Endpoint")
    query = RequestLoadQuery(request)
    page = _positive_int(query.get("page", 1), default=1)
    page_size = min(_positive_int(query.get("pageSize", 20), default=20), MAX_PAGE_SIZE)
    filters = []
    site_id = str(query.get("siteId") or "").strip()
    if site_id:
        filters.append(DataFilter("site_id", "eq", site_id))
    status = str(query.get("status") or "").strip()
    if status:
        filters.append(DataFilter("status", "eq", status))
    result = repository.list(
        DataQuery(
            filters=tuple(filters),
            ordering=(DataSort("name", "asc"), DataSort("id", "asc")),
            page=page,
            page_size=page_size,
        )
    )
    return api_success(data={
        "total": result.total,
        "maxPage": max(1, (result.total + page_size - 1) // page_size),
        "currentPage": page,
        "list": [_endpoint_to_dict(item) for item in result.records],
    })


@plugin.route("endpoints", methods=["POST"], required_permission=SITE_MANAGE_PERMISSION)
def api_endpoints_create(ctx, request, **_kwargs):
    """创建端点。"""
    repository = ctx.data.repository("Endpoint")
    actor = _actor(ctx)
    if actor is None:
        return _identity_error()
    try:
        data = RequestLoadJson(request)
    except Exception as exc:  # noqa: BLE001
        return _json_error(exc)
    site_id = str(data.get("siteId") or data.get("site_id") or "").strip()
    if not site_id or not str(data.get("name") or "").strip():
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if ctx.data.repository("Site").get(key=RecordKey(site_id)) is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.siteNotFound", fallback="站点不存在"),
            http_status=404,
        )
    try:
        changes = _endpoint_changes(data)
    except ValueError as exc:
        return api_fail(message=str(exc))
    changes["site_id"] = site_id
    changes["description"] = str(data.get("description") or "")[:4096]
    changes.setdefault("name", str(data.get("name")).strip()[:256])
    changes.setdefault("status", STATUS_PENDING)
    idempotency_key = _request_idempotency_key(request, "endpoint", actor["id"], site_id, changes.get("name"))
    record = repository.create(CreateRecord(changes), idempotency_key=idempotency_key)
    _audit(ctx, "site_watch.endpoint.create", f"{site_id}/{changes.get('name')}")
    return api_success(data={"id": record.key.id})


@plugin.route(
    "endpoints/<str:endpoint_id>",
    methods=["GET"],
    required_permission=SITE_VIEW_PERMISSION,
)
def api_endpoint_detail(ctx, request, endpoint_id, **_kwargs):
    """端点详情。"""
    repository = ctx.data.repository("Endpoint")
    endpoint = repository.get(key=RecordKey(str(endpoint_id)))
    if endpoint is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.endpointNotFound", fallback="端点不存在"),
            http_status=404,
        )
    return api_success(data=_endpoint_to_dict(endpoint))


@plugin.route(
    "endpoints/<str:endpoint_id>",
    methods=["PUT"],
    required_permission=SITE_MANAGE_PERMISSION,
)
def api_endpoint_update(ctx, request, endpoint_id, **_kwargs):
    """更新端点。"""
    repository = ctx.data.repository("Endpoint")
    endpoint = repository.get(key=RecordKey(str(endpoint_id)))
    if endpoint is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.endpointNotFound", fallback="端点不存在"),
            http_status=404,
        )
    try:
        data = RequestLoadJson(request)
    except Exception as exc:  # noqa: BLE001
        return _json_error(exc)
    try:
        changes = _endpoint_changes(data)
    except ValueError as exc:
        return api_fail(message=str(exc))
    if not changes:
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="没有可更新的字段"))
    # 探测配置变化后必须立即重新判定，避免沿用旧结论。
    changes["status"] = STATUS_PENDING
    changes["consecutive_failures"] = 0
    changes["cert_expiry_notified"] = False
    repository.update(endpoint.key, UpdateRecord(changes))
    _audit(ctx, "site_watch.endpoint.update", f"{endpoint.key.id}: {', '.join(sorted(changes))}")
    return api_success(message=i18n_text("api.plugin.site_watch.updated", fallback="更新成功"))


@plugin.route(
    "endpoints/<str:endpoint_id>",
    methods=["DELETE"],
    required_permission=SITE_MANAGE_PERMISSION,
)
def api_endpoint_delete(ctx, request, endpoint_id, **_kwargs):
    """删除端点及其告警规则。"""
    repository = ctx.data.repository("Endpoint")
    endpoint = repository.get(key=RecordKey(str(endpoint_id)))
    if endpoint is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.endpointNotFound", fallback="端点不存在"),
            http_status=404,
        )
    rules = ctx.data.repository("AlertRule").list(
        DataQuery(filters=(DataFilter("endpoint_id", "eq", str(endpoint.key.id)),), page_size=50)
    )
    for rule in rules.records:
        ctx.data.repository("AlertRule").delete(rule.key)
        # 级联删除的告警规则逐个留审计（单独删规则时本就有审计，此处补齐）。
        _audit(ctx, "site_watch.alert_rule.delete", f"{rule.key.id} (cascade of endpoint {endpoint.key.id})")
    repository.delete(endpoint.key)
    _audit(ctx, "site_watch.endpoint.delete", f"{endpoint.key.id}")
    return api_success(message=i18n_text("api.plugin.site_watch.deleted", fallback="删除成功"))


def _endpoint_alert_rule(ctx, endpoint_id):
    """读取端点的唯一告警规则；不存在返回 None。"""
    result = ctx.data.repository("AlertRule").list(
        DataQuery(filters=(DataFilter("endpoint_id", "eq", str(endpoint_id)),), page_size=1)
    )
    return result.records[0] if result.records else None


def _alert_rule_to_dict(rule):
    """组装告警规则响应；规则不存在时返回端点级默认值。"""
    if rule is None:
        return {
            "id": None,
            "endpointId": None,
            "failureThreshold": DEFAULT_FAILURE_THRESHOLD,
            "latencyThresholdMs": None,
            "notifyOnRecovery": True,
            "enabled": True,
            "recipients": [],
        }
    return {
        "id": rule.key.id,
        "endpointId": _field(rule, "endpoint_id"),
        "failureThreshold": _field(rule, "failure_threshold"),
        "latencyThresholdMs": _field(rule, "latency_threshold_ms"),
        "notifyOnRecovery": bool(_field(rule, "notify_on_recovery")),
        "enabled": bool(_field(rule, "enabled")),
        "recipients": _load_json(_field(rule, "recipients"), []),
    }


def _alert_rule_changes(data):
    """把请求载荷规范化为告警规则可写字段，并拒绝非法值。"""
    data = _normalize_camel_keys(data, _ALERT_RULE_CAMEL_ALIASES)
    changes: dict[str, object] = {}
    if data.get("failure_threshold") is not None:
        try:
            value = int(data["failure_threshold"])
        except (TypeError, ValueError) as exc:
            raise ValueError("failure_threshold 必须是整数") from exc
        if not 1 <= value <= 20:
            raise ValueError("failure_threshold 必须位于 1..20")
        changes["failure_threshold"] = value
    if "latency_threshold_ms" in data:
        if data["latency_threshold_ms"] is None:
            changes["latency_threshold_ms"] = None
        else:
            try:
                value = int(data["latency_threshold_ms"])
            except (TypeError, ValueError) as exc:
                raise ValueError("latency_threshold_ms 必须是整数") from exc
            if not 1 <= value <= 3_600_000:
                raise ValueError("latency_threshold_ms 必须位于 1..3600000")
            changes["latency_threshold_ms"] = value
    for name in ("notify_on_recovery", "enabled"):
        if data.get(name) is not None:
            changes[name] = bool(data[name])
    if data.get("recipients") is not None:
        recipients = data["recipients"]
        if not isinstance(recipients, (list, tuple)):
            raise ValueError("recipients 必须是用户 ID 数组")
        normalized: list[int] = []
        for item in recipients:
            if isinstance(item, bool) or not isinstance(item, int):
                raise ValueError("recipients 必须是用户 ID 数组")
            if item > 0 and item not in normalized:
                normalized.append(item)
        if not normalized:
            raise ValueError("recipients 不能为空")
        changes["recipients"] = json.dumps(normalized)
    return changes


@plugin.route(
    "endpoints/<str:endpoint_id>/alert-rule",
    methods=["GET"],
    required_permission=SITE_VIEW_PERMISSION,
)
def api_alert_rule_detail(ctx, request, endpoint_id, **_kwargs):
    """读取端点告警规则。"""
    endpoint = ctx.data.repository("Endpoint").get(key=RecordKey(str(endpoint_id)))
    if endpoint is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.endpointNotFound", fallback="端点不存在"),
            http_status=404,
        )
    rule = _endpoint_alert_rule(ctx, str(endpoint.key.id))
    return api_success(data=_alert_rule_to_dict(rule))


@plugin.route(
    "endpoints/<str:endpoint_id>/alert-rule",
    methods=["PUT"],
    required_permission=SITE_ALERT_PERMISSION,
)
def api_alert_rule_update(ctx, request, endpoint_id, **_kwargs):
    """创建或更新端点告警规则（每端点最多一条）。"""
    endpoint = ctx.data.repository("Endpoint").get(key=RecordKey(str(endpoint_id)))
    if endpoint is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.endpointNotFound", fallback="端点不存在"),
            http_status=404,
        )
    try:
        data = RequestLoadJson(request)
    except Exception as exc:  # noqa: BLE001
        return _json_error(exc)
    try:
        changes = _alert_rule_changes(data)
    except ValueError as exc:
        return api_fail(message=str(exc))
    if not changes:
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="没有可更新的字段"))
    repository = ctx.data.repository("AlertRule")
    actor = _actor(ctx)
    existing = _endpoint_alert_rule(ctx, str(endpoint.key.id))
    if existing is None:
        if actor is None:
            return _identity_error()
        changes["endpoint_id"] = str(endpoint.key.id)
        idempotency_key = _request_idempotency_key(
            request, "alert-rule", actor["id"], str(endpoint.key.id)
        )
        record = repository.create(CreateRecord(changes), idempotency_key=idempotency_key)
        _audit(ctx, "site_watch.alert_rule.create", f"endpoint={endpoint.key.id}")
        return api_success(data={"id": record.key.id})
    repository.update(existing.key, UpdateRecord(changes))
    _audit(ctx, "site_watch.alert_rule.update", f"endpoint={endpoint.key.id}: {', '.join(sorted(changes))}")
    return api_success(data={"id": existing.key.id})


@plugin.route(
    "endpoints/<str:endpoint_id>/alert-rule",
    methods=["DELETE"],
    required_permission=SITE_ALERT_PERMISSION,
)
def api_alert_rule_delete(ctx, request, endpoint_id, **_kwargs):
    """删除端点告警规则；通知回落到全体可见用户。"""
    endpoint = ctx.data.repository("Endpoint").get(key=RecordKey(str(endpoint_id)))
    if endpoint is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.endpointNotFound", fallback="端点不存在"),
            http_status=404,
        )
    existing = _endpoint_alert_rule(ctx, str(endpoint.key.id))
    if existing is not None:
        ctx.data.repository("AlertRule").delete(existing.key)
        _audit(ctx, "site_watch.alert_rule.delete", f"endpoint={endpoint.key.id}")
    return api_success(message=i18n_text("api.plugin.site_watch.deleted", fallback="删除成功"))


@plugin.route(
    "endpoints/<str:endpoint_id>/maintenance",
    methods=["PUT"],
    required_permission=SITE_MAINTENANCE_PERMISSION,
)
def api_endpoint_maintenance(ctx, request, endpoint_id, **_kwargs):
    """进入或退出维护窗口；维护期间跳过探测并抑制告警。"""
    repository = ctx.data.repository("Endpoint")
    endpoint = repository.get(key=RecordKey(str(endpoint_id)))
    if endpoint is None:
        return api_error(
            message=i18n_text("api.plugin.site_watch.endpointNotFound", fallback="端点不存在"),
            http_status=404,
        )
    try:
        data = RequestLoadJson(request)
    except Exception as exc:  # noqa: BLE001
        return _json_error(exc)
    enabled = data.get("enabled")
    if not isinstance(enabled, bool):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="enabled 必须是布尔值"))
    previous_status = _resolve_endpoint_status(endpoint)
    if enabled:
        if previous_status == STATUS_MAINTENANCE:
            # 重复进入维护必须幂等：覆盖 previous 会丢失维护前真实状态。
            return api_success(data=_endpoint_to_dict(endpoint))
        # 进入维护前记录原状态，退出时恢复，避免把维护前的故障误标为正常。
        changes: dict[str, object] = {
            "status": STATUS_MAINTENANCE,
            "maintenance_previous_status": previous_status,
        }
    else:
        if previous_status != STATUS_MAINTENANCE:
            return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="端点不在维护中"))
        restore_to = str(_field(endpoint, "maintenance_previous_status") or STATUS_PENDING)
        changes = {
            "status": restore_to if restore_to != STATUS_MAINTENANCE else STATUS_PENDING,
            "consecutive_failures": 0,
        }
    repository.update(endpoint.key, UpdateRecord(changes))
    _audit(ctx, "site_watch.maintenance_window.toggle", f"{endpoint.key.id}: {'进入' if enabled else '退出'}")
    return api_success(data=_endpoint_to_dict(repository.get(key=endpoint.key)))


def _endpoint_to_dict(endpoint):
    """组装端点响应，字段名统一为前端使用的驼峰命名。

    Args:
        endpoint: 端点仓储记录。

    Returns:
        端点响应字典，含探测配置、状态与最近检查时间。
    """
    return {
        "id": endpoint.key.id,
        "siteId": _field(endpoint, "site_id"),
        "name": _field(endpoint, "name"),
        "path": _field(endpoint, "path"),
        "probeKind": _field(endpoint, "probe_kind"),
        "status": _resolve_endpoint_status(endpoint),
        "description": _field(endpoint, "description"),
        "heartbeatInterval": _field(endpoint, "heartbeat_interval"),
        "timeoutSeconds": _field(endpoint, "timeout_seconds"),
        "maxRetries": _field(endpoint, "max_retries"),
        "retryInterval": _field(endpoint, "retry_interval"),
        "expectedStatus": _field(endpoint, "expected_status"),
        "keyword": _field(endpoint, "keyword"),
        "keywordInvert": bool(_field(endpoint, "keyword_invert")),
        "customHeaders": _load_json(_field(endpoint, "custom_headers"), {}),
        "followRedirects": bool(_field(endpoint, "follow_redirects")),
        "verifyTls": bool(_field(endpoint, "verify_tls")),
        "tcpPort": _field(endpoint, "tcp_port"),
        "dnsServer": _field(endpoint, "dns_server"),
        "dnsRecordType": _field(endpoint, "dns_record_type"),
        "latencyThresholdMs": _field(endpoint, "latency_threshold_ms"),
        "failureThreshold": _field(endpoint, "failure_threshold"),
        "certExpiryDays": _field(endpoint, "cert_expiry_days"),
        "certExpiryNotified": bool(_field(endpoint, "cert_expiry_notified")),
        "consecutiveFailures": _field(endpoint, "consecutive_failures"),
        "active": bool(_field(endpoint, "active")),
        "maintenancePreviousStatus": str(_field(endpoint, "maintenance_previous_status") or STATUS_PENDING),
        "lastCheckedAt": _format_datetime(_field(endpoint, "last_checked_at")),
        "nextCheckAt": _format_datetime(_field(endpoint, "next_check_at")),
    }


def _probe_options(ctx, endpoint):
    """由端点配置构造宿主探测选项。

    超时上限取 ``ProbeOptions`` 的宿主上限（30 秒）：端点允许配置到 60 秒
    是历史兼容区间，超出宿主上限的部分必须夹取，否则 DTO 构造抛错导致
    该端点被永久判定为故障。
    """
    timeout_seconds = _field(endpoint, "timeout_seconds")
    if timeout_seconds is None:
        timeout_seconds = _int_setting(
            ctx,
            "default_timeout_seconds",
            DEFAULT_PROBE_TIMEOUT_SECONDS,
            minimum=1,
            maximum=MAX_PROBE_TIMEOUT_SECONDS,
        )
    timeout_ms = int(timeout_seconds) * 1000
    return {
        "timeout_ms": min(max(timeout_ms, 1000), MAX_PROBE_TIMEOUT_MS),
        "follow_redirects": bool(_field(endpoint, "follow_redirects")),
        "verify_tls": bool(_field(endpoint, "verify_tls")),
        "expected_status": _parse_status_list(_field(endpoint, "expected_status")),
        "keyword": str(_field(endpoint, "keyword") or ""),
        "keyword_invert": bool(_field(endpoint, "keyword_invert")),
        "custom_headers": tuple(
            (str(key), str(value))
            for key, value in (
                _load_json(_field(endpoint, "custom_headers"), {}) or {}
            ).items()
        ),
        "dns_server": str(_field(endpoint, "dns_server") or ""),
        "dns_record_type": str(_field(endpoint, "dns_record_type") or "A"),
    }


def _probe_target(ctx, endpoint):
    """把端点转换为宿主探测目标；站点域名从站点记录读取。"""
    site_id = str(_field(endpoint, "site_id") or "")
    site = ctx.data.repository("Site").get(key=RecordKey(site_id))
    if site is None:
        return None
    domain = str(_field(site, "domain") or "").strip()
    if not domain:
        return None
    scheme = "https"
    if domain.startswith("http://"):
        scheme, domain = "http", domain[len("http://"):]
    elif domain.startswith("https://"):
        domain = domain[len("https://"):]
    domain = domain.split("/", 1)[0].strip()
    if not domain:
        return None
    kind = str(_field(endpoint, "probe_kind") or KIND_HTTP)
    port = _field(endpoint, "tcp_port")
    if kind == KIND_TCP:
        port = int(port) if port else 80
    return {
        "kind": kind,
        "host": domain,
        "path": str(_field(endpoint, "path") or "/"),
        "scheme": scheme,
        "port": None if port in (None, "") else int(port),
    }


def _failed_probe(error_kind, message, latency_ms=0.0):
    """构造与宿主 ``ProbeResult`` 同构的本地失败结论。"""
    return ProbeResult(
        ok=False,
        kind=KIND_HTTP,
        latency_ms=latency_ms,
        error_kind=error_kind,
        error_message=str(message)[:500],
    )


def _run_single_probe(ctx, endpoint):
    """执行一次探测（含按端点配置的重试），返回宿主结论 DTO。"""
    target = _probe_target(ctx, endpoint)
    if target is None:
        return _failed_probe("internal_error", "站点域名或端点配置不完整")
    options = _probe_options(ctx, endpoint)
    attempts = max(0, int(_field(endpoint, "max_retries") or 0)) + 1
    retry_interval = max(0, int(_field(endpoint, "retry_interval") or 0))
    result = None
    for attempt in range(attempts):
        try:
            result = ctx.probe.execute(egress=PROBE_EGRESS, **target, **options)
        except Exception as exc:  # noqa: BLE001 — 探测异常按失败处理
            Log.warning(f"探测端点 {_field(endpoint, 'name')} 失败: {exc}")
            result = _failed_probe("internal_error", exc)
        if isinstance(result, ProbeResult):
            if result.ok:
                return result
        elif isinstance(result, Mapping) and result.get("ok"):
            # 宿主若以映射形式返回（例如跨进程边界），统一收敛为 DTO。
            return ProbeResult(
                ok=True,
                kind=str(result.get("kind") or target["kind"]),
                latency_ms=float(result.get("latency_ms") or 0.0),
                status_code=result.get("status_code"),
                error_kind=str(result.get("error_kind") or "none"),
                error_message=str(result.get("error_message") or ""),
                body_preview=str(result.get("body_preview") or ""),
                dns_records=tuple(result.get("dns_records") or ()),
            )
        if attempt + 1 < attempts and retry_interval:
            time.sleep(min(retry_interval, 5))
    return result if isinstance(result, ProbeResult) else _failed_probe("internal_error", "探测未执行")


def _alert_policy(ctx, endpoint):
    """解析端点生效的告警策略：规则优先，回落到端点字段与全局设置。

    Args:
        ctx: 插件宿主上下文。
        endpoint: 端点仓储记录。

    Returns:
        四元组 ``(failure_threshold, latency_threshold_ms, notify_on_recovery, enabled)``。
    """
    rule = _endpoint_alert_rule(ctx, str(endpoint.key.id))
    if rule is not None and bool(_field(rule, "enabled")):
        threshold = _field(rule, "failure_threshold")
        latency = _field(rule, "latency_threshold_ms")
        notify_recovery = _field(rule, "notify_on_recovery")
        return (
            int(threshold) if threshold is not None else _endpoint_failure_threshold(ctx, endpoint),
            int(latency) if latency is not None else _field(endpoint, "latency_threshold_ms"),
            bool(notify_recovery),
            True,
        )
    # 规则被禁用（enabled=False）时仍采纳其阈值配置，但不发送任何通知。
    if rule is not None:
        threshold = _field(rule, "failure_threshold")
        latency = _field(rule, "latency_threshold_ms")
        return (
            int(threshold) if threshold is not None else _endpoint_failure_threshold(ctx, endpoint),
            int(latency) if latency is not None else _field(endpoint, "latency_threshold_ms"),
            False,
            False,
        )
    return (
        _endpoint_failure_threshold(ctx, endpoint),
        _field(endpoint, "latency_threshold_ms"),
        True,
        True,
    )


def _endpoint_failure_threshold(ctx, endpoint):
    """端点未配置阈值时的回落值：端点字段 → 全局设置 → 内置默认。"""
    configured = _field(endpoint, "failure_threshold")
    if configured is not None:
        return int(configured)
    return _int_setting(
        ctx,
        "default_failure_threshold",
        DEFAULT_FAILURE_THRESHOLD,
        minimum=1,
        maximum=20,
    )


def _apply_probe_result(ctx, endpoint, result):
    """把探测结论落到端点状态、告警规则、指标与实时流上。

    状态机：探测成功即恢复；失败按连续失败次数与告警阈值判定，未达阈值
    时保持上一状态，避免瞬时抖动误报。延迟超过阈值同样判定为失败。
    """
    previous_status = _resolve_endpoint_status(endpoint)
    threshold, latency_threshold_ms, notify_on_recovery, alerts_enabled = _alert_policy(ctx, endpoint)
    latency_ms = float(result.latency_ms or 0.0)
    latency_exceeded = (
        latency_threshold_ms is not None
        and latency_ms > float(latency_threshold_ms)
    )
    ok = bool(result.ok) and not latency_exceeded
    consecutive = 0 if ok else int(_field(endpoint, "consecutive_failures") or 0) + 1
    next_status = STATUS_UP if ok else (STATUS_DOWN if consecutive >= threshold else previous_status)
    now = _now()
    next_check = now + timedelta(seconds=max(
        MIN_HEARTBEAT_SECONDS,
        int(_field(endpoint, "heartbeat_interval") or DEFAULT_HEARTBEAT_SECONDS),
    ))

    changes = {
        "status": next_status,
        "consecutive_failures": consecutive,
        "last_checked_at": now,
        "next_check_at": next_check,
    }
    certificate = result.certificate
    if certificate is not None:
        days_remaining = certificate.days_remaining
        warning_days = _field(endpoint, "cert_expiry_days")
        if isinstance(days_remaining, int):
            limit = DEFAULT_CERT_WARNING_DAYS if warning_days is None else int(warning_days)
            if days_remaining <= limit and not _field(endpoint, "cert_expiry_notified"):
                changes["cert_expiry_notified"] = True
                _notify_certificate(ctx, endpoint, certificate)
            elif days_remaining > limit and _field(endpoint, "cert_expiry_notified"):
                changes["cert_expiry_notified"] = False

    ctx.data.repository("Endpoint").update(endpoint.key, UpdateRecord(changes))

    # 探测落库审计：worker 侧 actor 为空时 _audit 会跳过（非人工操作），
    # 但状态翻转与证书标记翻转属于值得留痕的链路，故带一次聚合记录。
    if next_status != previous_status:
        _audit(
            ctx,
            "site_watch.probe.batch",
            f"{endpoint.key.id}: {previous_status} -> {next_status} (consecutive={consecutive})",
        )
    if changes.get("cert_expiry_notified") is not None:
        _audit(
            ctx,
            "site_watch.probe.batch",
            f"{endpoint.key.id}: cert_expiry_notified={changes['cert_expiry_notified']}",
        )

    _write_probe_metric(ctx, endpoint, result)
    if next_status != previous_status:
        _publish_endpoint_status(ctx, endpoint, next_status, result)
        if not alerts_enabled:
            # 告警被禁用只抑制通知，不影响状态机与实时流。
            return next_status
        if next_status == STATUS_DOWN:
            if latency_exceeded and result.ok:
                _notify_latency(ctx, endpoint, latency_ms, latency_threshold_ms)
            else:
                _notify_down(ctx, endpoint, result)
        elif next_status == STATUS_UP and previous_status == STATUS_DOWN and notify_on_recovery:
            _notify_recovery(ctx, endpoint)
    return next_status


def _write_probe_metric(ctx, endpoint, result):
    """把探测耗时写入本插件声明的指标流。

    指标写入只能经宿主 telemetry 端口；宿主自动绑定 plugin_id，
    插件无法伪造他人命名空间。
    """
    try:
        sample = TelemetryMetricSample(
            entity_id=str(endpoint.key.id),
            metric_name="probe_latency_ms",
            sequence=0,
            numeric_value=float(result.latency_ms or 0.0),
            source=str(_field(endpoint, "probe_kind") or KIND_HTTP),
            partition=0,
            timestamp_ms=int(_now().timestamp() * 1000),
        )
        ctx.telemetry.write_metrics(METRIC_STREAM, (sample,), project_id=METRIC_PROJECT_ID)
    except Exception as exc:  # noqa: BLE001 — 指标写入失败不能回滚状态
        Log.warning(f"写入探测指标失败: {exc}")


@plugin.route(
    "streams/endpoint-status/ticket",
    methods=["GET"],
    required_permission=SITE_VIEW_PERMISSION,
)
def api_stream_ticket(ctx, request, **_kwargs):
    """签发端点状态实时流的浏览器订阅票据。

    流声明为共享（``shared=True``）：任何持有 view 权限的最终用户都可
    订阅端点状态（与读取历史数据同一信任模型）；宿主仍校验票据是一次性
    且路径绑定的。
    """
    actor = _actor(ctx)
    if actor is None:
        return _identity_error()
    stream_id = PROBE_STREAM_LOCAL_ID
    try:
        # open 幂等失败表示流已被本插件声明，直接签票。
        ctx.stream.open(
            stream_id,
            owner_user_id=actor["id"],
            transport="sse",
            shared=True,
        )
    except Exception as exc:  # noqa: BLE001 — 重复 open 属正常路径
        Log.debug(f"实时流已声明或开启失败: {exc}")
    ticket = ctx.stream.ticket(stream_id, actor["id"])
    if not isinstance(ticket, Mapping):
        raise TypeError("订阅票据必须是映射")
    return api_success(data={
        "url": str(ticket.get("url") or ""),
        "expiresAt": int(ticket.get("expires_at") or 0),
    })


def _publish_endpoint_status(ctx, endpoint, status, result):
    """把状态变更推送到本插件实时流。"""
    try:
        ctx.stream.push(
            PROBE_STREAM_LOCAL_ID,
            "endpoint.status",
            {
                "endpointId": str(endpoint.key.id),
                "siteId": _field(endpoint, "site_id"),
                "name": _field(endpoint, "name"),
                "status": status,
                "latencyMs": result.latency_ms,
                "statusCode": result.status_code,
                "checkedAt": _now().isoformat(),
            },
        )
    except Exception as exc:  # noqa: BLE001 — 推送失败不能影响状态落库
        Log.warning(f"推送端点状态失败: {exc}")


def _notification_recipients(ctx, endpoint):
    """解析通知接收人；告警规则优先，回落到可见该插件的用户。"""
    rule = ctx.data.repository("AlertRule").list(
        DataQuery(
            filters=(DataFilter("endpoint_id", "eq", str(endpoint.key.id)),),
            page_size=1,
        )
    )
    if rule.records:
        recipients = _load_json(_field(rule.records[0], "recipients"), [])
        user_ids = [int(item) for item in recipients if str(item).isdigit()]
        if user_ids:
            return tuple(sorted(set(user_ids)))
    try:
        response = ctx.users.list_visible(page=1, page_size=100)
        return tuple(int(item.user_id) for item in response.users)
    except Exception:  # noqa: BLE001 — 无接收人不阻断探测
        return ()


def _send_notification(ctx, endpoint, *, title, content, level, idempotency_key):
    """经宿主消息中心投递通知。"""
    user_ids = _notification_recipients(ctx, endpoint)
    if not user_ids:
        Log.warning(f"端点 {_field(endpoint, 'name')} 无通知接收人，已跳过")
        return
    try:
        ctx.messages.send({
            "user_ids": list(user_ids),
            "title": title[:100],
            "content": content[:20000],
            "level": level,
            "idempotency_key": idempotency_key,
        })
    except Exception as exc:  # noqa: BLE001 — 通知失败不能中断探测周期
        Log.warning(f"发送站点观测通知失败: {exc}")


def _notify_down(ctx, endpoint, result):
    """发送故障通知。"""
    site = _site_name(ctx, endpoint)
    _send_notification(
        ctx,
        endpoint,
        title=f"站点故障: {site} - {_field(endpoint, 'name')}",
        content=(
            f"站点: {site}\n"
            f"端点: {_field(endpoint, 'name')}\n"
            f"类型: {_field(endpoint, 'probe_kind')}\n"
            f"原因: {result.error_message or result.error_kind}\n"
            f"状态码: {result.status_code}\n"
            f"时间: {_now().isoformat()}"
        ),
        level="error",
        idempotency_key=f"site_watch:down:{endpoint.key.id}:{int(_now().timestamp() // 60)}",
    )


def _notify_recovery(ctx, endpoint):
    """发送恢复通知；是否发送由告警策略在状态机处判定。"""
    site = _site_name(ctx, endpoint)
    _send_notification(
        ctx,
        endpoint,
        title=f"站点恢复: {site} - {_field(endpoint, 'name')}",
        content=(
            f"站点: {site}\n"
            f"端点: {_field(endpoint, 'name')}\n"
            f"恢复时间: {_now().isoformat()}"
        ),
        level="success",
        idempotency_key=f"site_watch:up:{endpoint.key.id}:{int(_now().timestamp() // 60)}",
    )


def _notify_latency(ctx, endpoint, latency_ms, latency_threshold_ms):
    """发送延迟超阈通知；目标本身可达但响应过慢。"""
    site = _site_name(ctx, endpoint)
    _send_notification(
        ctx,
        endpoint,
        title=f"响应缓慢: {site} - {_field(endpoint, 'name')}",
        content=(
            f"站点: {site}\n"
            f"端点: {_field(endpoint, 'name')}\n"
            f"实测延迟: {latency_ms:.0f}ms\n"
            f"阈值: {int(latency_threshold_ms)}ms\n"
            f"时间: {_now().isoformat()}"
        ),
        level="warning",
        idempotency_key=f"site_watch:latency:{endpoint.key.id}:{int(_now().timestamp() // 60)}",
    )


def _notify_certificate(ctx, endpoint, certificate):
    """发送证书到期预警。"""
    site = _site_name(ctx, endpoint)
    _send_notification(
        ctx,
        endpoint,
        title=f"证书预警: {site} - {_field(endpoint, 'name')}",
        content=(
            f"站点: {site}\n"
            f"端点: {_field(endpoint, 'name')}\n"
            f"剩余天数: {certificate.days_remaining}\n"
            f"签发者: {certificate.issuer}\n"
            f"到期时间: {certificate.not_after_epoch}"
        ),
        level="warning",
        idempotency_key=(
            f"site_watch:cert:{endpoint.key.id}:{certificate.not_after_epoch}"
        ),
    )


def _site_name(ctx, endpoint):
    """读取端点所属站点名称，缺失时用 ID 兜底。"""
    site_id = str(_field(endpoint, "site_id") or "")
    site = ctx.data.repository("Site").get(key=RecordKey(site_id))
    return str(_field(site, "name")) if site is not None else site_id


def _due_endpoints(ctx, now):
    """读取到期需要探测的端点。"""
    repository = ctx.data.repository("Endpoint")
    due = []
    page = 1
    while len(due) < MAX_CYCLE_ENDPOINTS:
        result = repository.list(
            DataQuery(
                filters=(DataFilter("active", "eq", True),),
                ordering=(DataSort("next_check_at", "asc"), DataSort("id", "asc")),
                page=page,
                page_size=100,
            )
        )
        if not result.records:
            break
        for endpoint in result.records:
            next_check = _field(endpoint, "next_check_at")
            if next_check is None:
                due.append(endpoint)
                continue
            parsed = next_check
            if not isinstance(parsed, datetime):
                try:
                    parsed = datetime.fromisoformat(str(parsed).replace("Z", "+00:00"))
                except ValueError:
                    due.append(endpoint)
                    continue
            if ensure_aware_datetime(parsed) <= now:
                due.append(endpoint)
        if page * 100 >= result.total:
            break
        page += 1
    return due[:MAX_CYCLE_ENDPOINTS]


def _maintenance_active(ctx, endpoint):
    """维护窗口内的端点跳过探测与告警。"""
    return _resolve_endpoint_status(endpoint) == STATUS_MAINTENANCE


def _probe_one(ctx, endpoint):
    """探测单个端点并落库；异常收敛为 False 以便本轮继续。"""
    try:
        result = _run_single_probe(ctx, endpoint)
        _apply_probe_result(ctx, endpoint, result)
        return True
    except Exception as exc:  # noqa: BLE001 — 单端点失败不应中断整轮
        Log.warning(f"端点 {_field(endpoint, 'name')} 探测失败: {exc}")
        return False


def probe_cycle(ctx, payload):
    """执行一轮探测；由宿主调度器按 manifest 间隔入队。

    并发数受 ``max_concurrency`` 设置约束。插件沙箱对单次执行有硬超时
    （默认 30 秒），因此整轮用有界槽位流式提交：完成一个补一个，等待
    循环内随时检查 ``PROBE_CYCLE_BUDGET_SECONDS`` 时间预算，超预算立即
    停止提交并等待已提交任务收尾——末尾端点顺延到下一轮，而不是把整轮
    拖垮到沙箱超时。
    """
    started_at = time.monotonic()
    max_concurrency = _int_setting(
        ctx, "max_concurrency", DEFAULT_MAX_CONCURRENCY, minimum=1, maximum=32
    )
    endpoints = [
        item for item in _due_endpoints(ctx, _now()) if not _maintenance_active(ctx, item)
    ]
    checked = skipped = 0
    endpoint_iter = iter(endpoints)
    budget_exhausted = False
    with ThreadPoolExecutor(max_workers=max_concurrency) as pool:
        pending: set = set()

        def _submit_next() -> bool:
            """提交下一个端点；队列排空或预算耗尽时返回 False。"""
            nonlocal budget_exhausted
            if budget_exhausted:
                return False
            if time.monotonic() - started_at >= PROBE_CYCLE_BUDGET_SECONDS:
                budget_exhausted = True
                return False
            endpoint = next(endpoint_iter, None)
            if endpoint is None:
                return False
            pending.add(pool.submit(_probe_one, ctx, endpoint))
            return True

        for _ in range(max_concurrency):
            if not _submit_next():
                break
        while pending:
            done = {future for future in pending if future.done()}
            if not done:
                # 槽位占用中：短暂让出，避免忙等占用沙箱执行时间。
                time.sleep(0.05)
                done = {future for future in pending if future.done()}
            for future in done:
                pending.discard(future)
                if future.result():
                    checked += 1
                else:
                    skipped += 1
            _submit_next()
    Log.info(f"站点观测：本轮探测 {checked} 个端点，跳过 {skipped} 个")
    return {"checked": checked, "skipped": skipped}


def probe_cycle_worker(payload):
    """Worker 入口：在插件沙箱与 SDK 上下文中执行一轮探测。"""
    return probe_cycle(get_context(), payload)


@plugin.audit_action("site_watch.site.create", description="创建被观测站点")
def audit_create_site():
    """声明创建站点审计项。"""
    return None


@plugin.audit_action("site_watch.site.update", description="修改被观测站点")
def audit_update_site():
    """声明更新站点审计项。"""
    return None


@plugin.audit_action("site_watch.site.delete", description="删除被观测站点及其端点")
def audit_delete_site():
    """声明删除站点审计项。"""
    return None


@plugin.audit_action("site_watch.endpoint.create", description="创建被观测端点")
def audit_create_endpoint():
    """声明创建端点审计项。"""
    return None


@plugin.audit_action("site_watch.endpoint.update", description="修改被观测端点")
def audit_update_endpoint():
    """声明更新端点审计项。"""
    return None


@plugin.audit_action("site_watch.endpoint.delete", description="删除被观测端点")
def audit_delete_endpoint():
    """声明删除端点审计项。"""
    return None


@plugin.audit_action(
    "site_watch.alert_rule.create", description="创建告警规则"
)
def audit_create_alert_rule():
    """声明创建告警规则审计项（历史只有写入点无声明）。"""
    return None


@plugin.audit_action(
    "site_watch.alert_rule.update", description="修改告警规则"
)
def audit_update_alert_rule():
    """声明更新告警规则审计项。"""
    return None


@plugin.audit_action(
    "site_watch.alert_rule.delete", description="删除告警规则"
)
def audit_delete_alert_rule():
    """声明删除告警规则审计项。"""
    return None


@plugin.audit_action(
    "site_watch.maintenance_window.toggle", description="切换端点维护窗口"
)
def audit_toggle_maintenance_window():
    """声明切换维护窗口审计项。"""
    return None


@plugin.audit_action(
    "site_watch.probe.batch", description="探测批次结果落库"
)
def audit_probe_batch():
    """声明探测批次审计项（worker 侧聚合写入，非人工操作）。"""
    return None


def _audit(ctx, action, detail):
    """写入插件审计日志。"""
    actor = _actor(ctx)
    if actor is None:
        return
    try:
        # 声明与写入必须归一一致：@plugin.audit_action 不传 module 时注册到
        # 默认命名空间 ``插件:<plugin_id>``，写入侧同样传空串即命中同一条目。
        # （曾出现声明传 "site_watch"、写入传空串的不一致 → 宿主判定
        # "未注册审计项" 并拒绝写入，审计静默丢失。）
        ctx.audit.write(actor["id"], action, "", str(detail)[:500])
    except Exception as exc:  # noqa: BLE001 — 审计失败不应回滚已完成的写入
        Log.warning(f"写入站点观测审计失败: {exc}")


@plugin.frontend_component(
    "page",
    name="SiteWatchPage",
    entry="SiteWatchPage.vue",
    route="/plugins/site_watch/page",
    menu_title="站点观测",
    menu_title_key="plugin.site_watch.menu.title",
    menu_section="operations",
    menu_icon="mdi-web-check",
    menu_order=30,
    required_permission=SITE_VIEW_PERMISSION,
    props={"apiBase": "/api/plugins/site_watch"},
)
def site_watch_page():
    """注册站点观测页面。"""
    return None


@plugin.frontend_component(
    "dashboard",
    name="SiteWatchDashboardWidget",
    entry="SiteWatchDashboardWidget.vue",
    title="站点观测",
    icon="mdi-web-check",
    required_permission=SITE_VIEW_PERMISSION,
    dashboard={
        "description": "实时展示被监控站点在线状态、可用率与端点健康摘要",
        "color": "info",
        "default_size": "medium",
        "min_size": "small",
        "allowed_sizes": ["small", "medium", "large", "wide"],
        "defaultW": 6,
        "defaultH": 4,
        "minW": 4,
        "minH": 3,
        "maxW": 12,
        "maxH": 8,
        "order": 30,
    },
    props={"apiBase": "/api/plugins/site_watch"},
)
def site_watch_dashboard():
    """注册站点观测仪表盘卡片。"""
    return None
