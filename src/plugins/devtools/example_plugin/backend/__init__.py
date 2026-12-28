"""示例插件后端，演示插件 SDK 的各类声明形态。

覆盖生命周期钩子、事件订阅与处理、节点动作、API 路由、插件间 API、插件
Hook、幂等计数仓储与缓存命名空间，以及前端页面声明，供插件开发者参考。
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

from src.plugin_sdk import (
    CacheKey,
    CreateRecord,
    DataFilter,
    DataQuery,
    DataSort,
    PageDTO,
    Plugin,
    RelationPath,
    UpdateRecord,
)


plugin = Plugin("example_plugin")

_COUNTER_KEY = "global"
_COUNTER_CACHE_KEY = CacheKey({"scope": "global"})


@plugin.lifecycle("load")
def on_load(ctx):
    """插件加载时记录日志。

    Args:
        ctx: 插件宿主上下文。
    """
    ctx.log.info("示例插件已加载")


@plugin.lifecycle("unload")
def on_unload(ctx):
    """插件卸载时记录日志。

    Args:
        ctx: 插件宿主上下文。
    """
    ctx.log.info("示例插件已卸载")


@plugin.lifecycle("enable")
def on_enable(ctx):
    """插件启用时记录日志。

    Args:
        ctx: 插件宿主上下文。
    """
    ctx.log.info("示例插件已启用")


@plugin.lifecycle("disable")
def on_disable(ctx):
    """插件禁用时记录日志。

    Args:
        ctx: 插件宿主上下文。
    """
    ctx.log.info("示例插件已禁用")


@plugin.event("example:custom_event", description="示例插件自定义事件")
@plugin.handler("on_custom_event")
async def on_custom_event(ctx, event):
    """处理自定义事件：按事件摘要幂等累加计数并刷新缓存快照。

    Args:
        ctx: 插件宿主上下文。
        event: 已冻结的事件 DTO，含名称、载荷、来源插件与时间戳。
    """
    event_name = event.name
    event_data = _normalise_event_data(event.data)
    if not ctx.settings.get("enabled", True):
        return
    plugin_before_counter_update(ctx, {"event": event_name, "data": event_data})
    snapshot = _record_event(ctx, event_name, event_data, event.source_plugin, event.timestamp)
    ctx.cache.namespace("counter_state").set(
        key=_COUNTER_CACHE_KEY,
        value={"counter": snapshot["counter"], "events": snapshot["events"]},
        ttl_seconds=60,
    )
    ctx.log.info("示例插件收到自定义事件", event=event_name, data=event_data)


@plugin.event("node.online")
@plugin.handler("on_node_online")
async def on_node_online(ctx, event):
    """处理节点上线事件，仅记录日志。

    Args:
        ctx: 插件宿主上下文。
        event: 已冻结的事件 DTO。
    """
    ctx.log.info("示例插件收到节点上线事件", data=event.data)


@plugin.event("node.offline")
@plugin.handler("on_node_offline")
async def on_node_offline(ctx, event):
    """处理节点下线事件，仅记录日志。

    Args:
        ctx: 插件宿主上下文。
        event: 已冻结的事件 DTO。
    """
    ctx.log.info("示例插件收到节点下线事件", data=event.data)


@plugin.node_action("ping", description="测试节点连通性")
@plugin.handler("on_node_ping")
async def on_node_ping(ctx, payload):
    """响应节点 ping，用于验证节点动作通道连通性。

    Args:
        ctx: 插件宿主上下文。
        payload: 节点上行载荷。

    Returns:
        含 pong 动作名与回显消息的响应字典。
    """
    ctx.log.info("示例插件收到节点 ping", payload=payload)
    return {"action": "plugin:example_plugin:pong", "data": {"message": "pong"}}


@plugin.node_action("get_custom_data", description="获取自定义数据")
@plugin.handler("on_node_get_custom_data")
async def on_node_get_custom_data(ctx, payload):
    """向节点返回当前计数快照。

    Args:
        ctx: 插件宿主上下文。
        payload: 节点上行载荷。

    Returns:
        含自定义数据动作名与计数快照的响应字典。
    """
    ctx.log.info("示例插件收到获取自定义数据请求", payload=payload)
    return {"action": "plugin:example_plugin:custom_data", "data": _counter_snapshot(ctx)}


@plugin.audit_action("访问示例接口", module="API", description="用户访问示例插件接口")
@plugin.route("hello", methods=["GET"], required_permission="plugin.manage")
@plugin.handler("api_hello")
def api_hello(ctx, request):
    """示例问候接口：读取当前用户身份并写入审计。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求，本视图未使用。

    Returns:
        含问候语与当前用户摘要的成功响应。
    """
    _ = request
    profile = ctx.users.get_current_profile()
    ctx.audit.write(profile.user_id, "访问示例接口", "API", "hello")
    return ctx.http.success({
        "message": "Hello from Example Plugin!",
        "user": {"id": profile.user_id, "username": profile.username},
    })


@plugin.route("data", methods=["GET", "POST"], required_permission="plugin.manage")
@plugin.handler("api_get_data")
def api_get_data(ctx, request):
    """返回当前计数快照。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求，本视图未使用。

    Returns:
        含计数与近期事件的成功响应。
    """
    _ = request
    return ctx.http.success(_counter_snapshot(ctx))


@plugin.plugin_api("get_status", description="返回示例插件运行状态")
@plugin.handler("plugin_get_status")
def plugin_get_status(ctx):
    """供其它插件调用的状态查询接口。

    Args:
        ctx: 插件宿主上下文。

    Returns:
        含插件 id、版本、计数与事件数的字典。
    """
    snapshot = _counter_snapshot(ctx)
    return {
        "plugin_id": ctx.plugin_id,
        "version": "1.0.0",
        "counter": snapshot["counter"],
        "events": snapshot["events"],
    }


@plugin.plugin_hook("before_counter_update", description="计数更新前 Hook")
@plugin.handler("plugin_before_counter_update")
def plugin_before_counter_update(ctx, payload=None):
    """计数更新前的扩展点，演示插件 Hook 的调用与回执形态。

    Args:
        ctx: 插件宿主上下文。
        payload: 调用方传入的载荷。

    Returns:
        含受理标记与透传载荷的字典。
    """
    ctx.log.info("示例插件计数更新前 Hook", payload=payload or {})
    return {"accepted": True, "payload": payload or {}}


def _counter_record(repository):
    """读取全局计数记录。

    Args:
        repository: 计数仓储。

    Returns:
        计数记录；不存在时返回 None。
    """
    result = repository.list(DataQuery(
        filters=(DataFilter("counter_key", "eq", _COUNTER_KEY),),
        ordering=(DataSort("id"),),
        page_size=1,
    ))
    return result.records[0] if result.records else None


def _event_digest(event_name: str, event_data: Mapping[str, object], source_plugin: str, timestamp: object) -> str:
    """由事件四要素计算稳定摘要，作为幂等键。

    Args:
        event_name: 事件名称。
        event_data: 事件载荷。
        source_plugin: 来源插件 id。
        timestamp: 事件时间戳。

    Returns:
        摘要的十六进制字符串。
    """
    encoded = json.dumps(
        {
            "event": str(event_name),
            "payload": dict(event_data),
            "source_plugin": str(source_plugin or ""),
            "timestamp": timestamp,
        },
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _normalise_event_data(value: object) -> dict[str, object]:
    """归一化事件载荷并限制其体积。

    Args:
        value: 原始载荷。

    Returns:
        键转为字符串后的载荷副本。

    Raises:
        ValueError: 载荷不是映射，或序列化后超过 4096 字节。
    """
    if not isinstance(value, Mapping):
        raise ValueError("示例事件载荷必须是对象")
    normalised = {str(key): item for key, item in value.items()}
    encoded = json.dumps(normalised, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(encoded) > 4096:
        raise ValueError("示例事件载荷过大")
    return normalised


def _record_event(ctx, event_name: str, event_data: Mapping[str, object], source_plugin: str, timestamp: object) -> dict[str, object]:
    """在单个事务内幂等记录事件并累加计数。

    Args:
        ctx: 插件宿主上下文。
        event_name: 事件名称。
        event_data: 归一化后的事件载荷。
        source_plugin: 来源插件 id。
        timestamp: 事件时间戳。

    Returns:
        计数快照字典；摘要已存在时直接返回当前快照，不重复累加。
    """
    digest = _event_digest(event_name, event_data, source_plugin, timestamp)
    with ctx.data.transaction() as transaction:
        counters = transaction.repository("ExampleCounter")
        events = transaction.repository("ExampleCounterEvent")
        counter = _counter_record(counters)
        existing_events = events.list(DataQuery(
            filters=(DataFilter("idempotency_key", "eq", digest),),
            ordering=(DataSort("id"),),
            page_size=1,
        ))
        if existing_events.records:
            return _counter_snapshot_from_record(counters, counter)
        if counter is None:
            counter = counters.create(
                CreateRecord({"counter_key": _COUNTER_KEY, "count": 1}),
                idempotency_key="example-counter:global",
            )
        else:
            counter = counters.update(
                counter.key,
                UpdateRecord({"count": int(counter.fields["count"]) + 1}),
                expected_version=counter.version,
            )
        events.create(
            CreateRecord({
                "counter_id": str(counter.key.id),
                "event_name": str(event_name),
                "payload": dict(event_data),
            }),
            idempotency_key=digest,
        )
        return _counter_snapshot_from_record(counters, counter)


def _counter_snapshot_from_record(counters, counter) -> dict[str, object]:
    """由计数记录与其反向事件关系组装快照。

    Args:
        counters: 计数仓储。
        counter: 计数记录；None 表示尚无计数。

    Returns:
        含 ``counter``、``events`` 与 ``recent_events`` 的快照字典。
    """
    if counter is None:
        return {"counter": 0, "events": 0, "recent_events": []}
    related = counters.related(
        counter.key,
        relation="events",
        query=DataQuery(ordering=(DataSort("created_at", "desc"), DataSort("id", "desc")), page_size=20),
    )
    if not isinstance(related, PageDTO):
        return {"counter": int(counter.fields["count"]), "events": 0, "recent_events": []}
    return {
        "counter": int(counter.fields["count"]),
        "events": related.total,
        "recent_events": [
            {
                "name": str(record.fields["event_name"]),
                "payload": dict(record.fields["payload"]),
            }
            for record in related.records
        ],
    }


def _counter_snapshot(ctx) -> dict[str, object]:
    """读取计数快照，并在缓存与数据库不一致时重建缓存。

    Args:
        ctx: 插件宿主上下文。

    Returns:
        快照字典，附 ``cache_rebuilt`` 标记本次是否重建了缓存。
    """
    counters = ctx.data.repository("ExampleCounter")
    snapshot = _counter_snapshot_from_record(counters, _counter_record(counters))
    cached = ctx.cache.namespace("counter_state").get(key=_COUNTER_CACHE_KEY, default=None)
    if isinstance(cached, Mapping) and cached.get("counter") == snapshot["counter"]:
        snapshot["cache_rebuilt"] = False
        return snapshot
    ctx.cache.namespace("counter_state").set(
        key=_COUNTER_CACHE_KEY,
        value={"counter": snapshot["counter"], "events": snapshot["events"]},
        ttl_seconds=60,
    )
    snapshot["cache_rebuilt"] = True
    return snapshot


@plugin.frontend_component(
    "page",
    name="ExamplePage",
    entry="ExamplePage.vue",
    route="/plugins/example",
    menu_title="示例插件",
    # 菜单声明规范示范：显式分组 + i18n 标题 key（语言包见 frontend/i18n/）
    menu_title_key="plugin.example_plugin.menu.title",
    menu_section="other",
    menu_icon="mdi-puzzle-outline",
    menu_order=999,
    props={"title": "示例插件页面"},
)
def frontend_example_page():
    """注册示例插件页面与菜单入口。"""
    return None
