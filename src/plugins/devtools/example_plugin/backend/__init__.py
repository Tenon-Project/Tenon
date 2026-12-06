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
    ctx.log.info("示例插件已加载")


@plugin.lifecycle("unload")
def on_unload(ctx):
    ctx.log.info("示例插件已卸载")


@plugin.lifecycle("enable")
def on_enable(ctx):
    ctx.log.info("示例插件已启用")


@plugin.lifecycle("disable")
def on_disable(ctx):
    ctx.log.info("示例插件已禁用")


@plugin.event("example:custom_event", description="示例插件自定义事件")
@plugin.handler("on_custom_event")
async def on_custom_event(ctx, event):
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
    ctx.log.info("示例插件收到节点上线事件", data=event.data)


@plugin.event("node.offline")
@plugin.handler("on_node_offline")
async def on_node_offline(ctx, event):
    ctx.log.info("示例插件收到节点下线事件", data=event.data)


@plugin.node_action("ping", description="测试节点连通性")
@plugin.handler("on_node_ping")
async def on_node_ping(ctx, payload):
    ctx.log.info("示例插件收到节点 ping", payload=payload)
    return {"action": "plugin:example_plugin:pong", "data": {"message": "pong"}}


@plugin.node_action("get_custom_data", description="获取自定义数据")
@plugin.handler("on_node_get_custom_data")
async def on_node_get_custom_data(ctx, payload):
    ctx.log.info("示例插件收到获取自定义数据请求", payload=payload)
    return {"action": "plugin:example_plugin:custom_data", "data": _counter_snapshot(ctx)}


@plugin.audit_action("访问示例接口", module="API", description="用户访问示例插件接口")
@plugin.route("hello", methods=["GET"], required_permission="plugin.manage")
@plugin.handler("api_hello")
def api_hello(ctx, request):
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
    _ = request
    return ctx.http.success(_counter_snapshot(ctx))


@plugin.plugin_api("get_status", description="返回示例插件运行状态")
@plugin.handler("plugin_get_status")
def plugin_get_status(ctx):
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
    ctx.log.info("示例插件计数更新前 Hook", payload=payload or {})
    return {"accepted": True, "payload": payload or {}}


def _counter_record(repository):
    result = repository.list(DataQuery(
        filters=(DataFilter("counter_key", "eq", _COUNTER_KEY),),
        ordering=(DataSort("id"),),
        page_size=1,
    ))
    return result.records[0] if result.records else None


def _event_digest(event_name: str, event_data: Mapping[str, object], source_plugin: str, timestamp: object) -> str:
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
    if not isinstance(value, Mapping):
        raise ValueError("示例事件载荷必须是对象")
    normalised = {str(key): item for key, item in value.items()}
    encoded = json.dumps(normalised, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(encoded) > 4096:
        raise ValueError("示例事件载荷过大")
    return normalised


def _record_event(ctx, event_name: str, event_data: Mapping[str, object], source_plugin: str, timestamp: object) -> dict[str, object]:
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
    return None
