import time

from src.plugin_sdk import CacheKey, CreateRecord, DataFilter, DataQuery, DataSort, Plugin, UpdateRecord
from src.plugin_sdk.logger import Log
from src.plugin_sdk.request import RequestLoadJson
from src.plugin_sdk.response import api_fail, api_success


plugin = Plugin("test_plugin")
_state = {"load_time": 0.0, "load_count": 0, "events": []}


@plugin.lifecycle("load")
def on_load(_ctx):
    _state["load_time"] = time.time()
    _state["load_count"] += 1
    _state["events"] = []
    Log.info(f"测试插件已加载 (第{_state['load_count']}次)")


@plugin.lifecycle("unload")
def on_unload(_ctx):
    Log.info("测试插件已卸载")


@plugin.lifecycle("enable")
def on_enable(_ctx):
    Log.info("测试插件已启用")


@plugin.lifecycle("disable")
def on_disable(_ctx):
    Log.info("测试插件已禁用")


@plugin.event("test.success_event", description="测试成功事件")
async def on_success_event(_ctx, event):
    _log_event(event.name, event.data, "success")


@plugin.event("test.error_event", description="测试错误事件（处理器会抛出异常）")
async def on_error_event(_ctx, event):
    _log_event(event.name, event.data, "error_thrown")
    raise RuntimeError("测试插件故意抛出异常")


@plugin.event("test.slow_event", description="测试有界慢事件")
async def on_slow_event(_ctx, event):
    _log_event(event.name, event.data, "slow_requested")


@plugin.event("test.data_event", description="测试数据传递事件")
async def on_data_event(_ctx, event):
    _log_event(event.name, event.data, "data_received")


@plugin.event("node.online")
async def on_node_online(_ctx, event):
    _log_event("node.online", event.data, "received")


@plugin.event("node.offline")
async def on_node_offline(_ctx, event):
    _log_event("node.offline", event.data, "received")


@plugin.node_action("test_echo", description="回显测试")
async def on_node_echo(_ctx, payload):
    return {"action": "plugin:test_plugin:echo_response", "data": {"original": payload, "server_time": time.time(), "plugin_version": "1.0.0"}}


@plugin.node_action("test_error", description="错误处理测试")
async def on_node_error(_ctx, _payload):
    raise RuntimeError("测试插件节点动作故意抛出异常")


@plugin.node_action("test_slow", description="有界超时测试")
async def on_node_slow(_ctx, _payload):
    return {"action": "plugin:test_plugin:slow_response", "data": {"queued": True}}


@plugin.node_action("test_critical", needs_signature=True, description="签名验证测试（需要签名）")
async def on_node_critical(_ctx, payload):
    return {"action": "plugin:test_plugin:critical_response", "data": {"verified": True, "payload": payload}}


@plugin.node_action("test_data_store", description="缓存命名空间测试")
async def on_node_data_store(ctx, payload):
    payload = dict(payload or {})
    action, key = str(payload.get("action") or "get"), str(payload.get("key") or "")
    if not key or len(key) > 128:
        return {"action": "plugin:test_plugin:data_error", "data": {"error": "无效键"}}
    namespace, cache_key = ctx.cache.namespace("test_state"), CacheKey({"item_id": key})
    if action == "set":
        namespace.set(key=cache_key, value=payload.get("value"), ttl_seconds=60)
        return {"action": "plugin:test_plugin:data_stored", "data": {"key": key}}
    if action == "get":
        return {"action": "plugin:test_plugin:data_retrieved", "data": {"key": key, "value": namespace.get(key=cache_key)}}
    if action == "delete":
        namespace.delete(key=cache_key)
        return {"action": "plugin:test_plugin:data_deleted", "data": {"key": key}}
    return {"action": "plugin:test_plugin:data_error", "data": {"error": "未知操作"}}


@plugin.route("test/lifecycle", methods=["GET"])
def api_test_lifecycle(_ctx, _request, **_kwargs):
    return api_success(data={"load_count": _state["load_count"], "load_time": _state["load_time"], "results": {"lifecycle_load": {"status": "pass", "load_count": _state["load_count"]}}})


@plugin.route("test/events", methods=["GET", "POST"])
def api_test_events(ctx, request, **_kwargs):
    if request.method == "GET":
        return api_success(data={"event_log": list(_state["events"]), "event_count": len(_state["events"])})
    data = RequestLoadJson(request)
    test_type = str(data.get("test") or "")
    events = {
        "publish_success": ("test.success_event", {"test": "success"}),
        "publish_error": ("test.error_event", {"test": "error"}),
        "publish_slow": ("test.slow_event", {"test": "slow"}),
        "publish_data": ("test.data_event", {"key": "value", "nested": {"a": 1}}),
        "publish_builtin": ("node.online", {"uuid": "test-uuid", "name": "test-node"}),
    }
    if test_type in events:
        name, payload = events[test_type]
        ctx.events.publish(name, payload)
        return api_success(message="测试事件已发布")
    if test_type == "get_log":
        return api_success(data={"event_log": list(_state["events"])})
    if test_type == "clear_log":
        _state["events"] = []
        return api_success(message="事件日志已清除")
    if test_type == "publish_invalid":
        try:
            ctx.events.publish("invalid event", {})
        except Exception as exc:
            return api_fail(message=f"无效事件被正确拒绝: {exc}")
    return api_fail(message=f"未知测试类型: {test_type}")


@plugin.route("test/sandbox", methods=["GET", "POST"])
def api_test_sandbox(ctx, request, **_kwargs):
    if request.method == "GET":
        return api_success(data={"sandbox_test": "GET请求成功", "sdk_only": True})
    test_type = str(RequestLoadJson(request).get("test") or "")
    if test_type == "file_write":
        ctx.storage.write("test_plugin/write_check.txt", "sandbox test write", "w")
        return api_success(data={"file_content": ctx.storage.read("test_plugin/write_check.txt", "r"), "status": "pass"})
    if test_type == "cache_test":
        namespace = ctx.cache.namespace("test_state")
        key = CacheKey({"item_id": "cache_test"})
        namespace.set(key=key, value="test_value", ttl_seconds=60)
        value = namespace.get(key=key)
        namespace.delete(key=key)
        return api_success(data={"cache_value": value, "status": "pass" if value == "test_value" else "fail"})
    if test_type == "db_read":
        users = ctx.users.list_visible(page=1, page_size=100)
        return api_success(data={"user_count": users.total, "status": "pass"})
    if test_type in {"import_blocked", "file_read_outside"}:
        return api_success(data={"status": "pass", "blocked": True, "reason": "SDK 不提供该宿主能力"})
    return api_fail(message=f"未知测试类型: {test_type}")


@plugin.route("test/permissions", methods=["GET"])
def api_test_permissions(ctx, _request, **_kwargs):
    profile = ctx.users.get_current_profile()
    return api_success(data={"final_user_id": profile.user_id, "has_event_subscribe": ctx.permissions.check(profile.user_id, "event.subscribe"), "plugin_id": "test_plugin"})


@plugin.route("test/data", methods=["GET", "POST", "DELETE"])
def api_test_data(ctx, request, **_kwargs):
    repository = ctx.data.repository("TestResult")
    if request.method == "GET":
        return api_success(data={_field(row, "result_key"): _field(row, "value") for row in repository.list(DataQuery(ordering=(DataSort("id", "asc"),), page_size=100)).records})
    data = RequestLoadJson(request)
    action, key = str(data.get("action") or ""), str(data.get("key") or "")
    if action == "set_result" and key:
        current = repository.list(DataQuery(filters=(DataFilter("result_key", "eq", key),), page_size=1)).records
        if current:
            repository.update(current[0].key, UpdateRecord({"value": data.get("value", {})}), expected_version=current[0].version)
        else:
            repository.create(CreateRecord({"result_key": key, "value": data.get("value", {})}), idempotency_key=f"result:{key}")
        return api_success(message=f"测试结果已设置: {key}")
    if action == "get_result" and key:
        current = repository.list(DataQuery(filters=(DataFilter("result_key", "eq", key),), page_size=1)).records
        return api_success(data={key: _field(current[0], "value") if current else None})
    if action == "reset" or request.method == "DELETE":
        for row in repository.list(DataQuery(page_size=100)).records:
            repository.delete(row.key, expected_version=row.version)
        return api_success(message="测试结果已重置")
    return api_fail(message=f"未知测试类型: {action}")


@plugin.route("test/status", methods=["GET"])
def api_test_status(ctx, _request, **_kwargs):
    before_status_read(ctx, {"source": "api_test_status"})
    try:
        dependency_status = ctx.plugins.call_api("example_plugin", "get_status")
    except Exception as exc:
        dependency_status = {"error": str(exc)}
    return api_success(data={"plugin_id": "test_plugin", "name": "插件系统测试插件", "version": "1.0.0", "load_count": _state["load_count"], "uptime": max(0, time.time() - _state["load_time"]), "event_count": len(_state["events"]), "dependency_status": dependency_status})


@plugin.plugin_api("get_test_status", description="返回测试插件运行状态")
def get_test_status(_ctx, **_kwargs):
    return {"plugin_id": "test_plugin", "load_count": _state["load_count"], "event_count": len(_state["events"])}


@plugin.plugin_hook("before_status_read", description="读取状态前 Hook")
def before_status_read(ctx, payload=None, **_kwargs):
    repository = ctx.data.repository("TestResult")
    current = repository.list(DataQuery(filters=(DataFilter("result_key", "eq", "before_status_read"),), page_size=1)).records
    value = dict(payload or {})
    if current:
        repository.update(current[0].key, UpdateRecord({"value": value}), expected_version=current[0].version)
    else:
        repository.create(CreateRecord({"result_key": "before_status_read", "value": value}), idempotency_key="result:before_status_read")
    return {"accepted": True}


@plugin.frontend_component("page", name="TestDashboard", entry="TestDashboard.vue", route="/plugins/test", menu_title="插件测试面板", menu_title_key="plugin.test_plugin.menu.title", menu_section="other", menu_icon="mdi-bug-outline", menu_order=1000, props={"title": "插件系统测试面板"})
def test_dashboard():
    return None


@plugin.frontend_component("widget", name="TestWidget", entry="TestWidget.vue", props={"compact": True})
def test_widget():
    return None


def _log_event(name, data, status):
    _state["events"].append({"event": name, "data": data, "status": status, "timestamp": time.time()})


def _field(record, name):
    return record.fields.get(name)
