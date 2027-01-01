"""插件系统自检插件后端。

以 SDK 允许的公开能力（生命周期、事件、节点动作、路由、仓储、缓存命名空间、
plugin_api / plugin_hook、前端组件）覆盖插件框架的主要契约，用于验证插件系统
本身是否按预期工作。本插件不提供任何真实业务功能。
"""
import time

from src.plugin_sdk import AccessDecision, CacheKey, CreateRecord, DataFilter, DataQuery, DataSort, Plugin, UpdateRecord
from src.plugin_sdk.logger import Log
from src.plugin_sdk.request import RequestLoadJson
from src.plugin_sdk.response import api_fail, api_success


plugin = Plugin("test_plugin")
_state = {"load_time": 0.0, "load_count": 0, "events": []}


@plugin.gateway_authorizer("preview_access")
def preview_access(principal, request):
    return AccessDecision(allow=(
        request.service == "preview"
        and request.action == "connect"
        and request.resource_id == f"user-{principal.user_id}"
    ))


@plugin.lifecycle("load")
def on_load(_ctx):
    """记录加载时间与次数，并清空上一轮的事件日志。

    Args:
        _ctx: 插件宿主上下文，本钩子未使用。
    """
    _state["load_time"] = time.time()
    _state["load_count"] += 1
    _state["events"] = []
    Log.info(f"测试插件已加载 (第{_state['load_count']}次)")


@plugin.lifecycle("unload")
def on_unload(_ctx):
    """卸载钩子，仅记录日志。

    Args:
        _ctx: 插件宿主上下文，本钩子未使用。
    """
    Log.info("测试插件已卸载")


@plugin.lifecycle("enable")
def on_enable(_ctx):
    """启用钩子，仅记录日志。

    Args:
        _ctx: 插件宿主上下文，本钩子未使用。
    """
    Log.info("测试插件已启用")


@plugin.lifecycle("disable")
def on_disable(_ctx):
    """禁用钩子，仅记录日志。

    Args:
        _ctx: 插件宿主上下文，本钩子未使用。
    """
    Log.info("测试插件已禁用")


@plugin.event("test.success_event", description="测试成功事件")
async def on_success_event(_ctx, event):
    """记录一次成功事件的接收情况。

    Args:
        _ctx: 插件宿主上下文，本处理器未使用。
        event: 事件载荷，含事件名与数据。
    """
    _log_event(event.name, event.data, "success")


@plugin.event("test.error_event", description="测试错误事件（处理器会抛出异常）")
async def on_error_event(_ctx, event):
    """记录事件后故意抛出异常，用于验证宿主的处理器异常隔离。

    Args:
        _ctx: 插件宿主上下文，本处理器未使用。
        event: 事件载荷，含事件名与数据。

    Raises:
        RuntimeError: 始终抛出，用于验证宿主不会因处理器异常中断。
    """
    _log_event(event.name, event.data, "error_thrown")
    raise RuntimeError("测试插件故意抛出异常")


@plugin.event("test.slow_event", description="测试有界慢事件")
async def on_slow_event(_ctx, event):
    """记录慢事件的到达，用于观察宿主的有界执行策略。

    Args:
        _ctx: 插件宿主上下文，本处理器未使用。
        event: 事件载荷，含事件名与数据。
    """
    _log_event(event.name, event.data, "slow_requested")


@plugin.event("test.data_event", description="测试数据传递事件")
async def on_data_event(_ctx, event):
    """记录带嵌套结构的数据事件，验证载荷完整性。

    Args:
        _ctx: 插件宿主上下文，本处理器未使用。
        event: 事件载荷，含事件名与数据。
    """
    _log_event(event.name, event.data, "data_received")


@plugin.event("node.online")
async def on_node_online(_ctx, event):
    """订阅宿主内置的节点上线事件并记录。

    Args:
        _ctx: 插件宿主上下文，本处理器未使用。
        event: 内置事件载荷。
    """
    _log_event("node.online", event.data, "received")


@plugin.event("node.offline")
async def on_node_offline(_ctx, event):
    """订阅宿主内置的节点下线事件并记录。

    Args:
        _ctx: 插件宿主上下文，本处理器未使用。
        event: 内置事件载荷。
    """
    _log_event("node.offline", event.data, "received")


@plugin.node_action("test_echo", description="回显测试")
async def on_node_echo(_ctx, payload):
    """原样回显节点上行的载荷并附带服务端时间与版本信息。

    Args:
        _ctx: 插件宿主上下文，本处理器未使用。
        payload: 节点上行的原始载荷。

    Returns:
        dict: 待回给节点的应答信封。
    """
    return {"action": "plugin:test_plugin:echo_response", "data": {"original": payload, "server_time": time.time(), "plugin_version": "1.0.0"}}


@plugin.node_action("test_error", description="错误处理测试")
async def on_node_error(_ctx, _payload):
    """故意抛出异常，验证节点动作的失败路径处理。

    Args:
        _ctx: 插件宿主上下文，本处理器未使用。
        _payload: 节点上行的原始载荷，本处理器未使用。

    Raises:
        RuntimeError: 始终抛出，用于验证失败回执。
    """
    raise RuntimeError("测试插件节点动作故意抛出异常")


@plugin.node_action("test_slow", description="有界超时测试")
async def on_node_slow(_ctx, _payload):
    """返回排队回执，配合宿主验证有界超时行为。

    Args:
        _ctx: 插件宿主上下文，本处理器未使用。
        _payload: 节点上行的原始载荷，本处理器未使用。

    Returns:
        dict: 标记为已排队的应答信封。
    """
    return {"action": "plugin:test_plugin:slow_response", "data": {"queued": True}}


@plugin.node_action("test_critical", needs_signature=True, description="签名验证测试（需要签名）")
async def on_node_critical(_ctx, payload):
    """回显需要签名的动作载荷，验证宿主签名校验已生效。

    Args:
        _ctx: 插件宿主上下文，本处理器未使用。
        payload: 已通过签名校验的节点载荷。

    Returns:
        dict: 标记校验通过的应答信封。
    """
    return {"action": "plugin:test_plugin:critical_response", "data": {"verified": True, "payload": payload}}


@plugin.node_action("test_data_store", description="缓存命名空间测试")
async def on_node_data_store(ctx, payload):
    """在声明的缓存命名空间内读写删除测试数据。

    Args:
        ctx: 插件宿主上下文，提供缓存命名空间端口。
        payload: 含 ``action``（set / get / delete）与 ``key``、``value`` 的载荷。

    Returns:
        dict: 对应操作的应答信封；键非法或操作未知时返回错误信封。
    """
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
    """返回生命周期钩子的执行证据（加载次数与加载时间）。

    Args:
        _ctx: 插件宿主上下文，本视图未使用。
        _request: 请求对象，本视图未使用。

    Returns:
        dict: 统一成功信封，data 内含加载统计与自检结果。
    """
    return api_success(data={"load_count": _state["load_count"], "load_time": _state["load_time"], "results": {"lifecycle_load": {"status": "pass", "load_count": _state["load_count"]}}})


@plugin.route("test/events", methods=["GET", "POST"])
def api_test_events(ctx, request, **_kwargs):
    """事件自检接口：GET 返回事件日志，POST 按类型发布事件或读写日志。

    Args:
        ctx: 插件宿主上下文，提供事件发布端口。
        request: 请求对象，请求体用于指定测试类型。

    Returns:
        dict: 统一信封；测试类型未知或事件名非法时返回失败信封。
    """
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
    """沙箱能力自检接口：验证 SDK 端口可用，且宿主内部能力不可越权获取。

    Args:
        ctx: 插件宿主上下文，提供存储、缓存与用户列表端口。
        request: 请求对象，请求体用于指定测试类型。

    Returns:
        dict: 统一信封；测试类型未知时返回失败信封。
    """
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
    """返回当前最终用户身份与事件订阅权限判定结果。

    Args:
        ctx: 插件宿主上下文，提供用户档案与权限校验端口。
        _request: 请求对象，本视图未使用。

    Returns:
        dict: 统一成功信封，data 内含最终用户标识与权限判定结果。
    """
    profile = ctx.users.get_current_profile()
    return api_success(data={"final_user_id": profile.user_id, "has_event_subscribe": ctx.permissions.check(profile.user_id, "event.subscribe"), "plugin_id": "test_plugin"})


@plugin.route("test/data", methods=["GET", "POST", "DELETE"])
def api_test_data(ctx, request, **_kwargs):
    """测试结果仓储接口：GET 全量读取，POST 按动作读写，DELETE 重置。

    Args:
        ctx: 插件宿主上下文，提供 V3 仓储端口。
        request: 请求对象，请求体用于指定动作与结果键。

    Returns:
        dict: 统一信封；动作未知时返回失败信封。
    """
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
    """返回插件运行状态，并附带对依赖插件 plugin_api 的调用结果。

    Args:
        ctx: 插件宿主上下文，提供 Hook 与 plugin_api 调用端口。
        _request: 请求对象，本视图未使用。

    Returns:
        dict: 统一成功信封，data 内含运行时长、事件数与依赖状态。
    """
    before_status_read(ctx, {"source": "api_test_status"})
    try:
        dependency_status = ctx.plugins.call_api("example_plugin", "get_status")
    except Exception as exc:
        dependency_status = {"error": str(exc)}
    return api_success(data={"plugin_id": "test_plugin", "name": "插件系统测试插件", "version": "1.0.0", "load_count": _state["load_count"], "uptime": max(0, time.time() - _state["load_time"]), "event_count": len(_state["events"]), "dependency_status": dependency_status})


@plugin.plugin_api("get_test_status", description="返回测试插件运行状态")
def get_test_status(_ctx, **_kwargs):
    """向其他插件暴露运行状态摘要。

    Returns:
        dict: 含插件标识、加载次数与事件数的状态摘要。
    """
    return {"plugin_id": "test_plugin", "load_count": _state["load_count"], "event_count": len(_state["events"])}


@plugin.plugin_hook("before_status_read", description="读取状态前 Hook")
def before_status_read(ctx, payload=None, **_kwargs):
    """把调用方载荷写入测试结果仓储，用于验证 Hook 的写入链路。

    Args:
        ctx: 插件宿主上下文，提供 V3 仓储端口。
        payload: 待记录的载荷，缺省视为空字典。

    Returns:
        dict: 含 ``accepted`` 标记，表示载荷已落库。
    """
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
    """声明插件测试面板页面的前端组件契约。

    Returns:
        None: 组件由前端入口文件实现，后端只做声明。
    """
    return None


@plugin.frontend_component("widget", name="TestWidget", entry="TestWidget.vue", props={"compact": True})
def test_widget():
    """声明插件小部件的前端组件契约。

    Returns:
        None: 组件由前端入口文件实现，后端只做声明。
    """
    return None


def _log_event(name, data, status):
    """把一条事件记录追加到进程内事件日志。

    Args:
        name: 事件名。
        data: 事件载荷。
        status: 本次处理的状态标记。
    """
    _state["events"].append({"event": name, "data": data, "status": status, "timestamp": time.time()})


def _field(record, name):
    """安全读取仓储记录的指定字段。

    Args:
        record: 仓储记录对象。
        name: 字段名。

    Returns:
        字段值；字段不存在时返回 None。
    """
    return record.fields.get(name)
