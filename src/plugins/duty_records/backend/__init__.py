"""值班记录插件后端。

职责边界：

- 值班签到记录的持久化走插件私有数据仓储（``ctx.data``），并以「用户 + 日期」
  作为幂等键避免同日重复签到；
- 列表与值班表按权限分流：无管理权限的用户只能看到自己的记录；
- 代签必须持有管理权限，且目标用户须在可见范围内；
- 时间统一按部署时区解析后转 UTC 输出。
"""
from datetime import datetime, timezone
import calendar

from src.plugin_sdk import CreateRecord, DataFilter, DataQuery, DataSort, Plugin
from src.plugin_sdk.logger import Log
from src.plugin_sdk.request import RequestLoadJson, RequestLoadQuery
from src.plugin_sdk.response import api_error, api_fail, api_success, i18n_text
from src.plugin_sdk.messages import MSG_JSON_PARSE_FAILED, MSG_PERMISSION_DENIED, MSG_REQUEST_INVALID
from src.plugin_sdk.time import ensure_aware_datetime, system_now


DUTY_RECORDS_VIEW_PERMISSION = "plugin.duty_records.view"
DUTY_RECORDS_MANAGE_PERMISSION = "plugin.duty_records.manage"

plugin = Plugin("duty_records")


@plugin.lifecycle("load")
def on_load(_ctx):
    """插件加载时记录日志。

    Args:
        _ctx: 插件宿主上下文，本钩子未使用。
    """
    Log.info("值班记录插件已加载")


@plugin.route("records", methods=["GET"], required_permission=DUTY_RECORDS_VIEW_PERMISSION)
def api_get_list(ctx, request, **_kwargs):
    """分页查询值班记录；无管理权限时只返回本人记录。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求，支持 ``page``/``pageSize`` 查询参数。

    Returns:
        统一响应信封：含记录列表、总条数与分页信息；身份不可用时返回错误。
    """
    _, page, page_size = _list_query(request)
    actor = _current_user(ctx)
    if actor is None:
        return _identity_error()
    can_manage = _can_manage(ctx, actor["id"])
    filters = () if can_manage else (DataFilter("target_user_id", "eq", actor["id"]),)
    records = ctx.data.repository("Record").list(DataQuery(
        filters=filters, ordering=(DataSort("id", "desc"),), page=page, page_size=page_size,
    ))
    summaries = _summaries(ctx, tuple(_record_field(record, "target_user_id") for record in records.records) + tuple(
        _record_field(record, "init_user_id") for record in records.records
    ))
    return api_success(data={
        "list": [_record_to_list_item(record, summaries) for record in records.records],
        "maxPage": max(1, (records.total + page_size - 1) // page_size),
        "totalCount": records.total,
        "page": page,
        "pageSize": page_size,
    })


@plugin.route("users", methods=["GET"], required_permission=DUTY_RECORDS_VIEW_PERMISSION)
def api_users(ctx, _request, **_kwargs):
    """列出当前用户可见的用户摘要，供代签选择器使用。

    Args:
        ctx: 插件宿主上下文。
        _request: HTTP 请求，本视图未使用。

    Returns:
        统一响应信封：含用户 id、用户名、真实姓名与头像；不可见时返回错误。
    """
    try:
        users = []
        page = 1
        while True:
            response = ctx.users.list_visible(page=page, page_size=500)
            users.extend(response.users)
            if not response.users or len(users) >= response.total:
                break
            page += 1
    except Exception:
        return _identity_error()
    return api_success(data=[
        {"id": user.user_id, "userName": user.username, "realName": user.real_name, "avatar": user.avatar}
        for user in users
    ])


@plugin.route("duty", methods=["GET"], required_permission=DUTY_RECORDS_VIEW_PERMISSION)
def api_get_duty(ctx, request, **_kwargs):
    """按月份返回值班表；无管理权限时只返回本人值班。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求，需含 ``year_and_month`` 查询参数（形如 ``2026-07``）。

    Returns:
        统一响应信封：含值班人头像、姓名与起止时间；参数缺失或非法返回 400。
    """
    query = RequestLoadQuery(request)
    year_and_month = query.get("year_and_month")
    if year_and_month is None:
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"), http_status=400)
    try:
        start_time, end_time = _year_month_to_range(year_and_month)
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"), http_status=400)
    actor = _current_user(ctx)
    if actor is None:
        return _identity_error()
    can_manage = _can_manage(ctx, actor["id"])
    filters = [
        DataFilter("start_time", "gte", start_time), DataFilter("end_time", "lte", end_time),
        DataFilter("type", "eq", 0), DataFilter("status", "eq", 1),
    ]
    if not can_manage:
        filters.append(DataFilter("target_user_id", "eq", actor["id"]))
    records = []
    page = 1
    repository = ctx.data.repository("Record")
    while True:
        batch = repository.list(DataQuery(
            filters=tuple(filters), ordering=(DataSort("start_time", "asc"), DataSort("id", "asc")),
            page=page, page_size=100,
        ))
        records.extend(batch.records)
        if not batch.records or len(records) >= batch.total:
            break
        page += 1
    counts: dict[tuple[object, object, object], int] = {}
    for record in records:
        key = (_record_field(record, "start_time"), _record_field(record, "end_time"), _record_field(record, "target_user_id"))
        counts[key] = counts.get(key, 0) + 1
    summaries = _summaries(ctx, tuple(_record_field(record, "target_user_id") for record in records))
    result = []
    for record in records:
        target_id = _record_field(record, "target_user_id")
        key = (_record_field(record, "start_time"), _record_field(record, "end_time"), target_id)
        if counts[key] > 15:
            continue
        user = summaries.get(target_id, {})
        result.append({
            "userId": target_id,
            "pic": user.get("avatar"),
            "title": user.get("realName") or user.get("userName"),
            "start": _format_datetime(_record_field(record, "start_time")),
            "end": _format_datetime(_record_field(record, "end_time")),
        })
    return api_success(data=result)


@plugin.route("checkin", methods=["GET", "POST"], required_permission=DUTY_RECORDS_VIEW_PERMISSION)
def api_checkin(ctx, request, **_kwargs):
    """查询或提交值班签到。

    GET 返回当天签到状态；POST 写入签到记录，代签需要管理权限，且目标用户
    必须可见。同一天重复签到按幂等处理，不产生第二条记录。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求；POST 载荷可含 ``userId`` 与 ``timestamp``。

    Returns:
        统一响应信封：含签到记录与 ``can_manage`` 标记；身份不可用、越权代签、
        目标用户不可见或时间格式错误时返回对应错误。
    """
    actor = _current_user(ctx)
    if actor is None:
        return _identity_error()
    actor_id = actor["id"]
    can_manage = _can_manage(ctx, actor_id)
    if request.method == "GET":
        record = _attendance_state(ctx, actor_id, _current_time())
        return api_success(
            data=_checkin_payload(record, actor_id, can_manage, _summaries(ctx, (actor_id,))),
            message=i18n_text(
                "api.plugin.duty_records.todayCheckedIn" if record else "api.plugin.duty_records.todayNotCheckedIn",
                fallback="今天已经签到过了" if record else "今天还没有签到",
            ),
        )

    try:
        data = RequestLoadJson(request)
    except Exception as exc:
        Log.error(exc)
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback=f"JSON解析失败:{exc}", detail=str(exc)))
    raw_target = data.get("userId", actor_id)
    try:
        target_user_id = int(raw_target)
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"), http_status=400)
    if target_user_id != actor_id and not can_manage:
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED, fallback="无权代签"), code="PERMISSION_DENIED")
    if not _summaries(ctx, (target_user_id,)):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="目标用户不存在或不可见"), http_status=400)
    timestamp = data.get("timestamp")
    try:
        value = _current_time() if timestamp is None else _parse_datetime(timestamp)
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="签到时间格式错误"), http_status=400)
    if value.timestamp() > _current_time().timestamp():
        return api_success(data=False, message=i18n_text("api.plugin.duty_records.checkInFuture", fallback="签到时间不能大于当前时间"))
    existing = _attendance_state(ctx, target_user_id, value)
    if existing:
        return api_success(data=False, message=i18n_text("api.plugin.duty_records.alreadyCheckedIn", fallback="已经签到过了"))
    record = ctx.data.repository("Record").create(
        CreateRecord({
            "init_user_id": actor_id, "target_user_id": target_user_id, "type": 0, "status": 1,
            "start_time": _day_start(value), "end_time": value, "need_end_time": _day_end(value),
            "description": "签到", "result": "",
        }),
        idempotency_key=f"checkin:{target_user_id}:{_day_start(value).isoformat()}",
    )
    return api_success(
        data=_checkin_payload(record, target_user_id, can_manage, _summaries(ctx, (target_user_id,))),
        message=i18n_text("api.plugin.duty_records.checkInSuccess", fallback="签到成功"),
    )


@plugin.frontend_component(
    "page", name="DutyPage", entry="DutyPage.vue", route="/plugins/duty_records/page",
    menu_title="值班记录", menu_title_key="plugin.duty_records.menu.title",
    menu_section="operations", menu_icon="mdi-clipboard-account-outline", menu_order=40,
    required_permission=DUTY_RECORDS_VIEW_PERMISSION, props={"apiBase": "/api/plugins/duty_records"},
    i18n_locales=["zh-CN", "zh-TW", "en", "ja"],
)
def duty_page():
    """注册值班记录页面与菜单入口。"""
    return None


@plugin.frontend_component(
    "dashboard", name="DutyDashboardWidget", entry="DutyDashboardWidget.vue", title="今日值班",
    icon="mdi-calendar-check-outline", required_permission=DUTY_RECORDS_VIEW_PERMISSION,
    dashboard={
        "description": "查看今日值班签到状态并支持快速执勤打卡与记录查看",
        "color": "success",
        "default_size": "small",
        "min_size": "small",
        "allowed_sizes": ["small", "medium", "large"],
        "defaultW": 4,
        "defaultH": 3,
        "minW": 3,
        "minH": 3,
        "maxW": 8,
        "maxH": 6,
        "order": 40,
    },
    props={"apiBase": "/api/plugins/duty_records"},
)
def duty_dashboard():
    """注册今日值班仪表盘卡片。"""
    return None


def _current_user(ctx):
    """读取当前最终用户的身份摘要；不可用时返回 None。

    Args:
        ctx: 插件宿主上下文。

    Returns:
        含主键、用户名、真实姓名与头像的字典；不可用时为 None。
    """
    try:
        profile = ctx.users.get_current_profile()
    except Exception:
        return None
    return {"id": int(profile.user_id), "userName": profile.username, "realName": profile.real_name, "avatar": profile.avatar}


def _can_manage(ctx, user_id):
    """判断指定用户是否持有值班管理权限；查询异常时按无权限处理。

    Args:
        ctx: 插件宿主上下文。
        user_id: 待判断的用户主键。

    Returns:
        持有管理权限返回 True，否则 False。
    """
    try:
        return bool(ctx.users.check_permission(user_id=int(user_id), permissions=(DUTY_RECORDS_MANAGE_PERMISSION,)).allowed)
    except Exception:
        return False


def _summaries(ctx, user_ids):
    """批量读取用户摘要；查询失败时返回空映射。

    Args:
        ctx: 插件宿主上下文。
        user_ids: 待查询的用户主键序列。

    Returns:
        用户主键到摘要字典的映射。
    """
    ids = tuple(sorted({int(user_id) for user_id in user_ids if user_id not in (None, "")}))
    if not ids:
        return {}
    try:
        users = [
            user for offset in range(0, len(ids), 100)
            for user in ctx.users.get_summaries(user_ids=ids[offset:offset + 100]).users
        ]
    except Exception:
        return {}
    return {
        user.user_id: {"userName": user.username, "realName": user.real_name, "avatar": user.avatar}
        for user in users
    }


def _attendance_state(ctx, user_id, value):
    """查询指定用户当天的签到记录。

    Args:
        ctx: 插件宿主上下文。
        user_id: 目标用户主键。
        value: 当天任意时刻，用于推导当日起止区间。

    Returns:
        签到记录；当天未签到时返回 None。
    """
    page = ctx.data.repository("Record").list(DataQuery(
        filters=(
            DataFilter("type", "eq", 0), DataFilter("target_user_id", "eq", int(user_id)),
            DataFilter("start_time", "gte", _day_start(value)), DataFilter("end_time", "lte", _day_end(value)),
        ), ordering=(DataSort("id", "desc"),), page_size=1,
    ))
    return page.records[0] if page.records else None


def _record_to_list_item(record, summaries):
    """把值班记录转换为列表项，补齐值班人与登记人摘要。

    Args:
        record: 值班记录。
        summaries: 用户主键到摘要的映射。

    Returns:
        列表项字典；登记人缺失时不输出登记人字段。
    """
    item = _record_to_dict(record)
    target_id = item["target_user"]
    init_id = _record_field(record, "init_user_id")
    target = summaries.get(target_id, {})
    item.update({"target_user_name": target.get("realName") or target.get("userName") or f"用户{target_id}", "target_user_avatar": target.get("avatar")})
    if init_id is not None:
        init = summaries.get(init_id, {})
        item.update({"init_user": init_id, "init_user_name": init.get("realName") or init.get("userName") or f"用户{init_id}", "init_user_avatar": init.get("avatar")})
    item.update({"need_end_time": _format_datetime(_record_field(record, "need_end_time")), "description": _record_field(record, "description"), "result": _record_field(record, "result")})
    return item


def _record_to_dict(record):
    """把值班记录转换为接口响应字典。

    Args:
        record: 值班记录。

    Returns:
        含主键、类型、状态、起止时间与值班人主键的字典。
    """
    return {
        "id": record.key.id, "type": _record_field(record, "type"), "status": _record_field(record, "status"),
        "start_time": _format_datetime(_record_field(record, "start_time")), "end_time": _format_datetime(_record_field(record, "end_time")),
        "target_user": _record_field(record, "target_user_id"),
    }


def _checkin_payload(record, user_id, can_manage, summaries):
    """组装签到接口响应，附值班人摘要与管理权限标记。

    Args:
        record: 签到记录；None 表示当天未签到。
        user_id: 值班人主键。
        can_manage: 当前用户是否持有管理权限。
        summaries: 用户主键到摘要的映射。

    Returns:
        签到响应字典。
    """
    payload = _record_to_dict(record) if record else {"status": 0, "target_user": user_id}
    user = summaries.get(user_id, {})
    payload.update({"target_user": user_id, "target_user_name": user.get("realName") or user.get("userName") or f"用户{user_id}", "target_user_avatar": user.get("avatar"), "can_manage": bool(can_manage)})
    return payload


def _record_field(record, name):
    """读取仓储记录字段。

    Args:
        record: 仓储记录。
        name: 字段名。

    Returns:
        字段值；不存在时为 None。
    """
    return record.fields.get(name)


def _list_query(request):
    """解析列表查询的分页参数，非法值回落到默认分页。

    Args:
        request: HTTP 请求。

    Returns:
        三元组：查询对象、页码与每页条数。
    """
    query = RequestLoadQuery(request)
    try:
        page = max(1, int(query.get("page") or query.get("currentPage") or 1))
        page_size = min(100, max(1, int(query.get("pageSize") or 20)))
    except (TypeError, ValueError):
        page, page_size = 1, 20
    return query, page, page_size


def _format_datetime(value):
    """把时间统一为 UTC ISO 字符串。

    Args:
        value: 原始时间值（``datetime`` 或可解析文本）。

    Returns:
        UTC ISO 字符串；值为 None 时返回 None。
    """
    if value is None:
        return None
    parsed = value if isinstance(value, datetime) else _parse_datetime(value)
    return ensure_aware_datetime(parsed).astimezone(timezone.utc).isoformat()


def _parse_datetime(value):
    """把文本时间按部署时区补全为带时区的 ``datetime``。

    Args:
        value: ISO 文本或 ``datetime``；``Z`` 后缀按 UTC 处理。

    Returns:
        带时区的 ``datetime``。
    """
    if isinstance(value, datetime):
        parsed = value
    else:
        raw_value = str(value).strip()
        try:
            parsed = datetime.fromisoformat(raw_value.replace("Z", "+00:00"))
        except ValueError:
            parsed = datetime.strptime(raw_value, "%Y-%m-%d %H:%M:%S")
    return ensure_aware_datetime(parsed)


def _current_time():
    """返回当前系统时间（带部署时区）。"""
    return system_now()


def _day_start(value):
    """返回当天零时。

    Args:
        value: 当天任意时刻。

    Returns:
        当天零时零分零秒。
    """
    return value.replace(hour=0, minute=0, second=0, microsecond=0)


def _day_end(value):
    """返回当天最后一刻。

    Args:
        value: 当天任意时刻。

    Returns:
        当天 23:59:59.999999。
    """
    return value.replace(hour=23, minute=59, second=59, microsecond=999999)


def _year_month_to_range(value):
    """把 ``年-月`` 字符串展开为当月起止时间。

    Args:
        value: 形如 ``2026-07`` 的字符串。

    Returns:
        二元组：当月一日零时与当月末日最后一刻，均带部署时区。
    """
    year, month = (int(item) for item in str(value).split("-", 1))
    last_day = calendar.monthrange(year, month)[1]
    zone = _current_time().tzinfo
    return (
        datetime(year, month, 1, tzinfo=zone),
        datetime(year, month, last_day, 23, 59, 59, 999999, tzinfo=zone),
    )


def _identity_error():
    """当前用户身份不可用时返回统一错误。"""
    return api_fail(message=i18n_text(MSG_PERMISSION_DENIED, fallback="当前用户身份不可用"), code="PERMISSION_DENIED")
