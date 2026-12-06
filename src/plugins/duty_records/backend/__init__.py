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
    Log.info("值班记录插件已加载")


@plugin.route("records", methods=["GET"], required_permission=DUTY_RECORDS_VIEW_PERMISSION)
def api_get_list(ctx, request, **_kwargs):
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
    try:
        response = ctx.users.list_visible(page=1, page_size=500)
    except Exception:
        return _identity_error()
    return api_success(data=[
        {"id": user.user_id, "userName": user.username, "realName": user.real_name, "avatar": user.avatar}
        for user in response.users
    ])


@plugin.route("duty", methods=["GET"], required_permission=DUTY_RECORDS_VIEW_PERMISSION)
def api_get_duty(ctx, request, **_kwargs):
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
    records = ctx.data.repository("Record").list(DataQuery(
        filters=tuple(filters), ordering=(DataSort("start_time", "asc"),), page_size=100,
    ))
    counts: dict[tuple[object, object, object], int] = {}
    for record in records.records:
        key = (_record_field(record, "start_time"), _record_field(record, "end_time"), _record_field(record, "target_user_id"))
        counts[key] = counts.get(key, 0) + 1
    summaries = _summaries(ctx, tuple(_record_field(record, "target_user_id") for record in records.records))
    result = []
    for record in records.records:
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
    return None


def _current_user(ctx):
    try:
        profile = ctx.users.get_current_profile()
    except Exception:
        return None
    return {"id": int(profile.user_id), "userName": profile.username, "realName": profile.real_name, "avatar": profile.avatar}


def _can_manage(ctx, user_id):
    try:
        return bool(ctx.users.check_permission(user_id=int(user_id), permissions=(DUTY_RECORDS_MANAGE_PERMISSION,)).allowed)
    except Exception:
        return False


def _summaries(ctx, user_ids):
    ids = tuple(sorted({int(user_id) for user_id in user_ids if user_id not in (None, "")}))
    if not ids:
        return {}
    try:
        response = ctx.users.get_summaries(user_ids=ids)
    except Exception:
        return {}
    return {
        user.user_id: {"userName": user.username, "realName": user.real_name, "avatar": user.avatar}
        for user in response.users
    }


def _attendance_state(ctx, user_id, value):
    page = ctx.data.repository("Record").list(DataQuery(
        filters=(
            DataFilter("type", "eq", 0), DataFilter("target_user_id", "eq", int(user_id)),
            DataFilter("start_time", "gte", _day_start(value)), DataFilter("end_time", "lte", _day_end(value)),
        ), ordering=(DataSort("id", "desc"),), page_size=1,
    ))
    return page.records[0] if page.records else None


def _record_to_list_item(record, summaries):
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
    return {
        "id": record.key.id, "type": _record_field(record, "type"), "status": _record_field(record, "status"),
        "start_time": _format_datetime(_record_field(record, "start_time")), "end_time": _format_datetime(_record_field(record, "end_time")),
        "target_user": _record_field(record, "target_user_id"),
    }


def _checkin_payload(record, user_id, can_manage, summaries):
    payload = _record_to_dict(record) if record else {"status": 0, "target_user": user_id}
    user = summaries.get(user_id, {})
    payload.update({"target_user": user_id, "target_user_name": user.get("realName") or user.get("userName") or f"用户{user_id}", "target_user_avatar": user.get("avatar"), "can_manage": bool(can_manage)})
    return payload


def _record_field(record, name):
    return record.fields.get(name)


def _list_query(request):
    query = RequestLoadQuery(request)
    try:
        page = max(1, int(query.get("page") or query.get("currentPage") or 1))
        page_size = min(100, max(1, int(query.get("pageSize") or 20)))
    except (TypeError, ValueError):
        page, page_size = 1, 20
    return query, page, page_size


def _format_datetime(value):
    if value is None:
        return None
    parsed = value if isinstance(value, datetime) else _parse_datetime(value)
    return ensure_aware_datetime(parsed).astimezone(timezone.utc).isoformat()


def _parse_datetime(value):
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
    return system_now()


def _day_start(value):
    return value.replace(hour=0, minute=0, second=0, microsecond=0)


def _day_end(value):
    return value.replace(hour=23, minute=59, second=59, microsecond=999999)


def _year_month_to_range(value):
    year, month = (int(item) for item in str(value).split("-", 1))
    last_day = calendar.monthrange(year, month)[1]
    zone = _current_time().tzinfo
    return (
        datetime(year, month, 1, tzinfo=zone),
        datetime(year, month, last_day, 23, 59, 59, 999999, tzinfo=zone),
    )


def _identity_error():
    return api_fail(message=i18n_text(MSG_PERMISSION_DENIED, fallback="当前用户身份不可用"), code="PERMISSION_DENIED")
