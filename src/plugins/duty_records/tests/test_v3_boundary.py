"""值班记录插件的 v3 数据边界、时区处理与越权代签测试。"""
import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import yaml

from src.plugin_sdk import CreateRecord
from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.testing import FakeHost
from src.plugin_sdk.time import system_time_zone


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _backend_module():
    """按文件路径加载插件后端模块，避免依赖宿主插件加载器。

    Returns:
        已执行完毕的后端模块对象。
    """
    spec = importlib.util.spec_from_file_location("duty_records_v3_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _host():
    """构造已声明值班记录模型的测试宿主。

    Returns:
        预置了操作员与 Record 模型的 FakeHost 实例。
    """
    return FakeHost(plugin_id="duty_records").with_user(7, "alice", email="alice@example.test").declare_model(
        "Record",
        fields={
            "id": "int", "init_user_id": "int", "target_user_id": "int", "start_time": "datetime",
            "need_end_time": "datetime", "end_time": "datetime", "status": "int", "type": "int",
            "description": "str", "result": "str", "idempotency_key": "str",
        },
        operations=("list", "create"),
        readable_fields=("id", "init_user_id", "target_user_id", "start_time", "need_end_time", "end_time", "status", "type", "description", "result"),
        writable_fields=("init_user_id", "target_user_id", "start_time", "need_end_time", "end_time", "status", "type", "description", "result"),
        filters={"target_user_id": ("eq",), "start_time": ("gte", "lte"), "end_time": ("gte", "lte"), "status": ("eq",), "type": ("eq",)},
        ordering=("id", "start_time"),
    )


def test_month_reads_all_pages_without_other_users():
    module = _backend_module()
    host = _host()
    ctx = host.context()
    start, _ = module._year_month_to_range("2026-07")
    host.gateway.declared_v3_models["Record"].rows.extend(
        dict(id=i, target_user_id=7 if i <= 105 else 8, type=0, status=1,
             start_time=start + timedelta(minutes=i), end_time=start + timedelta(minutes=i+1))
        for i in range(1, 121)
    )
    with bind_context(ctx):
        rows = module.api_get_duty(ctx, host.request(method="GET", query={"year_and_month": "2026-07"}))["data"]
    assert len(rows) == 105
    assert {row["userId"] for row in rows} == {7}


def test_duty_records_uses_v3_repository_and_fixed_user_client():
    """清单须为 API-v2/SDK-v3 声明，后端只经 v3 仓储与宿主用户服务读写。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    source = (PLUGIN_DIR / "backend" / "__init__.py").read_text(encoding="utf-8")
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "database_access" not in manifest
    assert "cache_keys" not in manifest
    assert "PluginService" not in source
    assert "context.models" not in source
    assert ".objects" not in source

    module = _backend_module()
    host = _host()
    context = host.context()
    with bind_context(context):
        created = module.api_checkin(context, host.request(method="POST", data={}))
        checked = module.api_checkin(context, host.request(method="GET"))

    assert created["status"] == 1
    assert created["data"]["target_user"] == 7
    assert checked["data"]["status"] == 1
    assert checked["data"]["can_manage"] is False
    assert host.gateway.declared_v3_models["Record"].rows[0]["target_user_id"] == 7


def test_duty_record_datetime_payload_preserves_utc_offset():
    """带 UTC 时区的值班时间必须原样保留偏移量输出。"""
    module = _backend_module()

    assert module._format_datetime(
        datetime(2025, 1, 15, 14, 30, tzinfo=timezone.utc)
    ) == "2025-01-15T14:30:00+00:00"


def test_duty_records_use_configured_system_timezone_for_naive_values():
    """无时区的值班时间与月份区间都必须按部署时区解释。"""
    module = _backend_module()

    with patch("src.plugin_sdk.time._DEPLOYMENT_TIME_ZONE", "America/New_York"):
        system_time_zone.cache_clear()
        try:
            parsed = module._parse_datetime("2026-07-14T08:00:00")
            month_start, month_end = module._year_month_to_range("2026-07")
        finally:
            system_time_zone.cache_clear()

    assert parsed.utcoffset() == timedelta(hours=-4)
    assert month_start.utcoffset() == timedelta(hours=-4)
    assert month_end.utcoffset() == timedelta(hours=-4)


def test_duty_records_rejects_cross_user_checkin_without_manage_permission():
    """无管理权限的用户代签他人必须被拒绝，且不得留下任何记录。"""
    module = _backend_module()
    host = _host()
    context = host.context()

    with bind_context(context):
        response = module.api_checkin(
            context,
            host.request(method="POST", data={"userId": 8}),
        )

    assert response["status"] == 0
    assert response["code"] == "PERMISSION_DENIED"
    assert host.gateway.declared_v3_models["Record"].rows == []


def test_duty_records_manager_can_check_in_a_visible_user():
    """持有管理权限的用户可为可见用户代签，登记人与值班人分别记录。"""
    module = _backend_module()
    host = _host().with_user(
        7,
        "manager",
        permissions=[module.DUTY_RECORDS_MANAGE_PERMISSION],
    )
    context = host.context()

    with patch.object(
        module,
        "_summaries",
        return_value={8: {"userName": "operator", "realName": "Operator"}},
    ):
        with bind_context(context):
            response = module.api_checkin(
                context,
                host.request(method="POST", data={"userId": 8}),
            )

    assert response["status"] == 1
    assert response["data"]["target_user"] == 8
    assert response["data"]["can_manage"] is True
    row = host.gateway.declared_v3_models["Record"].rows[0]
    assert row["init_user_id"] == 7
    assert row["target_user_id"] == 8


def test_duty_records_list_is_scoped_to_current_user_without_manage_permission():
    """无管理权限时列表只能看到本人记录，他人记录不得泄露。"""
    module = _backend_module()
    host = _host()
    context = host.context()
    record_repository = context.data.repository("Record")
    common = {
        "type": 0,
        "status": 1,
        "start_time": datetime(2026, 7, 14, tzinfo=timezone.utc),
        "end_time": datetime(2026, 7, 14, 8, tzinfo=timezone.utc),
        "need_end_time": datetime(2026, 7, 14, 23, 59, 59, tzinfo=timezone.utc),
        "description": "签到",
        "result": "",
    }
    with bind_context(context):
        record_repository.create(
            CreateRecord({
                **common,
                "init_user_id": 7,
                "target_user_id": 7,
            }),
            idempotency_key="actor-record",
        )
        record_repository.create(
            CreateRecord({
                **common,
                "init_user_id": 8,
                "target_user_id": 8,
            }),
            idempotency_key="other-record",
        )
        response = module.api_get_list(
            context,
            host.request(method="GET", query={"page": 1, "pageSize": 20}),
        )

    assert response["status"] == 1
    assert response["data"]["totalCount"] == 1
    assert response["data"]["list"][0]["target_user"] == 7
