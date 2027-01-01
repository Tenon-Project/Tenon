"""设备巡检插件的 v3 数据边界、上传安全与清理任务测试。"""
import importlib.util
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import yaml

from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.errors import PluginQuotaError
from src.plugin_sdk.testing import FakeHost
from src.plugin_sdk.time import system_time_zone


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _backend_module():
    """按文件路径加载插件后端模块，避免依赖宿主插件加载器。

    Returns:
        已执行完毕的后端模块对象。
    """
    spec = importlib.util.spec_from_file_location("device_patrol_v3_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _host():
    """构造已声明巡检模型、图片关系与用户的测试宿主。

    Returns:
        预置了 Record / Image / RecordImage 模型与正反向关系的 FakeHost。
    """
    host = FakeHost(plugin_id="device_patrol").with_user(7, "alice", real_name="Alice", email="alice@example.test")
    host.declare_model(
        "Record",
        fields={"id": "int", "user_id": "int", "status": "str", "content": "str", "title": "str", "time": "datetime"},
        operations=("get", "list", "create", "update", "delete"),
        readable_fields=("id", "user_id", "status", "content", "title", "time"),
        writable_fields=("user_id", "status", "content", "title"),
        filters={"user_id": ("eq",), "status": ("eq",)}, ordering=("id", "time"),
    ).declare_model(
        "Image",
        fields={"id": "int", "image_hash": "str"}, operations=("get", "list", "create", "delete"),
        readable_fields=("id", "image_hash"), writable_fields=("image_hash",),
        filters={"image_hash": ("eq",)}, ordering=("id",),
    ).declare_model(
        "RecordImage",
        fields={"id": "int", "record_id": "int", "image_id": "int", "position": "int"},
        operations=("get", "list", "create", "update", "delete"),
        readable_fields=("id", "record_id", "image_id", "position"),
        writable_fields=("record_id", "image_id", "position"),
        filters={"record_id": ("eq",), "image_id": ("eq",)}, ordering=("id", "position"),
    ).declare_relation(
        "Record", name="record_images", target="RecordImage", direction="reverse", local_field="id",
        remote_field="record_id", cardinality="many", max_page_size=100,
    ).declare_relation(
        "RecordImage", name="image", target="Image", direction="forward", local_field="image_id",
        remote_field="id", cardinality="one", max_page_size=1,
    )
    return host


def test_device_patrol_uses_v3_repositories_and_declared_relations():
    """清单须为 API-v2/SDK-v3 声明，后端只经 v3 仓储与声明关系读写。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    source = (PLUGIN_DIR / "backend" / "__init__.py").read_text(encoding="utf-8")
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "database_access" not in manifest
    assert "context.models" not in source
    assert ".objects" not in source
    assert manifest["database_models"][0]["relations"][0]["direction"] == "reverse"

    module = _backend_module()
    host = _host()
    context = host.context()
    with bind_context(context):
        created = module.api_records(context, host.request(method="POST", data={"content": "巡检完成", "status": "通过", "title": "主机 A", "images": []}))
        pending = module.api_records(context, host.request(method="POST", data={"content": "等待复核", "status": "待处理", "title": "主机 B", "images": []}))
        listed = module.api_records(context, host.request(method="GET", query={"page": 1, "pageSize": 20}))

    assert created["status"] == 1
    assert pending["status"] == 1
    assert listed["data"]["totalCount"] == 2
    assert listed["data"]["passCount"] == 1
    assert listed["data"]["pendingCount"] == 1
    assert listed["data"]["list"][0]["user"] == "Alice"


def test_patrol_list_keeps_image_order_without_per_image_queries(monkeypatch):
    """列表须保持图片排序，且关联展开超限时降级为不展开而非逐图查询。"""
    module = _backend_module()
    host = _host()
    ctx = host.context()
    hashes = [hashlib.sha256(bytes([index])).hexdigest() for index in range(3)]
    for index, digest in enumerate(hashes):
        host.gateway.object_storage[f"images/{digest}"] = bytes([index])
    with bind_context(ctx):
        for i in range(10):
            result = module.api_records(ctx, host.request(method="POST", data={
                "title": str(i), "status": "通过", "content": "巡检",
                "images": [{"hash": value} for value in hashes],
            }))
            assert result["status"] == 1
        host.gateway.calls.clear()
        page = module.api_records(ctx, host.request(method="GET"))["data"]
    assert len(page["list"]) == 10
    for row in page["list"]:
        assert row["images"] == [{"hash": value, "position": i} for i, value in enumerate(hashes)]
    calls = [name for name, *_ in host.gateway.calls if name.startswith("data:")]
    assert len(calls) == 2
    call_data = host.gateway.call_data

    def enforce_limit(model, operation, query):
        """带 Record 关联展开即抛配额错误，用于验证降级分支。"""
        if model == "Record" and operation == "list" and query.include:
            raise PluginQuotaError("关联展开记录数超过上限")
        return call_data(model, operation, query)

    monkeypatch.setattr(host.gateway, "call_data", enforce_limit)
    host.gateway.calls.clear()
    with bind_context(ctx):
        assert module.api_records(ctx, host.request(method="GET"))["data"] == page
    assert not any(name == "data:RecordImage:related" for name, *_ in host.gateway.calls)


@pytest.mark.django_db(transaction=True)
def test_patrol_database_batches_links_and_orders_by_position(django_assert_num_queries):
    """真实数据库下，列表须批量取关联并按 position 排序，且 SQL 条数受控。"""
    from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
    from src.apps.plugin.core.database import PluginModelRegistry, register_api_v2_models
    from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract
    from src.apps.plugin.core.plugin_data import PluginDataGateway
    from src.plugin_sdk.data import DataClient, DataFilter, DataQuery, DataSort

    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text())
    register_api_v2_models("device_patrol", manifest["database_models"])
    gateway = PluginDataGateway(
        plugin_id="device_patrol",
        identity=PluginInvocationIdentity(caller_plugin_id="device_patrol", final_user_id=7,
                                          project_ids=(), invocation_id="records", source="http"),
        grants=normalize_api_v2_data_contract(manifest).plugin_models,
    )
    records = PluginModelRegistry.get("device_patrol", "Record")
    links = PluginModelRegistry.get("device_patrol", "RecordImage")
    images = PluginModelRegistry.get("device_patrol", "Image")
    pictures = [images.objects.create(image_hash=str(i) * 64, idempotency_key=f"img-{i}") for i in range(3)]
    for i in range(10):
        row = records.objects.create(user_id=7, content="ok", status="通过", idempotency_key=f"row-{i}")
        for pos in (2, 0, 1):
            links.objects.create(record_id=row.pk, image_id=pictures[pos].pk, position=pos,
                                 idempotency_key=f"link-{i}-{pos}")
    host = _host()
    ctx = host.context()
    ctx.data = DataClient(SimpleNamespace(call_data=gateway.call))
    module = _backend_module()
    expected = {}
    with bind_context(ctx), django_assert_num_queries(94):
        repository = ctx.data.repository("Record")
        individual = repository.list(DataQuery(
            ordering=(DataSort("time", "desc"), DataSort("id", "desc")), page_size=20,
        ))
        passed = repository.list(DataQuery(filters=(DataFilter("status", "eq", "通过"),), page_size=1))
        for row in individual.records:
            related = repository.related(row.key, relation="record_images", query=DataQuery(
                ordering=(DataSort("position"), DataSort("id")), page_size=100,
            ))
            expected[row.key.id] = []
            for link in related.records:
                picture = ctx.data.repository("RecordImage").related(
                    link.key, relation="image", query=DataQuery(page_size=1),
                )
                expected[row.key.id].append({"hash": picture.fields["image_hash"], "position": link.fields["position"]})
    with bind_context(ctx), django_assert_num_queries(8):
        page = module.api_records(ctx, host.request(method="GET"))["data"]
    assert page["totalCount"] == page["passCount"] == passed.total == 10
    for item in page["list"]:
        assert item["images"] == expected[item["id"]]
        assert item["images"] == [{"hash": str(i) * 64, "position": i} for i in range(3)]


def test_device_patrol_datetime_payload_preserves_utc_offset():
    """带 UTC 时区的巡检时间必须原样保留偏移量输出。"""
    module = _backend_module()

    assert module._format_datetime(
        datetime(2025, 1, 15, 14, 30, tzinfo=timezone.utc)
    ) == "2025-01-15T14:30:00+00:00"


def test_device_patrol_uses_configured_system_timezone_for_naive_values():
    """无时区的巡检时间必须按部署时区解释后再转 UTC。"""
    module = _backend_module()

    with patch("src.plugin_sdk.time._DEPLOYMENT_TIME_ZONE", "America/New_York"):
        system_time_zone.cache_clear()
        try:
            formatted = module._format_datetime("2026-07-14T08:00:00")
        finally:
            system_time_zone.cache_clear()

    assert formatted == "2026-07-14T12:00:00+00:00"


def test_device_patrol_presign_rejects_non_sha256_object_names():
    """上传预签名必须拒绝非 SHA-256 的对象名，避免路径注入。"""
    module = _backend_module()
    host = _host()
    context = host.context()

    with bind_context(context):
        response = module.api_upload_presign(context, host.request(
            method="POST",
            data={
                "hash": "../not-a-hash",
                "file_name": "bad.png",
                "size": 123,
            },
        ))

    assert response["status"] == 0
    assert not any(call[0] == "object_storage.presigned_put" for call in host.gateway.calls)


def test_device_patrol_upload_complete_deletes_tampered_temp_object():
    """临时对象哈希与声明不符时必须删除该对象且不提升到正式前缀。"""
    module = _backend_module()
    host = _host()
    context = host.context()
    expected_hash = "a" * 64
    temp_key = f"tmp/uploads/{expected_hash}"
    host.gateway.object_storage[temp_key] = b"tampered-image"

    with bind_context(context):
        response = module.api_upload_complete(context, host.request(
            method="POST",
            data={
                "hash": expected_hash,
                "file_name": "tampered.png",
                "size": len(b"tampered-image"),
            },
        ))

    assert response["status"] == 0
    assert temp_key not in host.gateway.object_storage
    assert f"images/{expected_hash}" not in host.gateway.object_storage


def test_device_patrol_upload_complete_promotes_verified_object_and_audits():
    """校验通过的临时对象须提升为正式对象、删除临时副本并写审计。"""
    module = _backend_module()
    host = _host()
    context = host.context()
    payload = b"verified-image"
    expected_hash = hashlib.sha256(payload).hexdigest()
    temp_key = f"tmp/uploads/{expected_hash}"
    final_key = f"images/{expected_hash}"
    host.gateway.object_storage[temp_key] = payload

    with bind_context(context):
        response = module.api_upload_complete(context, host.request(
            method="POST",
            data={
                "hash": expected_hash,
                "file_name": "verified.png",
                "size": len(payload),
            },
        ))

    assert response["status"] == 1
    assert host.gateway.object_storage[final_key] == payload
    assert temp_key not in host.gateway.object_storage
    assert host.gateway.audit_records[-1]["action"] == "上传图片"


def test_device_patrol_image_presign_requires_valid_existing_object():
    """图片读取预签名必须要求合法且已存在的对象哈希。"""
    module = _backend_module()
    host = _host()
    context = host.context()
    missing_hash = "b" * 64

    with bind_context(context):
        invalid = module.api_image(context, host.request(), "../bad")
        missing = module.api_image(context, host.request(), missing_hash)

    assert invalid["http_status"] == 404
    assert missing["http_status"] == 404
    assert not any(call[0] == "object_storage.presigned_get" for call in host.gateway.calls)


def test_device_patrol_image_returns_scoped_presigned_url():
    """图片读取返回的预签名 URL 必须落在本插件的对象命名空间内。"""
    module = _backend_module()
    host = _host()
    context = host.context()
    image_hash = hashlib.sha256(b"stored-image").hexdigest()
    host.gateway.object_storage[f"images/{image_hash}"] = b"stored-image"

    with bind_context(context):
        response = module.api_image(context, host.request(), image_hash)

    assert response["status"] == 1
    assert response["data"]["hash"] == image_hash
    assert response["data"]["url"].startswith(
        "https://fake-object-storage.local/device_patrol/images/"
    )


def test_device_patrol_cleanup_only_deletes_expired_temp_objects_in_its_namespace():
    """清理任务只删本插件临时前缀下已过期的对象，越界与未过期条目必须跳过。"""
    module = _backend_module()
    now = 1_800_000_000

    class Storage:
        """只记录删除调用的伪对象存储。"""

        def __init__(self):
            """初始化空的删除记录。"""
            self.deleted = []

        def list_page(self, prefix, *, limit):
            """按前缀返回混合了越界、过期与未过期条目的元数据。

            Args:
                prefix: 期望的临时前缀，断言必须与插件常量一致。

            Returns:
                三条对象元数据组成的元组。
            """
            assert prefix == module.TEMP_UPLOAD_PREFIX
            assert limit == module.MAX_TEMP_UPLOAD_CLEANUP_SCAN
            return {"next_cursor": None, "items": (
                {
                    "key": f"plugin/device_patrol/tmp/uploads/{'a' * 64}",
                    "last_modified": now - module.TEMP_UPLOAD_TTL_SECONDS - 1,
                },
                {
                    "key": f"plugin/device_patrol/tmp/uploads/{'b' * 64}",
                    "last_modified": now - 1,
                },
                {
                    "key": "plugin/device_patrol/images/should-not-delete",
                    "last_modified": now - module.TEMP_UPLOAD_TTL_SECONDS - 1,
                },
                {"key": "tmp/uploads/unknown", "last_modified": 0},
                {"key": "tmp/uploads/invalid", "last_modified": float("nan")},
            )}

        def delete(self, key):
            """记录被删除的对象键。

            Args:
                key: 相对对象键。

            Returns:
                固定返回 True，表示删除成功。
            """
            self.deleted.append(key)
            return True

    storage = Storage()
    result = module.cleanup_stale_device_patrol_temp_uploads(
        SimpleNamespace(object_storage=storage),
        {"limit": 100},
        now_epoch=now,
    )

    assert result == {
        "scanned": 4,
        "deleted": 1,
        "recent_skipped": 1,
        "invalid_timestamp_skipped": 2,
        "scan_limited": 0,
    }
    assert storage.deleted == [f"tmp/uploads/{'a' * 64}"]


def test_device_patrol_load_registers_its_cleanup_worker():
    """插件加载必须注册本插件命名空间内的清理任务处理器。"""
    module = _backend_module()
    host = _host()
    context = host.context()

    with bind_context(context):
        module.on_load(context)

    assert module.TEMP_UPLOAD_CLEANUP_TASK_TYPE in host.gateway.worker_handlers
