"""设备巡检插件自己的 Hook 与 V2 数据声明契约。"""
from __future__ import annotations

from pathlib import Path
import warnings

import pytest

from src.apps.plugin.core.loader import PluginLoader
from src.apps.plugin.permissions import get_manifest_permission_names
from src.plugin_sdk.data import CreateRecord, DataQuery, RecordKey, RelationPath
from src.plugin_sdk.errors import PluginPermissionError
from src.plugin_sdk.hook_registry import HookDefinitions, HookRegistry
from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.testing import FakeHost


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _effective_manifest() -> tuple[dict, dict]:
    """加载插件并合并 Hook 声明与 YAML 清单。

    Returns:
        二元组：Hook 装饰器导出的清单字典，以及与 YAML 合并后的生效清单。
    """
    loader = PluginLoader()
    manifest = loader.load_manifest(str(PLUGIN_DIR))
    plugin_class = loader._find_plugin_class(
        "device_patrol",
        str(PLUGIN_DIR / "backend"),
        manifest,
        sandbox_disabled=False,
        permissions=get_manifest_permission_names(manifest),
    )
    hook_definitions = getattr(plugin_class, "_hook_definitions", HookDefinitions())
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        effective = HookRegistry.merge_with_yaml(hook_definitions, manifest, "device_patrol")
    return HookRegistry.to_manifest_dict(hook_definitions), effective


def test_device_patrol_declares_its_v2_business_surface() -> None:
    """插件必须完整声明自己的路由、模型、审计、前端与权限面。

    同时锁定：不残留旧的 ``/patrol/`` 与分块上传路由，图片排序字段与唯一约束
    就位，且不再申请与对象存储无关的宿主文件权限。
    """
    hook_manifest, effective = _effective_manifest()

    assert len(effective["api_routes"]) == 7
    assert len(effective["database_models"]) == 3
    assert len(effective["audit_actions"]) == 1
    assert len(effective["frontend"]) == 2
    assert len(hook_manifest["api_routes"]) == 7
    assert len(hook_manifest["audit_actions"]) == 1
    assert len(hook_manifest["frontend"]) == 2
    page = next(item for item in effective["frontend"] if item["type"] == "page")
    assert page["route"] == "/plugins/device_patrol/page"
    assert page["entry"] == "PatrolPage.vue"
    assert "/patrol/" not in {item.get("route") for item in effective["frontend"]}

    declared_permissions = set(get_manifest_permission_names(effective))
    assert {
        "api.route",
        "audit.define",
        "audit.write",
        "frontend.dashboard",
        "frontend.page",
        "permission.define",
        "plugin.storage.delete",
        "plugin.storage.read",
        "plugin.storage.write",
        "plugin.scheduler.register",
        "worker.enqueue",
        "worker.handler",
    } <= declared_permissions
    assert "file.read" not in declared_permissions
    assert "file.write" not in declared_permissions
    assert effective["scheduler_jobs"] == [{
        "id": "cleanup-temp-uploads",
        "schedule": {"interval_seconds": 900},
        "task_type": "device_patrol.cleanup_temp_uploads",
        "payload": {"limit": 100},
        "single_instance": True,
    }]

    routes = {
        (item["path"], tuple(item.get("methods") or ()))
        for item in effective["api_routes"]
    }
    assert {
        ("images/<str:image_hash>", ("GET",)),
        ("upload/presign", ("POST",)),
        ("upload/complete", ("POST",)),
        ("records/<int:record_id>/images", ("PUT",)),
        ("records/<int:record_id>/images/reorder", ("POST",)),
    } <= routes
    assert ("upload/chunk", ("POST",)) not in routes
    assert ("upload/merge", ("POST",)) not in routes

    record_image_model = next(
        item for item in effective["database_models"]
        if item["name"] == "RecordImage"
    )
    assert record_image_model["fields"]["position"]["default"] == 0
    assert record_image_model["unique_together"] == [["record_id", "image_id"]]


def test_device_patrol_traverses_declared_reverse_and_forward_relations() -> None:
    """已声明的反向与正向关系必须可遍历，未声明的关系必须被拒绝。"""
    host = (
        FakeHost(plugin_id="device_patrol")
        .with_user(7, "operator")
        .declare_model(
            "Record",
            fields={"id": "int", "title": "str"},
            operations=("get", "create"),
            readable_fields=("id", "title"),
            writable_fields=("title",),
        )
        .declare_model(
            "Image",
            fields={"id": "int", "image_hash": "str"},
            operations=("get", "create"),
            readable_fields=("id", "image_hash"),
            writable_fields=("image_hash",),
        )
        .declare_model(
            "RecordImage",
            fields={"id": "int", "record_id": "int", "image_id": "int", "position": "int"},
            operations=("list", "create"),
            readable_fields=("id", "record_id", "image_id", "position"),
            writable_fields=("record_id", "image_id", "position"),
            filters={"record_id": ("eq",)},
            ordering=("position",),
        )
        .declare_relation(
            "Record",
            name="record_images",
            target="RecordImage",
            direction="reverse",
            local_field="id",
            remote_field="record_id",
            cardinality="many",
            max_page_size=20,
        )
        .declare_relation(
            "RecordImage",
            name="image",
            target="Image",
            direction="forward",
            local_field="image_id",
            remote_field="id",
            cardinality="one",
            max_page_size=1,
        )
    )

    with bind_context(host.context()):
        records = host.context().data.repository("Record")
        images = host.context().data.repository("Image")
        record_images = host.context().data.repository("RecordImage")
        record = records.create(CreateRecord({"title": "机房 A"}), idempotency_key="record-a")
        image = images.create(CreateRecord({"image_hash": "a" * 64}), idempotency_key="image-a")
        record_images.create(
            CreateRecord({"record_id": record.key.id, "image_id": image.key.id, "position": 1}),
            idempotency_key="record-image-a",
        )

        relation_name = "record_images"
        related = records.related(
            key=RecordKey(record.key.id),
            relation=relation_name,
            query=DataQuery(page_size=20),
        )
        expanded = records.get(
            key=RecordKey(record.key.id),
            include=(RelationPath((relation_name, "image")),),
        )

        assert related.records[0].fields["record_id"] == record.key.id
        assert expanded is not None
        assert expanded.relations[relation_name].records[0].relations["image"].key == image.key
        with pytest.raises(PluginPermissionError):
            records.related(
                key=RecordKey(record.key.id),
                relation="not_declared",
                query=DataQuery(page_size=20),
            )
