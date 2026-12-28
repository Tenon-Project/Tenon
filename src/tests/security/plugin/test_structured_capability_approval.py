"""插件 manifest v2 结构化能力审批声明的提取测试。"""

from src.apps.plugin.permissions import (
    get_manifest_approval_ids,
    get_permission_requirement_details,
    get_permissions_requiring_approval,
)


def _manifest():
    """构造包含数据模型与缓存命名空间声明的测试 manifest。"""
    return {
        "api_version": 2,
        "database_models": [{
            "name": "Record", "table": "records", "fields": {
                "state": {"type": "str"},
                "idempotency_key": {"type": "str"},
            },
            "access": {
                "operations": ["list", "create"], "readable_fields": ["id", "state", "idempotency_key"],
                "writable_fields": ["state"], "filters": {"state": ["eq"]}, "ordering": [],
                "scope": {"kind": "plugin"},
                "concurrency": {"idempotency_field": "idempotency_key"},
            }, "relations": [],
        }],
        "cache_namespaces": [{
            "name": "state", "operations": ["get", "set"],
            "key_fields": [{"name": "item_id", "type": "int"}],
            "default_ttl_seconds": 60, "max_ttl_seconds": 300, "max_value_bytes": 1024,
            "loss_tolerance": "recoverable", "recovery": "rebuild", "sensitive": False,
        }],
    }


def test_v2_approval_details_keep_exact_ids_and_separate_groups():
    """审批明细保留精确能力 id，并按 data/cache 分组。"""
    manifest = _manifest()

    details = get_permission_requirement_details(manifest)
    by_permission = {item["permission"]: item for item in details}

    assert set(get_manifest_approval_ids(manifest)) >= {
        "data:Record:list", "data:Record:create", "cache:state:get", "cache:state:set",
    }
    assert by_permission["data:Record:create"]["capability_id"] == "data:Record:create"
    assert by_permission["data:Record:create"]["group"] == "data"
    assert by_permission["cache:state:get"]["group"] == "cache"
    assert {item["group"] for item in get_permissions_requiring_approval(manifest)} == {"data", "cache"}
