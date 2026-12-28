"""API v2 manifest 数据契约的编译与校验测试。

覆盖旧字段拒绝、系统服务/数据模型/缓存命名空间的显式审批 id 编译、
幂等字段强制、关系字段校验、字段类型与列名严格校验，
以及严格沙箱对 v2 旧写法（含源码级）的静态拦截。
"""
import pytest

from src.apps.plugin.core.capabilities import build_runtime_capability_set
from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract
from src.apps.plugin.core.strict_sandbox import validate_plugin_directory
from src.apps.plugin.permissions import (
    get_manifest_approval_ids,
    get_permissions_requiring_approval,
)


def test_api_v2_rejects_legacy_fields():
    """API v2 不再接受旧的 database_access / cache_keys 字段。"""
    for field in ("database_access", "cache_keys"):
        with pytest.raises(ValueError, match=field):
            normalize_api_v2_data_contract({"api_version": 2, field: []})


def test_system_service_grants_reject_wildcards_and_missing_purpose():
    """系统服务授权禁止通配操作与缺失用途说明。"""
    manifest = {
        "api_version": 2,
        "system_services": {"users": [{"operation": "*", "purpose": ""}]},
    }

    with pytest.raises(ValueError):
        normalize_api_v2_data_contract(manifest)


def test_cache_namespace_requires_typed_key_ttl_and_recovery():
    """缓存命名空间必须声明键类型、TTL 上限与恢复策略。"""
    manifest = {"api_version": 2, "cache_namespaces": [{"name": "challenge"}]}

    with pytest.raises(ValueError):
        normalize_api_v2_data_contract(manifest)


def test_api_v2_compiles_explicit_system_data_and_cache_grants():
    """显式声明被编译为可审批的系统操作、数据与缓存权限 id。"""
    manifest = {
        "api_version": 2,
        "system_services": {
            "users": [{"operation": "summaries.read", "purpose": "显示创建人"}],
        },
        "database_models": [
            {
                "name": "PatrolRecord",
                "table": "sample_record",
                "fields": {
                    "project_id": {"type": "uuid"},
                    "status": {"type": "str"},
                    "idempotency_key": {"type": "str"},
                },
                "access": {
                    "operations": ["get", "list", "create"],
                    "readable_fields": ["id", "project_id", "status", "idempotency_key"],
                    "writable_fields": ["status"],
                    "filters": {"status": ["eq"]},
                    "ordering": ["status"],
                    "scope": {"kind": "project", "project_field": "project_id"},
                    "concurrency": {"idempotency_field": "idempotency_key"},
                },
                "relations": [],
            }
        ],
        "cache_namespaces": [
            {
                "name": "challenge",
                "operations": ["get", "set", "delete"],
                "key_fields": [{"name": "challenge_id", "type": "uuid"}],
                "default_ttl_seconds": 60,
                "max_ttl_seconds": 300,
                "max_value_bytes": 1024,
                "loss_tolerance": "recoverable",
                "recovery": "resend_challenge",
                "sensitive": True,
            }
        ],
    }

    contract = normalize_api_v2_data_contract(manifest)

    assert contract.system_operations[0].approval_id == "system:users:summaries.read"
    assert contract.plugin_models[0].approval_ids == (
        "data:PatrolRecord:create",
        "data:PatrolRecord:get",
        "data:PatrolRecord:list",
    )
    assert contract.cache_namespaces[0].approval_ids == (
        "cache:challenge:delete",
        "cache:challenge:get",
        "cache:challenge:set",
    )


def test_api_v2_create_or_upsert_requires_declared_idempotency_field():
    """创建与 upsert 操作必须声明幂等字段。"""
    manifest = {
        "api_version": 2,
        "database_models": [{
            "name": "UnsafeWrite", "table": "unsafe_write",
            "fields": {"name": {"type": "str"}},
            "access": {
                "operations": ["create"],
                "readable_fields": ["id", "name"],
                "writable_fields": ["name"],
                "filters": {}, "ordering": [], "scope": {"kind": "plugin"},
            },
            "relations": [],
        }],
    }

    with pytest.raises(ValueError, match="idempotency_field"):
        normalize_api_v2_data_contract(manifest)


def test_api_v2_runtime_grants_require_exact_structured_approval_ids():
    """运行时授权只认精确的结构化审批 id，未审批即不可用。"""
    manifest = {
        "api_version": 2,
        "system_services": {
            "users": [{"operation": "summaries.read", "purpose": "显示创建人"}],
        },
        "database_models": [],
        "cache_namespaces": [],
    }

    denied = build_runtime_capability_set("sample-plugin", manifest, [], ())
    approved = build_runtime_capability_set(
        "sample-plugin",
        manifest,
        [],
        ("system:users:summaries.read",),
    )

    assert denied.system_operations == ()
    assert approved.system_operations[0].approval_id == "system:users:summaries.read"


def test_cross_model_forward_and_reverse_relations_validate_target_fields():
    """跨模型正反向关系可正常编译，指向目标模型与方向被保留。"""
    manifest = {
        "api_version": 2,
        "database_models": [
            {
                "name": "Record",
                "table": "records",
                "fields": {"project_id": {"type": "uuid"}, "owner_id": {"type": "int"}},
                "access": {
                    "operations": ["get", "list"],
                    "readable_fields": ["id", "project_id", "owner_id"],
                    "writable_fields": [],
                    "filters": {},
                    "ordering": [],
                    "scope": {"kind": "project", "project_field": "project_id"},
                },
                "relations": [
                    {
                        "name": "images",
                        "target": "Image",
                        "direction": "reverse",
                        "local_field": "id",
                        "remote_field": "record_id",
                        "cardinality": "many",
                        "operations": ["read"],
                        "filters": {"state": ["eq"]},
                        "ordering": ["created_at"],
                    }
                ],
            },
            {
                "name": "Image",
                "table": "images",
                "fields": {
                    "project_id": {"type": "uuid"},
                    "record_id": {"type": "int"},
                    "state": {"type": "str"},
                    "created_at": {"type": "datetime"},
                },
                "access": {
                    "operations": ["get", "list"],
                    "readable_fields": ["id", "project_id", "record_id", "state", "created_at"],
                    "writable_fields": [],
                    "filters": {"state": ["eq"]},
                    "ordering": ["created_at"],
                    "scope": {"kind": "project", "project_field": "project_id"},
                },
                "relations": [
                    {
                        "name": "record",
                        "target": "Record",
                        "direction": "forward",
                        "local_field": "record_id",
                        "remote_field": "id",
                        "cardinality": "one",
                        "operations": ["read"],
                        "filters": {},
                        "ordering": [],
                    }
                ],
            },
        ],
    }

    contract = normalize_api_v2_data_contract(manifest)

    assert contract.plugin_models[0].relations[0].target == "Image"
    assert contract.plugin_models[1].relations[0].direction == "forward"


def test_relation_target_filter_or_remote_field_must_be_declared_on_target():
    """关系引用的远端字段与过滤器必须在目标模型上已声明。"""
    manifest = {
        "api_version": 2,
        "database_models": [
            {
                "name": "Record",
                "table": "records",
                "fields": {"project_id": {"type": "uuid"}},
                "access": {
                    "operations": ["get"], "readable_fields": ["id", "project_id"],
                    "writable_fields": [], "filters": {}, "ordering": [],
                    "scope": {"kind": "project", "project_field": "project_id"},
                },
                "relations": [{
                    "name": "images", "target": "Image", "direction": "reverse",
                    "local_field": "id", "remote_field": "missing", "cardinality": "many",
                    "operations": ["read"], "filters": {"secret": ["eq"]}, "ordering": [],
                }],
            },
            {
                "name": "Image", "table": "images", "fields": {"project_id": {"type": "uuid"}},
                "access": {
                    "operations": ["list"], "readable_fields": ["id", "project_id"],
                    "writable_fields": [], "filters": {}, "ordering": [],
                    "scope": {"kind": "project", "project_field": "project_id"},
                }, "relations": [],
            },
        ],
    }

    with pytest.raises(ValueError, match="relations.remote_field"):
        normalize_api_v2_data_contract(manifest)


def test_api_v2_model_field_type_is_validated_before_plugin_backend_import():
    """不受支持的字段类型在导入插件后端之前就被拒绝。"""
    manifest = {
        "api_version": 2,
        "database_models": [{
            "name": "Record", "table": "records", "fields": {"danger": {"type": "custom"}},
            "access": {
                "operations": ["list"], "readable_fields": ["id", "danger"],
                "writable_fields": [], "filters": {}, "ordering": [], "scope": {"kind": "plugin"},
            }, "relations": [],
        }],
    }

    with pytest.raises(ValueError, match="type 不受支持"):
        normalize_api_v2_data_contract(manifest)


def test_api_v2_model_field_db_column_alias_is_strictly_validated():
    """列名别名 db_column 必须是合法标识符，非法写法直接报错。"""
    manifest = {
        "api_version": 2,
        "database_models": [{
            "name": "Record",
            "table": "records",
            "fields": {
                "storage_logical_bytes": {
                    "type": "bigint",
                    "db_column": "storage_bytes",
                },
            },
            "access": {
                "operations": ["list"],
                "readable_fields": ["id", "storage_logical_bytes"],
                "writable_fields": [],
                "filters": {},
                "ordering": [],
                "scope": {"kind": "plugin"},
            },
            "relations": [],
        }],
    }

    contract = normalize_api_v2_data_contract(manifest)
    assert contract.plugin_models[0].readable_fields == frozenset({
        "id",
        "storage_logical_bytes",
    })

    manifest["database_models"][0]["fields"]["storage_logical_bytes"][
        "db_column"
    ] = "storage-bytes"
    with pytest.raises(ValueError, match="db_column 必须是标识符"):
        normalize_api_v2_data_contract(manifest)


def test_named_query_and_atomic_update_are_fixed_manifest_operations():
    """命名查询与原子更新按 manifest 固定声明编译。"""
    manifest = {
        "api_version": 2,
        "database_models": [{
            "name": "Record", "table": "records",
            "fields": {"project_id": {"type": "uuid"}, "attempts": {"type": "int"}},
            "access": {
                "operations": ["get", "list", "update"],
                "readable_fields": ["id", "project_id", "attempts"],
                "writable_fields": ["attempts"],
                "filters": {"attempts": ["gte"]}, "ordering": [],
                "scope": {"kind": "project", "project_field": "project_id"},
                "named_queries": [{
                    "name": "max_attempts", "result": "scalar", "aggregate": "max", "field": "attempts",
                    "filters": {"attempts": ["gte"]},
                }],
                "atomic_updates": [{
                    "name": "increment_attempts", "target_field": "attempts", "operation": "increment",
                    "input_fields": ["amount"],
                }],
            }, "relations": [],
        }],
    }

    model = normalize_api_v2_data_contract(manifest).plugin_models[0]

    assert model.named_queries[0].aggregate == "max"
    assert model.atomic_updates[0].target_field == "attempts"


def test_atomic_update_cannot_target_non_writable_or_accept_arbitrary_inputs():
    """原子更新不得指向不可写字段，也不得接受任意输入字段。"""
    manifest = {
        "api_version": 2,
        "database_models": [{
            "name": "Record", "table": "records", "fields": {"attempts": {"type": "int"}},
            "access": {
                "operations": ["update"], "readable_fields": ["id", "attempts"],
                "writable_fields": [], "filters": {}, "ordering": [], "scope": {"kind": "plugin"},
                "atomic_updates": [{
                    "name": "increment_attempts", "target_field": "attempts", "operation": "increment",
                    "input_fields": ["arbitrary"],
                }],
            }, "relations": [],
        }],
    }

    with pytest.raises(ValueError, match="input_fields"):
        normalize_api_v2_data_contract(manifest)


def test_api_v2_system_operations_are_explicitly_approvable():
    """系统操作生成高危审批项，供管理员逐项审批。"""
    manifest = {
        "api_version": 2,
        "system_services": {
            "node_install": [
                {"operation": "repair_command.execute", "purpose": "执行已审批修复"},
            ],
        },
        "database_models": [],
        "cache_namespaces": [],
    }

    assert get_manifest_approval_ids(manifest) == ["system:node_install:repair_command.execute"]
    requirements = get_permissions_requiring_approval(manifest)
    assert requirements[0]["permission"] == "system:node_install:repair_command.execute"
    assert requirements[0]["risk"] == "high"


def test_strict_sandbox_flags_api_v2_legacy_manifest_without_backend_import(tmp_path):
    """严格沙箱在清单层面拦截 v2 旧字段，无需导入插件后端。"""
    (tmp_path / "plugin.yaml").write_text(
        "\n".join(
            (
                "id: v2_sample",
                "name: V2 sample",
                "version: 1.0.0",
                "api_version: 2",
                "sdk_version: ^3.0",
                "permissions: []",
                "database_access: []",
            )
        ),
        encoding="utf-8",
    )

    report = validate_plugin_directory(str(tmp_path))

    assert any(issue.code == "api_v2_data_contract_invalid" for issue in report.issues)


def test_strict_sandbox_flags_api_v2_legacy_data_calls_and_imports(tmp_path):
    """严格沙箱静态拦截 v2 旧数据上下文调用与旧数据库模块导入。"""
    (tmp_path / "backend").mkdir()
    (tmp_path / "plugin.yaml").write_text(
        "\n".join(
            (
                "id: v2_source_sample",
                "name: V2 source sample",
                "version: 1.0.0",
                "api_version: 2",
                "sdk_version: ^3.0",
                "permissions: []",
                "database_models: []",
                "cache_namespaces: []",
            )
        ),
        encoding="utf-8",
    )
    (tmp_path / "backend" / "__init__.py").write_text(
        "ctx.database\n"
        "plugin.get_database()\n"
        "ctx.cache_set('legacy-key', 'value', 60)\n"
        "from src.plugin_sdk.database import transaction\n",
        encoding="utf-8",
    )

    report = validate_plugin_directory(str(tmp_path))

    issue_codes = {issue.code for issue in report.issues}
    assert "api_v2_legacy_data_context" in issue_codes
    assert "api_v2_legacy_data_call" in issue_codes
    assert "api_v2_legacy_data_import" in issue_codes
