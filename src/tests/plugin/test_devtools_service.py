"""插件开发者工具服务的单元测试。

覆盖用户偏好的敏感值拦截与乐观版本、跟踪会话的幂等与容量上限、事件缓冲脱敏、
Source Map 反解与索引暴露、诊断信息的契约面合并，以及模型行预览、审计作用域、
探测默认 dry-run 与 Devtools 作业 Worker 的状态推进。
"""
from __future__ import annotations

import os

import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django

django.setup()

from django.db import connection

from src.apps.plugin.services import devtools_service


def test_redis_stream_capability_probe_rejects_partial_clients():
    """验证能力探测拒绝缺少完整方法集的假 Redis 客户端。"""

    class PartialClient:
        """只提供 xadd 的残缺客户端。"""

        def xadd(self):
            """返回空值以模拟不完整的流客户端。"""
            return None

    assert devtools_service._redis_stream_supported(None) is False
    assert devtools_service._redis_stream_supported(PartialClient()) is False


@pytest.mark.django_db(transaction=True)
def test_user_preferences_reject_sensitive_values():
    """验证用户偏好拒绝写入敏感键值。"""
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    user = User.objects.create(userName="pref-owner", password="x", passwordSalt="salt")
    Plugin.objects.create(
        name="pref-plugin",
        version="1.0.0",
        manifest={"permissions": ["plugin.preference.write"]},
        directory_name="pref-plugin",
    )

    with pytest.raises(devtools_service.PluginPreferenceValidationError):
        devtools_service.upsert_user_preferences(
            "pref-plugin",
            user.id,
            [{"namespace": "default", "key": "access_token", "value": "secret"}],
        )


@pytest.mark.django_db(transaction=True)
def test_user_preferences_use_optimistic_version():
    """验证用户偏好走乐观版本号，过期版本触发冲突异常。"""
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    user = User.objects.create(userName="pref-version", password="x", passwordSalt="salt")
    Plugin.objects.create(
        name="pref-version-plugin",
        version="1.0.0",
        manifest={"permissions": ["plugin.preference.write"]},
        directory_name="pref-version-plugin",
    )

    created = devtools_service.upsert_user_preferences(
        "pref-version-plugin",
        user.id,
        [{"namespace": "table", "key": "columns", "value": ["name"]}],
    )
    assert created["preferences"][0]["version"] == 1

    updated = devtools_service.upsert_user_preferences(
        "pref-version-plugin",
        user.id,
        [{"namespace": "table", "key": "columns", "value": ["name", "status"], "version": 1}],
    )
    assert updated["preferences"][0]["version"] == 2

    with pytest.raises(devtools_service.PluginPreferenceConflictError):
        devtools_service.upsert_user_preferences(
            "pref-version-plugin",
            user.id,
            [{"namespace": "table", "key": "columns", "value": [], "version": 1}],
        )


@pytest.mark.django_db(transaction=True)
def test_trace_session_reuses_idempotency_key():
    """验证相同幂等键复用同一个跟踪会话。"""
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    user = User.objects.create(userName="trace-owner", password="x", passwordSalt="salt")
    Plugin.objects.create(
        name="trace-plugin",
        version="1.0.0",
        manifest={},
        directory_name="trace-plugin",
    )

    first = devtools_service.create_trace_session(
        "trace-plugin",
        user.id,
        scopes=["api"],
        idempotency_key="same-key",
    )
    second = devtools_service.create_trace_session(
        "trace-plugin",
        user.id,
        scopes=["api"],
        idempotency_key="same-key",
    )

    assert first["trace_session"]["session_id"] == second["trace_session"]["session_id"]
    assert second["reused"] is True


@pytest.mark.django_db(transaction=True)
def test_trace_session_reuses_active_session_for_same_user_plugin():
    """验证同一用户在同一插件上复用活跃会话，不重复开新会话。"""
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    user = User.objects.create(userName="trace-active-owner", password="x", passwordSalt="salt")
    Plugin.objects.create(
        name="trace-active-plugin",
        version="1.0.0",
        manifest={},
        directory_name="trace-active-plugin",
    )

    first = devtools_service.create_trace_session("trace-active-plugin", user.id, scopes=["api"])
    second = devtools_service.create_trace_session("trace-active-plugin", user.id, scopes=["frontend"])

    assert first["trace_session"]["session_id"] == second["trace_session"]["session_id"]
    assert second["reused"] is True
    assert second["limit"] == "active_session_per_user_plugin"


@pytest.mark.django_db(transaction=True)
def test_trace_session_limits_active_sessions_per_plugin():
    """验证活跃会话数达到单插件上限后拒绝新建。"""
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    Plugin.objects.create(
        name="trace-cap-plugin",
        version="1.0.0",
        manifest={},
        directory_name="trace-cap-plugin",
    )
    users = [
        User.objects.create(userName=f"trace-cap-user-{index}", password="x", passwordSalt=f"salt-{index}")
        for index in range(4)
    ]

    for user in users[:3]:
        devtools_service.create_trace_session("trace-cap-plugin", user.id, scopes=["api"])

    with pytest.raises(devtools_service.PluginDevtoolsUnavailableError):
        devtools_service.create_trace_session("trace-cap-plugin", users[3].id, scopes=["api"])


@pytest.mark.django_db(transaction=True)
def test_trace_events_are_buffered_and_redacted():
    """验证跟踪事件被缓冲，且敏感字段在读取前已脱敏。"""
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    user = User.objects.create(userName="trace-events", password="x", passwordSalt="salt")
    Plugin.objects.create(
        name="trace-events-plugin",
        version="1.0.0",
        manifest={},
        directory_name="trace-events-plugin",
    )

    session = devtools_service.create_trace_session("trace-events-plugin", user.id, scopes=["debug"])
    session_id = session["trace_session"]["session_id"]
    recorded = devtools_service.record_trace_event(
        "trace-events-plugin",
        session_id=session_id,
        actor_id=user.id,
        event_type="plugin.debug.sample",
        data={"access_token": "secret-value", "message": "hello"},
        source="test",
    )
    listed = devtools_service.list_trace_events("trace-events-plugin", user.id, session_id=session_id, limit=10)

    assert recorded["recorded"] == 1
    assert listed["buffer"]["status"] == "ok"
    assert listed["events"][0]["event_type"] == "plugin.debug.sample"
    assert listed["events"][0]["data"]["access_token"] != "secret-value"
    assert listed["events"][0]["data"]["message"] == "hello"


@pytest.mark.django_db(transaction=True)
def test_user_preferences_require_plugin_declared_permission():
    """验证插件未声明偏好权限时读取偏好被拒绝。"""
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    user = User.objects.create(userName="pref-no-perm", password="x", passwordSalt="salt")
    Plugin.objects.create(
        name="pref-no-perm-plugin",
        version="1.0.0",
        manifest={"permissions": []},
        directory_name="pref-no-perm-plugin",
    )

    with pytest.raises(devtools_service.PluginDevtoolsPermissionError):
        devtools_service.list_user_preferences("pref-no-perm-plugin", user.id)


@pytest.mark.django_db(transaction=True)
def test_symbolicate_stacktrace_uses_source_map_index():
    """验证堆栈反解使用 Source Map 索引还原源文件位置。"""
    from src.apps.plugin.models import Plugin, PluginBuildArtifact

    plugin = Plugin.objects.create(
        name="sourcemap-plugin",
        version="1.0.0",
        manifest={},
        directory_name="sourcemap-plugin",
    )
    PluginBuildArtifact.objects.create(
        plugin=plugin,
        package_hash="sha256-map",
        source_map_index={
            "format": "tenon-plugin-sourcemap-index-v1",
            "maps": [
                {
                    "map": "assets/App.js.map",
                    "file": "assets/App.js",
                    "sources": ["App.vue"],
                    "source_count": 1,
                }
            ],
        },
    )

    result = devtools_service.symbolicate_stacktrace(
        "sourcemap-plugin",
        {"stack": "at render (assets/App.js:10:42)", "trace_id": "trace-1"},
    )

    assert result["trace_id"] == "trace-1"
    assert result["frames"][0]["source"]["file"] == "App.vue"
    assert result["frames"][0]["source"]["inferred"] is True


@pytest.mark.django_db(transaction=True)
def test_source_map_index_exposes_flat_entries_for_workbench():
    """验证 Source Map 索引为工作台暴露扁平条目与原始 sources。"""
    from src.apps.plugin.models import Plugin, PluginBuildArtifact

    plugin = Plugin.objects.create(
        name="sourcemap-index-plugin",
        version="1.0.0",
        manifest={},
        directory_name="sourcemap-index-plugin",
    )
    PluginBuildArtifact.objects.create(
        plugin=plugin,
        package_hash="sha256-map-index",
        source_map_index={
            "maps": [
                {
                    "map": "assets/App.js.map",
                    "file": "assets/App.js",
                    "sources": ["frontend/App.vue"],
                }
            ],
        },
    )

    result = devtools_service.source_map_index("sourcemap-index-plugin")

    assert result["package_hash"] == "sha256-map-index"
    assert result["available"] is True
    assert result["entries"][0]["file"] == "assets/App.js"
    assert result["maps"][0]["sources"] == ["frontend/App.vue"]


@pytest.mark.django_db(transaction=True)
def test_source_map_index_reports_unavailable_without_build_artifact():
    """验证没有构建产物时 Source Map 索引上报为不可用。"""
    from src.apps.plugin.models import Plugin

    Plugin.objects.create(
        name="sourcemap-empty-plugin",
        version="1.0.0",
        manifest={},
        directory_name="sourcemap-empty-plugin",
    )

    result = devtools_service.source_map_index("sourcemap-empty-plugin")

    assert result["available"] is False
    assert result["entries"] == []
    assert "Source Map" in result["message"]


@pytest.mark.django_db(transaction=True)
def test_diagnostics_merges_hook_decorator_contract_surfaces(tmp_path, monkeypatch):
    """诊断应合并插件源码里用装饰器声明的 hook / action 契约面。

    夹具用合成插件（自写 plugin.yaml + backend/hooks.py），不依赖任何真实
    内置插件的目录与清单内容。
    """
    from src.apps.plugin.models import Plugin

    plugin_dir = tmp_path / "contract-scan-plugin"
    backend_dir = plugin_dir / "backend"
    backend_dir.mkdir(parents=True)
    (plugin_dir / "plugin.yaml").write_text(
        "id: contract-scan-plugin\nname: Contract Scan\nversion: 1.0.0\n",
        encoding="utf-8",
    )
    (backend_dir / "hooks.py").write_text(
        """
from src.plugin_sdk.hooks import node_action, plugin_hook

@plugin_hook("before_sync", payload_schema={"type": "object", "properties": {"target": {"type": "string"}}})
def before_sync(payload):
    return {"ok": True}

@node_action("restart_service", payload_schema={"type": "object", "properties": {"service": {"type": "string"}}})
def restart_service(payload):
    return {"ok": True}
        """,
        encoding="utf-8",
    )
    monkeypatch.setattr(devtools_service.plugin_manager, "get_plugins_dir", lambda: str(tmp_path))
    Plugin.objects.create(
        name="contract-scan-plugin",
        version="1.0.0",
        manifest={},
        directory_name="contract-scan-plugin",
    )

    diagnostics = devtools_service.plugin_diagnostics("contract-scan-plugin")
    registry = diagnostics["registry"]

    assert registry["hook_scan"]["scanned_files"] > 0
    assert any(item["name"] == "before_sync" for item in registry["plugin_hooks"])
    assert any(item["name"] == "restart_service" for item in registry["node_actions"])


@pytest.mark.django_db(transaction=True)
def test_diagnostics_falls_back_to_stored_manifest_when_local_yaml_is_invalid(tmp_path, monkeypatch):
    """验证本地 plugin.yaml 非法时诊断回退到数据库中存储的清单。"""
    from src.apps.plugin.models import Plugin

    plugin_dir = tmp_path / "invalid-manifest-plugin"
    plugin_dir.mkdir()
    (plugin_dir / "plugin.yaml").write_text("frontend: [unterminated", encoding="utf-8")
    monkeypatch.setattr(devtools_service.plugin_manager, "get_plugins_dir", lambda: str(tmp_path))
    Plugin.objects.create(
        name="invalid-manifest-plugin",
        version="1.0.0",
        manifest={"sdk_version": "3.0"},
        directory_name="invalid-manifest-plugin",
    )

    diagnostics = devtools_service.plugin_diagnostics("invalid-manifest-plugin")

    assert diagnostics["manifest"]["sdk_version"] == "3.0"


@pytest.mark.django_db(transaction=True)
def test_diagnostics_exposes_hook_and_action_payload_schema(tmp_path, monkeypatch):
    """验证诊断暴露 hook 与 action 的 payload schema 细节。"""
    from src.apps.plugin.models import Plugin

    plugin_dir = tmp_path / "schema-plugin"
    backend_dir = plugin_dir / "backend"
    backend_dir.mkdir(parents=True)
    (plugin_dir / "plugin.yaml").write_text(
        "id: schema-plugin\nname: Schema\nversion: 1.0.0\n",
        encoding="utf-8",
    )
    (backend_dir / "hooks.py").write_text(
        """
from src.plugin_sdk.hooks import node_action, plugin_hook

@plugin_hook("before_sync", payload_schema={"type": "object", "properties": {"target": {"type": "string", "example": "node-1"}}})
def before_sync(payload):
    return {"ok": True}

@node_action("restart_service", payload_schema={"type": "object", "properties": {"service": {"type": "string", "default": "nginx"}}})
def restart_service(payload):
    return {"ok": True}
        """,
        encoding="utf-8",
    )
    monkeypatch.setattr(devtools_service.plugin_manager, "get_plugins_dir", lambda: str(tmp_path))
    Plugin.objects.create(
        name="schema-plugin",
        version="1.0.0",
        manifest={},
        directory_name="schema-plugin",
    )

    diagnostics = devtools_service.plugin_diagnostics("schema-plugin")
    hook = next(item for item in diagnostics["registry"]["plugin_hooks"] if item["name"] == "before_sync")
    action = next(item for item in diagnostics["registry"]["node_actions"] if item["name"] == "restart_service")

    assert hook["payload_schema"]["properties"]["target"]["example"] == "node-1"
    assert action["payload_schema"]["properties"]["service"]["default"] == "nginx"


@pytest.mark.django_db(transaction=True)
def test_diagnostics_reports_actual_frontend_sdk_and_ui_usage(tmp_path, monkeypatch):
    """验证诊断按前端源码实际引用统计 SDK 与 UI 组件用量。"""
    from src.apps.plugin.models import Plugin

    plugin_dir = tmp_path / "usage-plugin"
    frontend_dir = plugin_dir / "frontend"
    frontend_dir.mkdir(parents=True)
    (plugin_dir / "plugin.yaml").write_text(
        "id: usage-plugin\nname: Usage\nversion: 1.0.0\nfrontend:\n  root: frontend\n",
        encoding="utf-8",
    )
    (frontend_dir / "App.vue").write_text(
        """
        <template>
          <PluginSchemaForm />
          <plugin-task-progress />
        </template>
        <script setup lang="ts">
        import { usePluginUpload, usePluginTheme } from '@tenon/plugin-sdk'
        const upload = usePluginUpload()
        const theme = usePluginTheme()
        </script>
        """,
        encoding="utf-8",
    )
    monkeypatch.setattr(devtools_service.plugin_manager, "get_plugins_dir", lambda: str(tmp_path))
    Plugin.objects.create(
        name="usage-plugin",
        version="1.0.0",
        manifest={"frontend": {"root": "frontend"}},
        directory_name="usage-plugin",
    )

    diagnostics = devtools_service.plugin_diagnostics("usage-plugin")
    usage = diagnostics["runtime_usage"]

    assert usage["frontend_sdk"] == ["usePluginUpload", "usePluginTheme"]
    assert usage["frontend_ui"] == ["PluginSchemaForm", "PluginTaskProgress"]
    assert usage["scanned_files"] == 1
    assert "usePluginSDK" not in usage["frontend_sdk"]


@pytest.mark.django_db(transaction=True)
def test_devtools_model_rows_are_bounded_to_plugin_models():
    """模型行预览只能读插件自己声明的模型，且返回分页与字段元数据。

    夹具用合成插件在 manifest 里声明 ``database_models``；不依赖任何真实
    插件目录，也不引用宿主模型。
    """
    from src.apps.plugin.models import Plugin

    plugin_id = "bounded-model-preview-plugin"
    Plugin.objects.create(
        name=plugin_id,
        version="1.0.0",
        manifest={
            "database_models": [
                {
                    "name": "Session",
                    "table": "session",
                    "fields": {
                        "id": {"type": "int", "primary_key": True},
                        "user_id": {"type": "int", "index": True, "foreign_key": True},
                    },
                },
            ],
        },
        directory_name=plugin_id,
    )

    data = devtools_service.list_model_rows(plugin_id, "Session")

    assert data["model"]["name"] == "Session"
    assert data["pagination"]["page_size"] == 25
    assert data["pagination"]["max_page"] >= 1
    assert "has_next" in data["pagination"]
    assert any(field["name"] == "user_id" and field.get("type") == "int" for field in data["declared_fields"])
    assert any(field["name"] == "user_id" and field.get("foreign_key") for field in data["declared_fields"])
    if data["columns"]:
        assert {"name", "declared"}.issubset(data["columns"][0].keys())
    assert data["available"] in {True, False}


@pytest.mark.django_db(transaction=True)
def test_devtools_model_rows_include_database_foreign_key_relations():
    """验证模型行预览带上数据库层面的外键关联信息。"""
    from src.apps.plugin.core.database import normalize_plugin_table_name
    from src.apps.plugin.models import Plugin

    plugin_id = "fk-preview-plugin"
    parent_table = normalize_plugin_table_name(plugin_id, "parent")
    child_table = normalize_plugin_table_name(plugin_id, "child")
    Plugin.objects.create(
        name=plugin_id,
        version="1.0.0",
        manifest={
            "database_models": [
                {
                    "name": "Parent",
                    "table": "parent",
                    "fields": {
                        "id": {"type": "int", "primary_key": True},
                    },
                },
                {
                    "name": "Child",
                    "table": "child",
                    "fields": {
                        "id": {"type": "int", "primary_key": True},
                        "parent_id": {"type": "int"},
                    },
                },
            ],
        },
        directory_name=plugin_id,
    )
    with connection.cursor() as cursor:
        cursor.execute(f'DROP TABLE IF EXISTS "{child_table}"')
        cursor.execute(f'DROP TABLE IF EXISTS "{parent_table}"')
        cursor.execute(f'CREATE TABLE "{parent_table}" (id integer primary key)')
        cursor.execute(
            f'CREATE TABLE "{child_table}" (id integer primary key, parent_id integer REFERENCES "{parent_table}"(id))'
        )
        cursor.execute(f'INSERT INTO "{parent_table}" (id) VALUES (1)')
        cursor.execute(f'INSERT INTO "{child_table}" (id, parent_id) VALUES (7, 1)')

    try:
        data = devtools_service.list_model_rows(plugin_id, "Child")
    finally:
        with connection.cursor() as cursor:
            cursor.execute(f'DROP TABLE IF EXISTS "{child_table}"')
            cursor.execute(f'DROP TABLE IF EXISTS "{parent_table}"')

    assert data["available"] is True
    assert data["rows"] == [{"id": 7, "parent_id": 1}]
    assert any(
        relation["field"] == "parent_id"
        and relation["table"] == parent_table
        and relation["column"] == "id"
        and relation["source"] == "database"
        for relation in data["relations"]
    )


@pytest.mark.django_db(transaction=True)
def test_devtools_audit_records_are_scoped_to_plugin_prefix():
    """验证审计记录按插件模块前缀限定作用域，不串插件。"""
    from src.apps.audit.models import Audit
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    user = User.objects.create(userName="audit-scope-user", password="x", passwordSalt="audit-scope-salt")
    Plugin.objects.create(
        name="audit-scope-plugin",
        version="1.0.0",
        manifest={},
        directory_name="audit-scope-plugin",
    )
    Audit.objects.create(user=user, action="插件动作", module="插件:audit-scope-plugin/devtools", content="ok")
    Audit.objects.create(user=user, action="其他动作", module="插件:other-plugin/devtools", content="no")

    data = devtools_service.list_audit_records("audit-scope-plugin")

    assert data["pagination"]["total"] == 1
    assert data["rows"][0]["content"] == "ok"
    assert data["rows"][0]["module"].startswith("插件:audit-scope-plugin")


@pytest.mark.django_db(transaction=True)
def test_devtools_hook_and_action_probe_default_to_dry_run():
    """验证 hook 与 action 探测默认以 dry-run 模式执行。"""
    from unittest.mock import MagicMock

    from src.apps.plugin.models import Plugin

    Plugin.objects.create(
        name="probe-dry-plugin",
        version="1.0.0",
        manifest={
            "plugin_hooks": [{"name": "before_sync", "description": "test hook"}],
            "node_actions": [{"name": "ping", "needs_signature": True}],
        },
        directory_name="probe-dry-plugin",
    )
    devtools_service.plugin_manager.registry.register_node_action(
        "probe-dry-plugin",
        "ping",
        MagicMock(return_value={"ok": True}),
        needs_signature=True,
    )

    hook = devtools_service.probe_plugin_hook(
        "probe-dry-plugin",
        hook_name="before_sync",
        payload={"token": "secret"},
    )
    action = devtools_service.probe_node_action(
        "probe-dry-plugin",
        action_name="plugin:probe-dry-plugin:ping",
        payload={"node_uuid": "n1"},
    )

    assert hook["dry_run"] is True
    assert action["dry_run"] is True
    assert action["full_action"] == "plugin:probe-dry-plugin:ping"


@pytest.mark.django_db(transaction=True)
def test_devtools_job_worker_updates_status_and_result():
    """验证 Devtools 作业 Worker 推进状态、写入结果并反映到诊断。"""
    from unittest.mock import patch

    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    user = User.objects.create(userName="devtools-job-user", password="x", passwordSalt="salt")
    Plugin.objects.create(
        name="devtools-job-plugin",
        version="1.0.0",
        manifest={"id": "devtools-job-plugin", "version": "1.0.0", "sdk_version": "^2.0", "package_format": 2},
        directory_name="devtools-job-plugin",
    )

    with patch("src.apps.plugin.services.devtools_service._enqueue_devtools_worker_task"):
        queued = devtools_service.enqueue_devtools_job(
            "validate",
            {"plugin_id": "devtools-job-plugin", "idempotency_key": "worker-job"},
            actor_id=user.id,
            idempotency_key="worker-job",
        )

    job_id = queued["job"]["job_id"]
    result = devtools_service.run_devtools_job_worker({"job_id": job_id})
    diagnostics = devtools_service.plugin_diagnostics("devtools-job-plugin")

    assert result["success"] is True
    assert result["job"]["status"] == "succeeded"
    assert result["job"]["result"]["valid"] is True
    assert diagnostics["artifacts"]["latest_devtools_job"]["job_id"] == job_id
    assert diagnostics["artifacts"]["latest_devtools_job"]["status"] == "succeeded"
