"""退役插件接替契约（``retired_plugin_contracts``）的通用机制测试。

宿主机制不绑定任何具体插件：测试用合成插件 ID 与前缀，验证声明校验、
清单发现与五步幂等清理。
"""

from __future__ import annotations

from pathlib import Path

import pytest
from django.db import connection

from src.apps.plugin.core.retired_contracts import (
    RetiredPluginCleanupResult,
    RetiredPluginContract,
    apply_retired_contracts,
    discover_retired_contracts,
    normalize_retired_contracts,
)
from src.tests.base import BaseTestCase


RETIRED_ID = "sample-retired-plugin"
CURRENT_ID = "sample-current-plugin"


def _contract() -> RetiredPluginContract:
    return RetiredPluginContract(
        retired_plugin_ids=(RETIRED_ID,),
        legacy_table_prefixes=(("plugin_sample_retired_", "plugin_sample_current_"),),
        permission_node_prefix_rewrites=(
            ("plugin.sample-retired-plugin.", "plugin.sample-current-plugin."),
            ("sample.legacy.", "plugin.sample-current-plugin.legacy."),
        ),
        guard_kind_prefix_rewrites=(
            ("plugin:sample-retired-plugin/", "plugin:sample-current-plugin/"),
        ),
    )


class RetiredContractValidationTests(BaseTestCase):
    def test_missing_section_is_empty(self):
        assert normalize_retired_contracts({}) == ()

    def test_unknown_entry_field_rejected(self):
        with pytest.raises(ValueError, match="未知字段"):
            normalize_retired_contracts({
                "retired_plugin_contracts": [{
                    "retired_plugin_ids": [RETIRED_ID],
                    "unexpected": True,
                }],
            })

    def test_empty_retired_ids_rejected(self):
        with pytest.raises(ValueError, match="retired_plugin_ids"):
            normalize_retired_contracts({
                "retired_plugin_contracts": [{"retired_plugin_ids": []}],
            })

    def test_rewrite_entry_requires_exact_keys(self):
        with pytest.raises(ValueError, match="old/new"):
            normalize_retired_contracts({
                "retired_plugin_contracts": [{
                    "retired_plugin_ids": [RETIRED_ID],
                    "legacy_table_prefixes": [{"old": "a_"}],
                }],
            })


def test_discovers_contract_from_plugin_manifest(tmp_path, monkeypatch):
    from src.apps.plugin.core.manager import plugin_manager

    plugin_dir = tmp_path / CURRENT_ID
    plugin_dir.mkdir()
    (plugin_dir / "plugin.yaml").write_text(
        "id: sample-current-plugin\n"
        "name: Sample Current\n"
        "version: 1.0.0\n"
        "api_version: 2\n"
        "sdk_version: ^4.0\n"
        "retired_plugin_contracts:\n"
        "  - retired_plugin_ids: [sample-retired-plugin]\n"
        "    legacy_table_prefixes:\n"
        "      - old: plugin_sample_retired_\n"
        "        new: plugin_sample_current_\n"
        "    permission_node_prefix_rewrites:\n"
        "      - old: plugin.sample-retired-plugin.\n"
        "        new: plugin.sample-current-plugin.\n"
        "    guard_kind_prefix_rewrites:\n"
        "      - old: plugin:sample-retired-plugin/\n"
        "        new: plugin:sample-current-plugin/\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(plugin_manager, "get_builtin_plugins_dirs", lambda: [])
    monkeypatch.setattr(plugin_manager, "get_plugins_dir", lambda: str(tmp_path))

    contracts = discover_retired_contracts()

    assert len(contracts) == 1
    contract = contracts[0]
    assert contract.retired_plugin_ids == (RETIRED_ID,)
    assert contract.legacy_table_prefixes == (
        ("plugin_sample_retired_", "plugin_sample_current_"),
    )
    assert contract.permission_node_prefix_rewrites[0] == (
        "plugin.sample-retired-plugin.", "plugin.sample-current-plugin.",
    )
    assert contract.guard_kind_prefix_rewrites == (
        ("plugin:sample-retired-plugin/", "plugin:sample-current-plugin/"),
    )


class RetiredContractApplyTests(BaseTestCase):
    def _create_legacy_tables(self) -> None:
        with connection.cursor() as cursor:
            cursor.execute(
                'CREATE TABLE "plugin_sample_retired_queue_entry" '
                "(id char(32) primary key, job_id char(32), state varchar(16))"
            )
            cursor.execute(
                'CREATE TABLE "plugin_sample_current_queue_entry" '
                "(id char(32) primary key, job_id char(32), state varchar(16), extra varchar(16))"
            )
            cursor.execute(
                'INSERT INTO "plugin_sample_retired_queue_entry" (id, job_id, state) '
                "VALUES ('q1', 'j1', 'waiting')"
            )

    def _drop_tables(self) -> None:
        with connection.cursor() as cursor:
            cursor.execute('DROP TABLE IF EXISTS "plugin_sample_retired_queue_entry"')
            cursor.execute('DROP TABLE IF EXISTS "plugin_sample_current_queue_entry"')

    def test_apply_migrates_all_surfaces_and_is_idempotent(self):
        from src.apps.agent.models import AgentOperationModule
        from src.apps.core.guard.models import GuardDecisionLog
        from src.apps.permission_manager.models import (
            GroupPermissionNode,
            PermissionGroup,
            UserPermissionNode,
        )
        from src.apps.plugin.models import Plugin, PluginDevtoolsJob, PluginLifecycleHistory

        self._create_legacy_tables()
        self.addCleanup(self._drop_tables)

        group = PermissionGroup.objects.create(name="sample-retired-group")
        prefixed = GroupPermissionNode.objects.create(
            group=group, node="plugin.sample-retired-plugin.read",
        )
        existing = GroupPermissionNode.objects.create(
            group=group, node="plugin.sample-current-plugin.read",
        )
        bare = GroupPermissionNode.objects.create(group=group, node="sample.legacy.admin")
        user_node = UserPermissionNode.objects.create(
            user=self.admin_user, node="plugin.sample-retired-plugin.observe",
        )
        decision = GuardDecisionLog.objects.create(
            kind_id="plugin:sample-retired-plugin/submit_job",
            payload_hash="a" * 64,
        )
        AgentOperationModule.objects.create(
            module_id=RETIRED_ID, source_plugin_id=RETIRED_ID, operations=[],
        )
        AgentOperationModule.objects.create(
            module_id=CURRENT_ID, source_plugin_id=CURRENT_ID, operations=[],
        )
        self.create_plugin(name=RETIRED_ID, version="1.0.0")
        self.create_plugin(name=CURRENT_ID, version="2.0.0", status="enabled")
        PluginLifecycleHistory.objects.create(
            plugin_name=RETIRED_ID, lifecycle="upgrade", status="succeeded",
        )
        PluginDevtoolsJob.objects.create(
            plugin_name=RETIRED_ID, job_type="diagnostics", status="succeeded",
        )

        result = apply_retired_contracts((_contract(),))

        assert result.scheduler_tables_migrated == 1
        assert result.scheduler_tables_dropped == 1
        assert result.permission_nodes_rewritten == 3
        assert result.guard_kind_rows_rewritten == 1
        assert result.agent_tool_modules_removed == 1
        assert result.plugin_rows_removed == 1
        assert result.lifecycle_rows_removed == 2

        with connection.cursor() as cursor:
            cursor.execute('SELECT id, job_id, state FROM "plugin_sample_current_queue_entry"')
            assert cursor.fetchall() == [("q1", "j1", "waiting")]
            tables = set(connection.introspection.table_names(cursor))
        assert "plugin_sample_retired_queue_entry" not in tables
        assert not GroupPermissionNode.objects.filter(pk=prefixed.pk).exists()
        assert GroupPermissionNode.objects.filter(pk=existing.pk).exists()
        assert GroupPermissionNode.objects.get(pk=bare.pk).node == (
            "plugin.sample-current-plugin.legacy.admin"
        )
        assert UserPermissionNode.objects.get(pk=user_node.pk).node == (
            "plugin.sample-current-plugin.observe"
        )
        decision.refresh_from_db()
        assert decision.kind_id == "plugin:sample-current-plugin/submit_job"
        assert list(AgentOperationModule.objects.values_list("module_id", flat=True)) == [
            CURRENT_ID
        ]
        assert list(Plugin.objects.values_list("name", flat=True)) == [CURRENT_ID]
        assert not PluginLifecycleHistory.objects.exists()
        assert not PluginDevtoolsJob.objects.exists()

        # 幂等：第二次执行没有任何改动
        second = apply_retired_contracts((_contract(),))
        assert second == RetiredPluginCleanupResult(
            scheduler_tables_migrated=0,
            scheduler_tables_dropped=0,
            permission_nodes_rewritten=0,
            guard_kind_rows_rewritten=0,
            agent_tool_modules_removed=0,
            plugin_rows_removed=0,
            lifecycle_rows_removed=0,
        )

    def test_empty_contracts_is_noop(self):
        assert apply_retired_contracts(()) == RetiredPluginCleanupResult(
            scheduler_tables_migrated=0,
            scheduler_tables_dropped=0,
            permission_nodes_rewritten=0,
            guard_kind_rows_rewritten=0,
            agent_tool_modules_removed=0,
            plugin_rows_removed=0,
            lifecycle_rows_removed=0,
        )

    def test_target_missing_keeps_legacy_table(self):
        with connection.cursor() as cursor:
            cursor.execute(
                'CREATE TABLE "plugin_sample_retired_only" (id char(32) primary key)'
            )
        self.addCleanup(
            lambda: connection.cursor().execute(
                'DROP TABLE IF EXISTS "plugin_sample_retired_only"'
            )
        )

        result = apply_retired_contracts((_contract(),))

        assert result.scheduler_tables_migrated == 0
        assert result.scheduler_tables_dropped == 0
        with connection.cursor() as cursor:
            assert "plugin_sample_retired_only" in set(
                connection.introspection.table_names(cursor)
            )
