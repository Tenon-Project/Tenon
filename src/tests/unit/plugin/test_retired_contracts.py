"""退役插件接替契约（``retired_plugin_contracts``）的通用机制测试。

宿主机制不绑定任何具体插件：测试用合成插件 ID 与前缀，验证声明校验、
清单发现、外键安全删除、非空目标合并与幂等清理。
"""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from django.db import connection
from django.utils import timezone

from src.apps.plugin.core.retired_contracts import (
    RetiredPluginCleanupResult,
    RetiredPluginContract,
    apply_retired_contracts,
    discover_retired_contracts,
    migrate_legacy_tables,
    normalize_retired_contracts,
)
from src.tests.base import BaseTestCase


RETIRED_ID = "sample-retired-plugin"
CURRENT_ID = "sample-current-plugin"
RETIRED_TOKEN = "plugin_sample_retired_plugin_"
CURRENT_TOKEN = "plugin_sample_current_plugin_"
LEGACY_TABLE = f"{RETIRED_TOKEN}queue_entry"
TARGET_TABLE = f"{CURRENT_TOKEN}queue_entry"


def _contract() -> RetiredPluginContract:
    return RetiredPluginContract(
        declared_by=CURRENT_ID,
        retired_plugin_ids=(RETIRED_ID,),
        legacy_table_prefixes=((RETIRED_TOKEN, CURRENT_TOKEN),),
        permission_node_prefix_rewrites=(
            ("plugin.sample-retired-plugin.", "plugin.sample-current-plugin."),
            ("sample.legacy.", "plugin.sample-current-plugin.legacy."),
        ),
        guard_kind_prefix_rewrites=(
            ("plugin:sample-retired-plugin/", "plugin:sample-current-plugin/"),
        ),
    )


def _empty_result() -> RetiredPluginCleanupResult:
    return RetiredPluginCleanupResult(
        legacy_tables_migrated=0,
        legacy_tables_dropped=0,
        legacy_tables_pending=0,
        permission_nodes_rewritten=0,
        guard_kind_rows_rewritten=0,
        agent_tool_modules_removed=0,
        plugin_rows_removed=0,
        lifecycle_rows_removed=0,
    )


def _manifest_with(contract_body: str) -> dict:
    return {
        "id": CURRENT_ID,
        "retired_plugin_contracts": [
            {"retired_plugin_ids": [RETIRED_ID], **contract_body},
        ],
    }


class RetiredContractValidationTests(BaseTestCase):
    def test_missing_section_is_empty(self):
        assert normalize_retired_contracts({}) == ()

    def test_unknown_entry_field_rejected(self):
        with pytest.raises(ValueError, match="未知字段"):
            normalize_retired_contracts(_manifest_with({"unexpected": True}))

    def test_empty_retired_ids_rejected(self):
        with pytest.raises(ValueError, match="retired_plugin_ids"):
            normalize_retired_contracts({
                "id": CURRENT_ID,
                "retired_plugin_contracts": [{"retired_plugin_ids": []}],
            })

    def test_rewrite_entry_requires_exact_keys(self):
        with pytest.raises(ValueError, match="old/new"):
            normalize_retired_contracts(_manifest_with({
                "legacy_table_prefixes": [{"old": "plugin_sample_retired_plugin_"}],
            }))

    def test_self_retirement_rejected(self):
        with pytest.raises(ValueError, match="退役自身"):
            normalize_retired_contracts({
                "id": CURRENT_ID,
                "retired_plugin_contracts": [
                    {"retired_plugin_ids": [CURRENT_ID]},
                ],
            })

    def test_identity_table_rewrite_rejected(self):
        with pytest.raises(ValueError, match="old == new"):
            normalize_retired_contracts(_manifest_with({
                "legacy_table_prefixes": [
                    {"old": "plugin_sample_retired_plugin_", "new": "plugin_sample_retired_plugin_"},
                ],
            }))

    def test_table_prefix_outside_retired_namespace_rejected(self):
        with pytest.raises(ValueError, match="命名空间"):
            normalize_retired_contracts(_manifest_with({
                "legacy_table_prefixes": [
                    {"old": "plugin_other_plugin_", "new": "plugin_sample_current_plugin_"},
                ],
            }))

    def test_table_prefix_must_target_declaring_plugin(self):
        with pytest.raises(ValueError, match="声明插件"):
            normalize_retired_contracts(_manifest_with({
                "legacy_table_prefixes": [
                    {"old": "plugin_sample_retired_plugin_", "new": "plugin_someone_else_"},
                ],
            }))

    def test_permission_identity_rewrite_rejected(self):
        with pytest.raises(ValueError, match="old == new"):
            normalize_retired_contracts(_manifest_with({
                "permission_node_prefix_rewrites": [
                    {"old": "plugin.sample-retired-plugin.", "new": "plugin.sample-retired-plugin."},
                ],
            }))

    def test_guard_prefix_nesting_rejected(self):
        with pytest.raises(ValueError, match="互为前缀"):
            normalize_retired_contracts(_manifest_with({
                "guard_kind_prefix_rewrites": [
                    {"old": "plugin:sample-retired-plugin/", "new": "plugin:sample-retired-plugin/extra/"},
                ],
            }))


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
        "      - old: plugin_sample_retired_plugin_\n"
        "        new: plugin_sample_current_plugin_\n"
        "    permission_node_prefix_rewrites:\n"
        "      - old: plugin.sample-retired-plugin.\n"
        "        new: plugin.sample-current-plugin.\n"
        "    guard_kind_prefix_rewrites:\n"
        "      - old: plugin:sample-retired-plugin/\n"
        "        new: plugin:sample-current-plugin/\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(plugin_manager, "get_builtin_plugins_dirs", lambda: [str(tmp_path)])
    monkeypatch.setattr(plugin_manager, "get_plugins_dir", lambda: str(tmp_path / "external"))

    contracts = discover_retired_contracts(str(plugin_dir))

    assert len(contracts) == 1
    contract = contracts[0]
    assert contract.declared_by == CURRENT_ID
    assert contract.retired_plugin_ids == (RETIRED_ID,)
    assert contract.legacy_table_prefixes == (
        ("plugin_sample_retired_plugin_", "plugin_sample_current_plugin_"),
    )
    assert contract.permission_node_prefix_rewrites[0] == (
        "plugin.sample-retired-plugin.", "plugin.sample-current-plugin.",
    )
    assert contract.guard_kind_prefix_rewrites == (
        ("plugin:sample-retired-plugin/", "plugin:sample-current-plugin/"),
    )

    monkeypatch.setattr(plugin_manager, "get_builtin_plugins_dirs", lambda: [])
    monkeypatch.setattr(plugin_manager, "get_plugins_dir", lambda: str(tmp_path))
    assert discover_retired_contracts(str(plugin_dir)) == ()


def test_discovers_rejects_retiring_a_present_plugin(tmp_path, monkeypatch):
    from src.apps.plugin.core.manager import plugin_manager

    current_dir = tmp_path / CURRENT_ID
    current_dir.mkdir()
    retired_dir = tmp_path / RETIRED_ID
    retired_dir.mkdir()
    (current_dir / "plugin.yaml").write_text(
        "id: sample-current-plugin\n"
        "name: Sample Current\n"
        "version: 1.0.0\n"
        "api_version: 2\n"
        "sdk_version: ^4.0\n"
        "retired_plugin_contracts:\n"
        "  - retired_plugin_ids: [sample-retired-plugin]\n",
        encoding="utf-8",
    )
    (retired_dir / "plugin.yaml").write_text(
        "id: sample-retired-plugin\n"
        "name: Sample Retired\n"
        "version: 1.0.0\n"
        "api_version: 2\n"
        "sdk_version: ^4.0\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(plugin_manager, "get_builtin_plugins_dirs", lambda: [str(tmp_path)])
    monkeypatch.setattr(plugin_manager, "get_plugins_dir", lambda: str(tmp_path / "external"))

    with pytest.raises(ValueError, match="退役插件目录仍存在"):
        discover_retired_contracts(str(current_dir))


class RetiredContractApplyTests(BaseTestCase):
    def _create_legacy_tables(self) -> None:
        with connection.cursor() as cursor:
            cursor.execute(
                f'CREATE TABLE "{LEGACY_TABLE}" '
                "(id char(32) primary key, job_id char(32), state varchar(16))"
            )
            cursor.execute(
                f'CREATE TABLE "{TARGET_TABLE}" '
                "(id char(32) primary key, job_id char(32), state varchar(16), extra varchar(16))"
            )
            cursor.execute(
                f'INSERT INTO "{LEGACY_TABLE}" (id, job_id, state) '
                "VALUES ('q1', 'j1', 'waiting')"
            )

    def _drop_tables(self) -> None:
        with connection.cursor() as cursor:
            cursor.execute(f'DROP TABLE IF EXISTS "{LEGACY_TABLE}"')
            cursor.execute(f'DROP TABLE IF EXISTS "{TARGET_TABLE}"')

    def _enable_successor(self) -> None:
        from src.apps.plugin.models import Plugin

        Plugin.objects.create(name=CURRENT_ID, version="2.0.0", status="enabled", is_builtin=True)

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
        Plugin.objects.create(name=RETIRED_ID, version="1.0.0", is_builtin=True)
        self._enable_successor()
        PluginLifecycleHistory.objects.create(
            plugin_name=RETIRED_ID, lifecycle="upgrade", status="succeeded",
        )
        PluginDevtoolsJob.objects.create(
            plugin_name=RETIRED_ID, job_type="diagnostics", status="succeeded",
        )

        result = apply_retired_contracts((_contract(),))

        assert result.legacy_tables_migrated == 1
        assert result.legacy_tables_dropped == 1
        assert result.legacy_tables_pending == 0
        assert result.permission_nodes_rewritten == 2
        assert result.guard_kind_rows_rewritten == 1
        assert result.agent_tool_modules_removed == 1
        assert result.plugin_rows_removed == 1
        assert result.lifecycle_rows_removed == 2

        with connection.cursor() as cursor:
            cursor.execute(f'SELECT id, job_id, state FROM "{TARGET_TABLE}"')
            assert [(row[0].rstrip(), row[1].rstrip(), row[2]) for row in cursor.fetchall()] == [
                ("q1", "j1", "waiting"),
            ]
            tables = set(connection.introspection.table_names(cursor))
        assert LEGACY_TABLE not in tables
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
        assert apply_retired_contracts((_contract(),)) == _empty_result()

    def test_empty_contracts_is_noop(self):
        assert apply_retired_contracts(()) == _empty_result()

    def test_target_missing_keeps_legacy_table_and_plugin_row(self):
        from src.apps.plugin.models import Plugin

        self._enable_successor()
        with connection.cursor() as cursor:
            cursor.execute(
                'CREATE TABLE "plugin_sample_retired_plugin_only" (id char(32) primary key)'
            )
        self.addCleanup(
            lambda: connection.cursor().execute(
                'DROP TABLE IF EXISTS "plugin_sample_retired_plugin_only"'
            )
        )
        Plugin.objects.create(name=RETIRED_ID, version="1.0.0", is_builtin=True)

        result = apply_retired_contracts((_contract(),))

        assert result.legacy_tables_migrated == 0
        assert result.legacy_tables_dropped == 0
        assert result.legacy_tables_pending == 1
        with connection.cursor() as cursor:
            assert "plugin_sample_retired_plugin_only" in set(
                connection.introspection.table_names(cursor)
            )
        assert Plugin.objects.filter(name=RETIRED_ID).exists()

    def test_non_empty_target_merges_missing_rows_without_data_loss(self):
        self._enable_successor()
        with connection.cursor() as cursor:
            cursor.execute(
                f'CREATE TABLE "{LEGACY_TABLE}" '
                "(id char(32) primary key, job_id char(32), state varchar(16))"
            )
            cursor.execute(
                f'CREATE TABLE "{TARGET_TABLE}" '
                "(id char(32) primary key, job_id char(32), state varchar(16), extra varchar(16))"
            )
            cursor.execute(
                f'INSERT INTO "{LEGACY_TABLE}" (id, job_id, state) VALUES '
                "('q1', 'j1', 'waiting'), ('q2', 'j2', 'ready')"
            )
            cursor.execute(
                f'INSERT INTO "{TARGET_TABLE}" (id, job_id, state, extra) VALUES '
                "('q1', 'j1', 'waiting', 'new'), ('n1', 'j9', 'ready', 'new')"
            )
        self.addCleanup(self._drop_tables)

        result = migrate_legacy_tables((_contract(),))

        assert result == (1, 1, 0)
        with connection.cursor() as cursor:
            cursor.execute(f'SELECT id FROM "{TARGET_TABLE}" ORDER BY id')
            assert [row[0].rstrip() for row in cursor.fetchall()] == ["n1", "q1", "q2"]
            tables = set(connection.introspection.table_names(cursor))
        assert LEGACY_TABLE not in tables

    def test_non_empty_target_without_shared_primary_key_keeps_legacy(self):
        self._enable_successor()
        with connection.cursor() as cursor:
            cursor.execute(
                'CREATE TABLE "plugin_sample_retired_plugin_odd" (legacy_key char(32) primary key)'
            )
            cursor.execute(
                'CREATE TABLE "plugin_sample_current_plugin_odd" (id char(32) primary key, value text)'
            )
            cursor.execute(
                'INSERT INTO "plugin_sample_retired_plugin_odd" (legacy_key) VALUES (\'k1\')'
            )
        self.addCleanup(
            lambda: connection.cursor().execute(
                'DROP TABLE IF EXISTS "plugin_sample_retired_plugin_odd"'
            )
        )
        self.addCleanup(
            lambda: connection.cursor().execute(
                'DROP TABLE IF EXISTS "plugin_sample_current_plugin_odd"'
            )
        )

        with pytest.raises(ValueError, match="表结构不匹配"):
            migrate_legacy_tables((_contract(),))
        with connection.cursor() as cursor:
            assert "plugin_sample_retired_plugin_odd" in set(
                connection.introspection.table_names(cursor)
            )

    def test_disabled_successor_defers_cleanup(self):
        with connection.cursor() as cursor:
            cursor.execute(
                f'CREATE TABLE "{LEGACY_TABLE}" (id char(32) primary key)'
            )
        self.addCleanup(self._drop_tables)
        self.create_plugin(name=RETIRED_ID, version="1.0.0")
        self.create_plugin(name=CURRENT_ID, version="2.0.0", status="disabled")

        result = apply_retired_contracts((_contract(),))

        assert result == _empty_result()
        with connection.cursor() as cursor:
            assert LEGACY_TABLE in set(connection.introspection.table_names(cursor))
        from src.apps.plugin.models import Plugin
        assert Plugin.objects.filter(name=RETIRED_ID).exists()

    def test_active_secret_defers_retirement_without_deleting_data(self):
        from src.apps.plugin.models import Plugin, PluginSecret

        self._create_legacy_tables()
        self._enable_successor()
        retired = Plugin.objects.create(name=RETIRED_ID, version="1.0.0", is_builtin=True)
        secret = PluginSecret.objects.create(plugin=retired, key="active", encrypted_value="encrypted")
        with pytest.raises(ValueError, match="仍有有效密钥"):
            apply_retired_contracts((_contract(),))

        assert PluginSecret.objects.filter(pk=secret.pk).exists()
        with connection.cursor() as cursor:
            assert LEGACY_TABLE in connection.introspection.table_names(cursor)
            cursor.execute(f'SELECT COUNT(*) FROM "{TARGET_TABLE}"')
            assert cursor.fetchone() == (0,)

    def test_external_retired_plugin_row_is_protected(self):
        from src.apps.plugin.models import Plugin

        self._enable_successor()
        retired = Plugin.objects.create(name=RETIRED_ID, version="1.0.0", is_builtin=False)
        with pytest.raises(ValueError, match="外置插件"):
            apply_retired_contracts((_contract(),))
        assert Plugin.objects.filter(pk=retired.pk).exists()

    def test_copies_secret_reference_into_the_successor_namespace(self):
        self._enable_successor()
        ref = f"plugin-secret://{RETIRED_ID}/gang/old"
        new_ref = f"plugin-secret://{CURRENT_ID}/gang/old"
        unrelated = "plugin-secret://different-owner/gang/untouched"
        with connection.cursor() as cursor:
            for table in (LEGACY_TABLE, TARGET_TABLE):
                cursor.execute(f'CREATE TABLE "{table}" (id varchar(32) PRIMARY KEY, secret_ref varchar(255))')
            cursor.executemany(
                f'INSERT INTO "{LEGACY_TABLE}" VALUES (%s, %s)', [("first", ref), ("second", unrelated)],
            )
            cursor.execute(f'INSERT INTO "{TARGET_TABLE}" VALUES (%s, %s)', ["first", new_ref])

        contract = replace(_contract(), legacy_secret_ref_columns=(("queue_entry", "secret_ref"),))
        result = apply_retired_contracts((contract,))

        assert result.legacy_tables_dropped == 1
        with connection.cursor() as cursor:
            cursor.execute(f'SELECT * FROM "{TARGET_TABLE}" ORDER BY id')
            assert cursor.fetchall() == [("first", new_ref), ("second", unrelated)]

    def test_keeps_permanent_grant_when_successor_grant_expires(self):
        self._assert_retirement_keeps_active_grant(expired=False)

    def test_keeps_active_grant_when_successor_denial_has_expired(self):
        self._assert_retirement_keeps_active_grant(expired=True)

    def _assert_retirement_keeps_active_grant(self, *, expired: bool):
        from src.apps.permission_manager.models import PermissionCode, UserPermissionNode
        from src.apps.plugin.models import Plugin

        self._enable_successor()
        Plugin.objects.create(name=RETIRED_ID, version="1.0.0", is_builtin=True)
        old_node = f"plugin.{RETIRED_ID}.read"
        new_node = f"plugin.{CURRENT_ID}.read"
        old_code = PermissionCode.objects.create(code=old_node, module_id=RETIRED_ID)
        new_code = PermissionCode.objects.create(code=new_node, module_id=CURRENT_ID)
        UserPermissionNode.objects.create(user=self.admin_user, node=old_node, value=True)
        existing = UserPermissionNode.objects.create(
            user=self.admin_user, node=new_node, value=not expired,
            expires_at=timezone.now() + timedelta(hours=-1 if expired else 1),
        )

        result = apply_retired_contracts((_contract(),))

        assert result.permission_nodes_rewritten == 1
        existing.refresh_from_db()
        old_code.refresh_from_db()
        new_code.refresh_from_db()
        assert existing.value is True and existing.expires_at is None
        assert old_code.active is False
        assert new_code.active is True

    def test_migrates_foreign_keys_with_parent_copy_and_child_drop_first(self):
        self._enable_successor()
        with connection.cursor() as cursor:
            for prefix in (RETIRED_TOKEN, CURRENT_TOKEN):
                cursor.execute(
                    f'CREATE TABLE "{prefix}a_parent" '
                    f'(id varchar(32) primary key, parent_id varchar(32) REFERENCES "{prefix}a_parent" (id))'
                )
                cursor.execute(
                    f'CREATE TABLE "{prefix}z_child" '
                    f'(id varchar(32) primary key, parent_id varchar(32) REFERENCES "{prefix}a_parent" (id))'
                )
            cursor.execute(
                f'INSERT INTO "{RETIRED_TOKEN}a_parent" VALUES (%s, NULL), (%s, %s)',
                ["parent", "self-linked", "parent"],
            )
            cursor.execute(
                f'INSERT INTO "{RETIRED_TOKEN}z_child" VALUES (%s, %s)', ["child", "self-linked"],
            )

        result = apply_retired_contracts((_contract(),))

        assert (result.legacy_tables_migrated, result.legacy_tables_dropped) == (2, 2)
        with connection.cursor() as cursor:
            tables = set(connection.introspection.table_names(cursor))
            assert not any(table.startswith(RETIRED_TOKEN) for table in tables)
            cursor.execute(f'SELECT * FROM "{CURRENT_TOKEN}z_child"')
            assert cursor.fetchall() == [("child", "self-linked")]
            cursor.execute(f'SELECT * FROM "{CURRENT_TOKEN}a_parent" ORDER BY id')
            assert cursor.fetchall() == [("parent", None), ("self-linked", "parent")]

    def test_conflicting_primary_key_does_not_drop_or_partially_copy(self):
        self._create_legacy_tables()
        self._enable_successor()
        with connection.cursor() as cursor:
            cursor.execute(f'INSERT INTO "{LEGACY_TABLE}" (id) VALUES (%s)', ["q2"])
            cursor.execute(
                f'INSERT INTO "{TARGET_TABLE}" (id, state) VALUES (%s, %s)', ["q1", "running"],
            )

        with pytest.raises(ValueError, match="冲突记录"):
            apply_retired_contracts((_contract(),))

        with connection.cursor() as cursor:
            cursor.execute(f'SELECT id FROM "{LEGACY_TABLE}" ORDER BY id')
            assert [row[0].rstrip() for row in cursor.fetchall()] == ["q1", "q2"]
            cursor.execute(f'SELECT state FROM "{TARGET_TABLE}"')
            assert cursor.fetchall() == [("running",)]
