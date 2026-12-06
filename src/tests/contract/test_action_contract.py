"""
动作契约测试 — Panel action registry vs protocol-contract/actions.json

验证 Panel 注册表与契约 JSON 的一致性：
- 契约 JSON 中所有 action 必须包含 required fields (action, direction, critical)
- Panel 导出的 specs 必须包含 required fields
- 契约中 panel_to_node 动作必须在 Panel 注册表中存在
- 对于 Panel 和契约共有的 action，critical 和 direction 必须一致
- Panel SecurityLevel.SIGNED ↔ 契约 critical=True 一致
"""
import json
import pytest
from pathlib import Path

from django.test import TestCase

from src.apps.node_manager.protocol import (
    get_all_actions,
    export_action_specs,
    SecurityLevel,
    Direction,
)


# 本文件位于 src/tests/contract/，到仓库根需上溯三层（contract → tests → src → 根）。
CONTRACT_PATH = Path(__file__).resolve().parents[3] / "src" / "protocol-contract" / "actions.json"

# plugin:* actions are handled dynamically by the plugin system, not in ActionSpec registry
_PLUGIN_DYNAMIC_ACTIONS = {"plugin:action", "plugin:result"}


def _load_contract() -> dict:
    """加载契约 JSON，按 action name 索引。"""
    data = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    return {row["action"]: row for row in data["actions"]}


def _index_panel_specs() -> dict[str, dict]:
    """导出 Panel specs，按 action name 索引。"""
    specs = export_action_specs()
    return {spec["action"]: spec for spec in specs}


def _direction_to_contract(direction: str) -> str:
    """将 Panel 导出的 direction 映射到契约 direction。"""
    mapping = {
        "server_to_node": "panel_to_node",
        "node_to_server": "node_to_panel",
        "bidirectional": "bidirectional",
    }
    return mapping.get(direction, direction)


@pytest.mark.integration
class ActionContractRequiredFieldsTest(TestCase):
    """required fields 校验"""

    def setUp(self):
        self.contract = _load_contract()
        self.panel_specs = _index_panel_specs()

    @pytest.mark.django_db
    def test_contract_actions_have_required_fields(self):
        """契约 JSON 中每个 action 都有 required fields"""
        for action_name, spec in self.contract.items():
            self.assertIn("action", spec, f"{action_name} missing 'action'")
            self.assertIn("direction", spec, f"{action_name} missing 'direction'")
            self.assertIn("critical", spec, f"{action_name} missing 'critical'")

    @pytest.mark.django_db
    def test_panel_specs_have_required_fields(self):
        """Panel 导出的每个 spec 都有 required fields"""
        for action_name, spec in self.panel_specs.items():
            self.assertIn("action", spec, f"{action_name} missing 'action'")
            self.assertIn("direction", spec, f"{action_name} missing 'direction'")
            self.assertIn("critical", spec, f"{action_name} missing 'critical'")
            self.assertIn("protocol_version", spec, f"{action_name} missing 'protocol_version'")
            self.assertIs(
                type(spec["protocol_version"]),
                int,
                f"{action_name} protocol_version must be an integer",
            )
            self.assertGreaterEqual(
                spec["protocol_version"],
                1,
                f"{action_name} protocol_version must be positive",
            )


@pytest.mark.integration
class ActionContractCoverageTest(TestCase):
    """契约覆盖测试 — 契约中 panel_to_node 动作必须在 Panel 注册表中"""

    def setUp(self):
        self.contract = _load_contract()
        self.panel_specs = _index_panel_specs()

    @pytest.mark.django_db
    def test_contract_panel_to_node_actions_registered_in_panel(self):
        """契约中 panel_to_node 动作必须在 Panel 注册表中（别名/消费者直接处理的除外）"""
        _consumer_handled_or_alias = {
            "terminal:login",  # Panel uses terminal:create_session
            "terminal:close",  # Panel uses terminal:close_session
            "process_list:load",  # consumer handles directly
            "process_list:heartbeat",  # consumer handles directly
            "docker:request",  # consumer handles via docker:resource:op pattern
            "remote_desktop:create",  # Panel uses remote_desktop:prepare
            "performance:query",  # consumer handles directly
        }
        missing = []
        for action_name, spec in self.contract.items():
            if spec["direction"] == "panel_to_node":
                if action_name not in _consumer_handled_or_alias:
                    if action_name not in self.panel_specs:
                        missing.append(action_name)
        self.assertEqual(
            missing, [],
            f"Contract panel_to_node actions missing from Panel registry: {missing}",
        )

    @pytest.mark.django_db
    def test_contract_bidirectional_actions_registered_in_panel(self):
        """契约中 bidirectional 动作必须在 Panel 注册表中（plugin:* 除外）"""
        missing = []
        for action_name, spec in self.contract.items():
            if spec["direction"] == "bidirectional" and action_name not in _PLUGIN_DYNAMIC_ACTIONS:
                if action_name not in self.panel_specs:
                    missing.append(action_name)
        self.assertEqual(
            missing, [],
            f"Contract bidirectional actions missing from Panel registry: {missing}",
        )

    @pytest.mark.django_db
    def test_contract_node_to_panel_actions_registered_in_panel(self):
        """契约中 node_to_panel 动作必须在 Panel 注册表中（plugin:* 和事件/别名除外）"""
        # These are contract-level names that differ from Panel ActionSpec names
        # or are events handled directly by consumers without ActionSpec registration
        _consumer_handled_or_alias = {
            "node:online", "node:offline",  # events, not registered actions
            "terminal:ready",  # consumer handles terminal:return_session
            "remote_desktop:closed",  # consumer alias
            "performance:result",  # consumer handles directly
            "task:result", "task:output",  # consumer handles task:process_*
            "download_file:success", "download_file:failure", "download_file:progress",  # Panel uses file_download:*
        }
        missing = []
        for action_name, spec in self.contract.items():
            if spec["direction"] == "node_to_panel":
                if action_name not in _PLUGIN_DYNAMIC_ACTIONS and action_name not in _consumer_handled_or_alias:
                    if action_name not in self.panel_specs:
                        missing.append(action_name)
        self.assertEqual(
            missing, [],
            f"Contract node_to_panel actions missing from Panel registry: {missing}",
        )


@pytest.mark.integration
class ActionContractConsistencyTest(TestCase):
    """Panel 与契约共有 action 的一致性测试"""

    def setUp(self):
        self.contract = _load_contract()
        self.panel_specs = _index_panel_specs()
        self.common_actions = set(self.contract.keys()) & set(self.panel_specs.keys())

    @pytest.mark.django_db
    def test_critical_actions_consistent_between_panel_and_contract(self):
        """critical 标记在 Panel 与契约之间一致（仅检查共有 action）"""
        mismatches = []
        for action_name in self.common_actions:
            panel_critical = self.panel_specs[action_name]["critical"]
            contract_critical = self.contract[action_name]["critical"]
            if panel_critical != contract_critical:
                mismatches.append(
                    f"{action_name}: panel={panel_critical}, contract={contract_critical}"
                )
        self.assertEqual(
            mismatches, [],
            f"Critical mismatch:\n" + "\n".join(mismatches),
        )

    @pytest.mark.django_db
    def test_direction_consistent_between_panel_and_contract(self):
        """direction 在 Panel 与契约之间一致（仅检查共有 action）"""
        mismatches = []
        for action_name in self.common_actions:
            panel_dir = _direction_to_contract(self.panel_specs[action_name]["direction"])
            contract_dir = self.contract[action_name]["direction"]
            if panel_dir != contract_dir:
                mismatches.append(
                    f"{action_name}: panel={panel_dir}, contract={contract_dir}"
                )
        self.assertEqual(
            mismatches, [],
            f"Direction mismatch:\n" + "\n".join(mismatches),
        )


@pytest.mark.integration
class ActionContractSecurityMappingTest(TestCase):
    """SecurityLevel ↔ critical 映射一致性"""

    @pytest.mark.django_db
    def test_signed_actions_are_critical_in_contract(self):
        """Panel 中 SecurityLevel.SIGNED 的动作在契约中标记为 critical=True"""
        contract = _load_contract()
        all_actions = get_all_actions()
        for name, spec in all_actions.items():
            if spec.security == SecurityLevel.SIGNED and name in contract:
                self.assertTrue(
                    contract[name]["critical"],
                    f"SIGNED action '{name}' should be critical in contract",
                )

    @pytest.mark.django_db
    def test_non_signed_actions_are_not_critical_in_contract(self):
        """Panel 中非 SIGNED 的动作在契约中标记为 critical=False"""
        contract = _load_contract()
        all_actions = get_all_actions()
        for name, spec in all_actions.items():
            if spec.security != SecurityLevel.SIGNED and name in contract:
                self.assertFalse(
                    contract[name]["critical"],
                    f"Non-SIGNED action '{name}' should not be critical in contract",
                )


@pytest.mark.integration
class ActionContractCompareRegistryTest(TestCase):
    """模拟 scripts/compare_action_registry.py 逻辑"""

    def setUp(self):
        self.contract = _load_contract()
        self.panel_specs = _index_panel_specs()

    @pytest.mark.django_db
    def test_panel_to_node_actions_present_in_contract(self):
        """
        compare_action_registry: panel_to_node 动作不应在 node 侧缺失。
        契约作为 Panel/Node 共识，Panel 导出的 panel_to_node 动作必须在契约中。
        """
        missing_on_node = []
        for action_name, spec in self.panel_specs.items():
            panel_dir = _direction_to_contract(spec["direction"])
            if panel_dir in {"panel_to_node", "bidirectional"}:
                if action_name not in self.contract:
                    missing_on_node.append(action_name)
        self.assertEqual(
            missing_on_node, [],
            f"panel_to_node/bidirectional actions missing from contract: {missing_on_node}",
        )

    @pytest.mark.django_db
    def test_node_to_panel_actions_present_in_panel(self):
        """
        compare_action_registry: node_to_panel 动作不应在 Panel 侧缺失。
        契约中的 node_to_panel 动作必须在 Panel 注册表中（plugin:*、事件、别名除外）。
        """
        _consumer_handled_or_alias = {
            "node:online", "node:offline",
            "terminal:ready",
            "remote_desktop:closed",
            "performance:result",
            "task:result", "task:output",
            "download_file:success", "download_file:failure", "download_file:progress",
        }
        missing_on_panel = []
        for action_name, spec in self.contract.items():
            if spec["direction"] in {"node_to_panel", "bidirectional"}:
                if action_name not in _PLUGIN_DYNAMIC_ACTIONS and action_name not in _consumer_handled_or_alias:
                    if action_name not in self.panel_specs:
                        missing_on_panel.append(action_name)
        self.assertEqual(
            missing_on_panel, [],
            f"node_to_panel/bidirectional actions missing from Panel: {missing_on_panel}",
        )

    @pytest.mark.django_db
    def test_no_critical_mismatch_between_panel_and_contract(self):
        """
        compare_action_registry: critical 标记不应不一致。
        """
        mismatches = []
        common = set(self.contract.keys()) & set(self.panel_specs.keys())
        for action_name in common:
            if bool(self.panel_specs[action_name]["critical"]) != bool(self.contract[action_name]["critical"]):
                mismatches.append(action_name)
        self.assertEqual(
            mismatches, [],
            f"Critical mismatch actions: {mismatches}",
        )
