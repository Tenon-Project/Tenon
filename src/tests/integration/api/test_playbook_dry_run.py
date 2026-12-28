"""Playbook 预演（dry_run）端点集成测试：预览渲染、风险汇总与越权/畸形请求拒绝。"""
from unittest.mock import patch

from src.tests.base import BaseTestCase


class PlaybookDryRunApiTests(BaseTestCase):
    """POST /api/playbook/<uuid>/run（audit_level=dry_run）行为回归。"""

    def _create_playbook(self, *, body="echo ${target}") -> str:
        """经真实 API 创建命令模板与单步 Playbook，返回 playbook UUID。"""
        self.auth_client()
        template_response = self.client.post(
            "/api/playbook/templates/",
            {
                "name": "dry-run-template",
                "body": body,
                "description": "",
                "params_schema": [
                    {
                        "name": "target",
                        "type": "string",
                        "required": False,
                        "description": "预演参数",
                    }
                ],
                "audit_level": "command",
            },
            format="json",
        )
        self.assertEqual(template_response.status_code, 200)
        template_uuid = template_response.json()["data"]["uuid"]

        playbook_response = self.client.post(
            "/api/playbook/",
            {
                "name": "dry-run-playbook",
                "description": "",
                "steps": [
                    {
                        "order": 0,
                        "name": "render target",
                        "template_uuid": template_uuid,
                        "params_override": {},
                    }
                ],
            },
            format="json",
        )
        self.assertEqual(playbook_response.status_code, 200)
        return playbook_response.json()["data"]["uuid"]

    def test_dry_run_returns_preview_without_persisting_or_dispatching(self):
        """预演返回完整预览（渲染命令、目标、风险汇总），不落库不派发。"""
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
        from src.apps.group.playbook.models import PlaybookRun

        playbook_uuid = self._create_playbook()
        group = self.create_group("dry-run-target")
        node = self.create_node("dry-run-node", capabilities=["preview-only"])
        GroupAccessRepository.add_membership(node, group)
        run_count = PlaybookRun.objects.count()
        execute_count = ClusterExecute.objects.count()

        with (
            patch(
                "src.apps.group.commandExecution.services.dispatcher."
                "default_command_rpc.run_shell_stream",
            ) as command_bus,
        ):
            response = self.client.post(
                f"/api/playbook/{playbook_uuid}/run",
                {
                    "target_group": group.id,
                    "variables": {"target": "hello world"},
                    "audit_level": "dry_run",
                },
                format="json",
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], 1)
        self.assertEqual(
            response.json()["data"],
            {
                "mode": "dry_run",
                "playbook": {
                    "uuid": playbook_uuid,
                    "name": "dry-run-playbook",
                },
                "target": {
                    "group_id": group.id,
                    "group_name": "dry-run-target",
                    "node_count": 1,
                    "nodes": [
                        {
                            "uuid": str(node.uuid),
                            "name": "dry-run-node",
                        }
                    ],
                },
                "steps": [
                    {
                        "order": 0,
                        "name": "render target",
                        "rendered_command": "echo 'hello world'",
                        "risks": [],
                    }
                ],
                "risk_summary": {
                    "total": 0,
                    "stored_audit_level": "low",
                    "effective_audit_level": "low",
                },
            },
        )
        self.assertEqual(PlaybookRun.objects.count(), run_count)
        self.assertEqual(ClusterExecute.objects.count(), execute_count)
        command_bus.assert_not_called()

    def test_dry_run_rejects_group_outside_actor_scope(self):
        """操作者无权访问目标集群：403 GROUP_ACCESS_DENIED，无任何副作用。"""
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.playbook.models import PlaybookRun
        from src.util.jwtUtils import generate_access_token

        playbook_uuid = self._create_playbook()
        group = self.create_group("admin-only-dry-run-target")
        run_role = self.create_role("dry-run-only", permissions=["playbook.run"])
        actor = self.create_user("scoped-playbook-runner", role=run_role)
        self.auth_client(generate_access_token(actor.id, actor.userName))

        response = self.client.post(
            f"/api/playbook/{playbook_uuid}/run",
            {
                "target_group": group.id,
                "variables": {"target": "hello"},
                "audit_level": "dry_run",
            },
            format="json",
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "GROUP_ACCESS_DENIED")
        self.assertFalse(PlaybookRun.objects.exists())
        self.assertFalse(ClusterExecute.objects.exists())

    def test_dry_run_rejects_invalid_mode_without_side_effects(self):
        """非法 audit_level 枚举：400 拒绝且无副作用。"""
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.playbook.models import PlaybookRun

        playbook_uuid = self._create_playbook()
        group = self.create_group("invalid-mode-target")

        response = self.client.post(
            f"/api/playbook/{playbook_uuid}/run",
            {
                "target_group": group.id,
                "variables": {"target": "hello"},
                "audit_level": "simulate",
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        self.assertFalse(PlaybookRun.objects.exists())
        self.assertFalse(ClusterExecute.objects.exists())

    def test_dry_run_rejects_unknown_top_level_field_without_side_effects(self):
        """请求体含未知顶层字段：400 拒绝且无副作用。"""
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.playbook.models import PlaybookRun

        playbook_uuid = self._create_playbook()
        group = self.create_group("unknown-field-target")

        response = self.client.post(
            f"/api/playbook/{playbook_uuid}/run",
            {
                "target_group": group.id,
                "variables": {"target": "hello"},
                "audit_level": "dry_run",
                "dispatch_anyway": True,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        self.assertFalse(PlaybookRun.objects.exists())
        self.assertFalse(ClusterExecute.objects.exists())

    def test_dry_run_returns_detected_risk_and_escalated_audit_level(self):
        """危险命令预演：返回检出风险并把有效审计等级升级到 high。"""
        playbook_uuid = self._create_playbook(body="rm -rf /")
        group = self.create_group("dangerous-preview-target")

        response = self.client.post(
            f"/api/playbook/{playbook_uuid}/run",
            {
                "target_group": group.id,
                "variables": {},
                "audit_level": "dry_run",
            },
            format="json",
        )

        self.assertEqual(response.status_code, 200)
        preview = response.json()["data"]
        self.assertEqual(preview["risk_summary"]["total"], 1)
        self.assertEqual(preview["risk_summary"]["effective_audit_level"], "high")
        self.assertEqual(preview["steps"][0]["risks"][0]["pattern_id"], "rm_rf_root")
