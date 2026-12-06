from unittest.mock import patch

from src.tests.base import BaseTestCase


class PlaybookDryRunApiTests(BaseTestCase):
    def _create_playbook(self, *, body="echo ${target}") -> str:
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
                "src.apps.group.playbook.services.playbook_runner._trigger_hook",
                return_value={"action": "allow"},
            ) as approval_hook,
            patch(
                "src.apps.group.commandExecution.services.dispatcher."
                "default_node_command_bus.send_channel_message_sync",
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
        approval_hook.assert_not_called()
        command_bus.assert_not_called()

    def test_dry_run_rejects_group_outside_actor_scope(self):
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
