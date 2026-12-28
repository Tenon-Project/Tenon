"""Playbook 试运行接口的越权与未知字段拒绝测试。"""

from src.tests.base import BaseTestCase


class PlaybookDryRunSecurityTests(BaseTestCase):
    """试运行请求必须在产生任何副作用前被权限与校验拦截。"""

    def test_preview_rejects_cross_group_and_unknown_fields_without_side_effects(self):
        """跨组执行被拒、未知字段返回 400，且不留运行或执行记录。"""
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.playbook.models import PlaybookRun
        from src.util.jwtUtils import generate_access_token

        self.auth_client()
        template_response = self.client.post(
            "/api/playbook/templates/",
            {
                "name": "security-preview-template",
                "body": "echo safe",
                "params_schema": [],
                "audit_level": "command",
            },
            format="json",
        )
        template_uuid = template_response.json()["data"]["uuid"]
        playbook_response = self.client.post(
            "/api/playbook/",
            {
                "name": "security-preview-playbook",
                "steps": [{
                    "order": 0,
                    "name": "safe",
                    "template_uuid": template_uuid,
                    "params_override": {},
                }],
            },
            format="json",
        )
        playbook_uuid = playbook_response.json()["data"]["uuid"]
        protected_group = self.create_group("protected-preview-group")
        run_role = self.create_role("scoped-preview-runner", permissions=["playbook.run"])
        actor = self.create_user("scoped-preview-user", role=run_role)
        self.auth_client(generate_access_token(actor.id, actor.userName))

        denied_response = self.client.post(
            f"/api/playbook/{playbook_uuid}/run",
            {"target_group": protected_group.id, "audit_level": "dry_run"},
            format="json",
        )

        self.assertEqual(denied_response.status_code, 403)
        self.assertEqual(denied_response.json()["code"], "GROUP_ACCESS_DENIED")

        self.auth_client()
        unknown_response = self.client.post(
            f"/api/playbook/{playbook_uuid}/run",
            {
                "target_group": protected_group.id,
                "audit_level": "dry_run",
                "dispatch_anyway": True,
            },
            format="json",
        )

        self.assertEqual(unknown_response.status_code, 400)
        self.assertFalse(PlaybookRun.objects.exists())
        self.assertFalse(ClusterExecute.objects.exists())
