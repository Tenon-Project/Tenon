"""第 9 轮集群回归测试：Playbook 权限粒度、并发运行约束与漂移接口契约。"""

import asyncio
import inspect
from unittest.mock import patch

from django.test import SimpleTestCase

from src.tests.base import BaseTestCase


class PlaybookApiRegressionTests(BaseTestCase):
    """Playbook 接口按读写执行三类权限分别校验。"""

    def _template_payload(self, name="模板A", body="echo hello"):
        """构造命令模板的创建请求体。"""
        return {
            "name": name,
            "body": body,
            "description": "",
            "params_schema": [],
            "audit_level": "command",
        }

    def _create_playbook_as_admin(self):
        """以管理员身份创建模板与单步骤 Playbook，返回其 UUID。"""
        self.auth_client()
        create_template = self.client.post("/api/playbook/templates/", self._template_payload(), format="json")
        template_uuid = create_template.json()["data"]["uuid"]
        create_playbook = self.client.post(
            "/api/playbook/",
            {
                "name": "PB",
                "description": "",
                "steps": [{
                    "order": 0,
                    "name": "step",
                    "template_uuid": template_uuid,
                    "params_override": {},
                }],
            },
            format="json",
        )
        return create_playbook.json()["data"]["uuid"]

    def test_playbook_write_requires_edit_permission_not_read(self):
        """只有读权限的用户不能创建命令模板。"""
        read_role = self.create_role("playbook-read-only", permissions=["playbook.read"])
        user = self.create_user("playbook_reader", role=read_role)
        from src.util.jwtUtils import generate_access_token

        self.auth_client(generate_access_token(user.id, user.userName))

        resp = self.client.post("/api/playbook/templates/", self._template_payload(), format="json")

        self.assertNotEqual(resp.status_code, 200)

    def test_playbook_run_requires_run_permission_not_edit(self):
        """只有编辑权限的用户不能运行 Playbook。"""
        playbook_uuid = self._create_playbook_as_admin()
        group = self.create_group("playbook-run-permission-group")
        edit_role = self.create_role("playbook-edit-only", permissions=["playbook.edit"])
        user = self.create_user("playbook_editor_only", role=edit_role)
        from src.util.jwtUtils import generate_access_token

        self.auth_client(generate_access_token(user.id, user.userName))

        resp = self.client.post(
            f"/api/playbook/{playbook_uuid}/run",
            {"target_group": group.id, "variables": {}},
            format="json",
        )

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "PERMISSION_DENIED")

    def test_playbook_edit_requires_edit_permission_not_run(self):
        """只有运行权限的用户不能修改 Playbook。"""
        playbook_uuid = self._create_playbook_as_admin()
        run_role = self.create_role("playbook-run-only", permissions=["playbook.run"])
        user = self.create_user("playbook_runner_only", role=run_role)
        from src.util.jwtUtils import generate_access_token

        self.auth_client(generate_access_token(user.id, user.userName))

        resp = self.client.put(
            f"/api/playbook/{playbook_uuid}",
            {"name": "PB denied", "steps": []},
            format="json",
        )

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "PERMISSION_DENIED")

    def test_playbook_run_rejects_duplicate_active_run_for_same_group(self):
        """同一分组已有运行中的实例时拒绝重复运行。"""
        from src.apps.group.playbook.models import Playbook, PlaybookRun

        playbook_uuid = self._create_playbook_as_admin()
        playbook = Playbook.objects.get(uuid=playbook_uuid)
        group = self.create_group("playbook-active-run-group")
        PlaybookRun.objects.create(
            playbook=playbook,
            target_group=group,
            status="running",
            started_by=self.admin_user,
        )

        self.auth_client()
        response = self.client.post(
            f"/api/playbook/{playbook_uuid}/run",
            {"target_group": group.id, "variables": {}},
            format="json",
        )

        self.assertEqual(response.status_code, 409)
        self.assertEqual(PlaybookRun.objects.filter(playbook=playbook, target_group=group).count(), 1)

    def test_playbook_update_replaces_steps(self):
        """更新 Playbook 时步骤被整体替换而非追加。"""
        self.auth_client()
        create_template = self.client.post("/api/playbook/templates/", self._template_payload(), format="json")
        template_uuid = create_template.json()["data"]["uuid"]
        create_playbook = self.client.post(
            "/api/playbook/",
            {
                "name": "PB",
                "description": "",
                "steps": [{
                    "order": 0,
                    "name": "old",
                    "template_uuid": template_uuid,
                    "params_override": {},
                }],
            },
            format="json",
        )
        playbook_uuid = create_playbook.json()["data"]["uuid"]

        resp = self.client.put(
            f"/api/playbook/{playbook_uuid}",
            {
                "name": "PB2",
                "steps": [{
                    "order": 0,
                    "name": "new",
                    "template_uuid": template_uuid,
                    "params_override": {},
                }],
            },
            format="json",
        )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["data"]["name"], "PB2")
        self.assertEqual(resp.json()["data"]["steps"][0]["name"], "new")


class DriftApiRegressionTests(BaseTestCase):
    """配置漂移接口的字段兼容、过滤与孤儿档案列表。"""

    def test_create_profile_accepts_legacy_frontend_fields_and_creates_probes(self):
        """创建档案兼容旧前端字段名，并把探测项映射为标准类型。"""
        self.auth_client()
        group = self.create_group("drift-group")

        resp = self.client.post(
            "/api/drift/profiles/",
            {
                "name": "baseline",
                "group": group.id,
                "interval": 3600,
                "probes": ["config_file", "service_status", "sysctl"],
            },
            format="json",
        )

        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["group"]["id"], group.id)
        self.assertEqual(data["interval_minutes"], 60)
        self.assertEqual(
            [probe["probe_type"] for probe in data["probes"]],
            ["file_hash", "service_status", "kernel_param"],
        )

    def test_profile_list_filters_by_group_id_server_side(self):
        """档案列表按分组 ID 在服务端过滤。"""
        self.auth_client()
        left_group = self.create_group("drift-left")
        right_group = self.create_group("drift-right")
        self.client.post(
            "/api/drift/profiles/",
            {"name": "left-profile", "group_id": left_group.id},
            format="json",
        )
        self.client.post(
            "/api/drift/profiles/",
            {"name": "right-profile", "group_id": right_group.id},
            format="json",
        )

        resp = self.client.get("/api/drift/profiles/", {"group_id": left_group.id})

        self.assertEqual(resp.status_code, 200)
        items = resp.json()["data"]["list"]
        self.assertEqual([item["name"] for item in items], ["left-profile"])
        self.assertEqual(items[0]["group"]["id"], left_group.id)

    def test_orphaned_profile_list_returns_missing_or_disabled_creators_only(self):
        """孤儿档案列表只含创建人缺失或已禁用的条目。"""
        from src.apps.group.drift.models import DriftProfile

        self.auth_client()
        disabled_creator = self.create_user("disabled-drift-owner", disable=True)
        disabled_group = self.create_group("drift-disabled-owner")
        missing_group = self.create_group("drift-missing-owner")
        active_group = self.create_group("drift-active-owner")
        disabled_profile = DriftProfile.objects.create(
            name="disabled-owner-profile",
            group=disabled_group,
            enabled=True,
            interval_minutes=60,
            created_by=disabled_creator,
        )
        missing_profile = DriftProfile.objects.create(
            name="missing-owner-profile",
            group=missing_group,
            enabled=True,
            interval_minutes=60,
            created_by=None,
        )
        active_profile = DriftProfile.objects.create(
            name="active-owner-profile",
            group=active_group,
            enabled=True,
            interval_minutes=60,
            created_by=self.admin_user,
        )

        resp = self.client.get("/api/drift/profiles/orphaned/", {"pageSize": 100})

        self.assertEqual(resp.status_code, 200)
        items = resp.json()["data"]["list"]
        names = {item["name"] for item in items}
        self.assertIn(disabled_profile.name, names)
        self.assertIn(missing_profile.name, names)
        self.assertNotIn(active_profile.name, names)
        disabled_item = next(item for item in items if item["name"] == disabled_profile.name)
        missing_item = next(item for item in items if item["name"] == missing_profile.name)
        self.assertTrue(disabled_item["created_by"]["is_disabled"])
        self.assertIsNone(missing_item["created_by"])

    def test_probe_list_endpoint_returns_profile_probes(self):
        """探测项列表返回配置与基线状态。"""
        from src.apps.group.drift.models import DriftBaseline, DriftProbe

        self.auth_client()
        group = self.create_group("drift-probe-list")
        node = self.create_node("drift-reference-node", group=group)
        create_profile = self.client.post(
            "/api/drift/profiles/",
            {"name": "profile-with-probes", "group_id": group.id},
            format="json",
        )
        profile_uuid = create_profile.json()["data"]["uuid"]
        create_probe = self.client.post(
            f"/api/drift/profiles/{profile_uuid}/probes/",
            {
                "name": "hosts hash",
                "probe_type": "file_hash",
                "config": {"path": "/etc/hosts"},
                "severity": "critical",
                "comparator": "strict",
            },
            format="json",
        )
        probe_uuid = create_probe.json()["data"]["uuid"]
        DriftBaseline.objects.create(
            probe=DriftProbe.objects.get(uuid=probe_uuid),
            baseline_value="abc123",
            reference_node=node,
        )

        resp = self.client.get(f"/api/drift/profiles/{profile_uuid}/probes/")

        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["profile_uuid"], profile_uuid)
        self.assertEqual(len(data["list"]), 1)
        self.assertEqual(data["list"][0]["uuid"], probe_uuid)
        self.assertEqual(data["list"][0]["probe_type"], "file_hash")
        self.assertEqual(data["list"][0]["config"], {"path": "/etc/hosts"})
        self.assertTrue(data["list"][0]["has_baseline"])

    def test_probe_list_endpoint_rejects_missing_profile(self):
        """档案不存在时探测项接口返回业务失败而非 500。"""
        self.auth_client()

        resp = self.client.get("/api/drift/profiles/00000000-0000-0000-0000-000000000000/probes/")

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], 0)


class DriftPayloadRegressionTests(SimpleTestCase):
    """漂移下发载荷的字段命名与结果解析口径。"""

    def test_drift_probe_payload_contains_panel_and_node_field_names(self):
        """探测项载荷同时带 Panel 与 Node 两套字段名，保证两侧都能解析。"""
        from src.apps.group.drift.services.baseline_service import _build_probe_payload

        probe = type("Probe", (), {
            "uuid": "probe-uuid",
            "probe_type": "file_hash",
            "config": {"path": "/etc/hosts"},
        })()

        payload = _build_probe_payload(probe)

        self.assertEqual(payload["probe_uuid"], "probe-uuid")
        self.assertEqual(payload["probe_type"], "file_hash")
        self.assertEqual(payload["uuid"], "probe-uuid")
        self.assertEqual(payload["type"], "file_hash")

    def test_drift_result_accepts_node_value_field(self):
        """结果解析接受 Node 侧使用的 value 字段名。"""
        from src.apps.group.drift.services import drift_service

        source = inspect.getsource(drift_service.DriftService.process_result)

        self.assertIn('result.get("value"', source)


class PlaybookRunnerRegressionTests(SimpleTestCase):
    """Playbook 执行器的空步骤与状态收敛行为。"""

    def test_empty_playbook_run_completes_as_noop(self):
        """没有步骤的 Playbook 直接以 completed 结束。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner

        saved = []

        class Run:
            """最小运行记录桩，记录 save/asave 的调用轨迹。"""

            status = "pending"
            completed_at = None
            started_at = None
            playbook_id = "playbook-uuid"
            target_group_id = 1
            started_by_id = 1
            playbook = object()

            def save(self, update_fields=None):
                """记录同步 save 调用的状态与字段轨迹。"""
                saved.append((self.status, tuple(update_fields or ())))

            async def asave(self, update_fields=None):
                """记录异步 asave 调用的状态与字段轨迹。"""
                saved.append((self.status, tuple(update_fields or ())))

        class AsyncEmptyQueryset:
            """模拟空 Django 异步查询集，支持 async for 迭代。"""
            def __aiter__(self):
                """返回自身作为异步迭代器。"""
                return self
            async def __anext__(self):
                """立即抛出 StopAsyncIteration 表示空迭代。"""
                raise StopAsyncIteration
            def order_by(self, *args):
                """忽略排序参数并返回自身。"""
                return self
            def select_related(self, *args):
                """忽略关联预取参数并返回自身。"""
                return self
            def __iter__(self):
                """同步迭代返回空迭代器。"""
                return iter([])
            def __len__(self):
                """长度恒为 0。"""
                return 0

        run = Run()

        def _sta(fn, **kw):
            """把同步函数包装成立即执行的协程，绕过 sync_to_async。"""
            async def _wrapper(*args, **kwargs):
                """立即调用同步函数并返回结果。"""
                return fn(*args, **kwargs)
            return _wrapper

        with patch("src.apps.group.playbook.services.playbook_runner.PlaybookStep.objects.filter", return_value=AsyncEmptyQueryset()), \
                patch("src.apps.group.playbook.services.playbook_runner.sync_to_async", side_effect=_sta):
            asyncio.run(PlaybookRunner(run).execute())

        # 空 Playbook：audit_level=low 无风险 → 放行 → 无步骤 → completed
        self.assertEqual(run.status, "completed")
