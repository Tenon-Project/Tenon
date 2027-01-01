"""T12 管理 API 安全测试：真实 API 覆盖权限矩阵与副作用。

覆盖：管理员全部读写、受限管理员（只读权限）、普通成员（无权限）、
无权限者直打 URL、跨项目请求不泄露存在性、参数校验、乐观版本冲突、
幂等冲突与 DB 副作用核对。鉴权走真实 JWT + api_permission 链路。
"""

from __future__ import annotations

from src.apps.package_proxy.models import (
    Artifact,
    ArtifactLock,
    CachePolicy,
    Mirror,
    PreheatJob,
    SourceGroup,
)
from src.tests.base import BaseTestCase

BASE = "/api/package-proxy"


class PackageProxyAPITests(BaseTestCase):
    """管理 API 权限与行为矩阵。"""

    def setUp(self) -> None:
        """初始化用户与公共数据。"""
        super().setUp()
        # 受限管理员：只有 package_proxy.read（LP 节点形态）
        from src.apps.permission_manager.models import (
            GroupPermissionNode,
            PermissionGroup,
            UserGroupMembership,
        )
        from src.util.jwtUtils import generate_access_token

        self.viewer_user = self.create_user("pp-viewer", password="Test@123456")
        viewer_role, _ = PermissionGroup.objects.get_or_create(
            key="pp_readonly",
            defaults={"name": "pip 代理只读", "disable": False, "builtin": False, "creator": self.admin_user},
        )
        GroupPermissionNode.objects.get_or_create(
            group=viewer_role, node="package_proxy.read", value=True,
        )
        UserGroupMembership.objects.get_or_create(user=self.viewer_user, group=viewer_role)
        self.viewer_token = generate_access_token(self.viewer_user.id, self.viewer_user.userName)

    def _auth_admin(self) -> None:
        """以管理员身份请求。"""
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.admin_token}")

    def _auth_viewer(self) -> None:
        """以受限只读管理员身份请求。"""
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.viewer_token}")

    def _auth_regular(self) -> None:
        """以普通成员身份请求。"""
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.regular_token}")

    # ---- 管理员读写全链 ----

    def test_rule_preview_and_cache_lock(self):
        """规则匹配预览与 artifact 加锁/解锁全链。"""
        from src.apps.package_proxy.services import catalog

        self._auth_admin()
        group = SourceGroup.objects.create(group_id="torch", name="Torch")
        response = self.client.post(f"{BASE}/rules", {
            "group_id": group.group_id, "rule_kind": "package_rule", "package_pattern": "torch*",
        }, format="json")
        self.assertEqual(response.status_code, 200)
        match = self.client.post(f"{BASE}/match", {"package": "TorchVision"}, format="json")
        self.assertEqual(match.json()["data"]["group_id"], "torch")
        artifact = catalog.ensure_artifact(catalog.ensure_snapshot(group, "torchvision"),
                                           kind=Artifact.KIND_WHEEL, original_filename="torchvision.whl")
        Artifact.objects.filter(pk=artifact.pk).update(status="ready")
        url = f"{BASE}/artifacts/{artifact.pk}/locks"
        self.assertEqual(self.client.post(url, {"holder_kind": "admin"}, format="json").status_code, 200)
        data = self.client.get(f"{BASE}/artifacts?q=vision").json()["data"]
        self.assertTrue(data[0]["locked"])
        artifact.locks.create(holder_kind="plugin", holder_id="demo:preheat:one")
        artifact.locks.create(holder_kind="plugin", holder_id="demo:preheat:two")
        self.assertEqual(self.client.delete(url).status_code, 400)
        row = self.client.get(f"{BASE}/artifacts?q=vision").json()["data"][0]
        self.assertTrue(row["locked"])
        self.assertEqual(row["locked_by_plugins"], ["demo"])
        self.assertEqual(row["locked_by_plugin_names"], ["demo"])
        from src.apps.plugin.models import Plugin
        Plugin.objects.update_or_create(name="demo", defaults={"manifest": {"name": "Demo Plugin"}, "version": "1", "directory_name": "demo"})
        row = self.client.get(f"{BASE}/artifacts?q=vision").json()["data"][0]
        self.assertEqual(row["locked_by_plugins"], ["demo"])
        self.assertEqual(row["locked_by_plugin_names"], ["Demo Plugin"])
        artifact.locks.filter(holder_kind="plugin").delete()
        self.assertEqual(self.client.delete(url).status_code, 200)

    def test_admin_group_crud(self) -> None:
        """管理员创建→更新（乐观版本）→删除源组，DB 副作用核对。"""
        self._auth_admin()
        resp = self.client.post(f"{BASE}/groups", {
            "group_id": "api-g1", "name": "测试组",
            "index_hosts": ["https://mirror.example"], "file_hosts": ["https://files.example"],
        }, format="json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["data"]["group_id"], "api-g1")
        self.assertTrue(SourceGroup.objects.filter(group_id="api-g1").exists())

        # 乐观版本更新
        revision = SourceGroup.objects.get(group_id="api-g1").policy_revision
        resp = self.client.put(f"{BASE}/groups/api-g1", {
            "name": "改名", "expected_revision": revision,
        }, format="json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(SourceGroup.objects.get(group_id="api-g1").name, "改名")

        # 版本冲突拒绝
        resp = self.client.put(f"{BASE}/groups/api-g1", {
            "name": "stale", "expected_revision": revision,
        }, format="json")
        self.assertEqual(resp.status_code, 409)

        # 删除
        resp = self.client.delete(f"{BASE}/groups/api-g1")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(SourceGroup.objects.filter(group_id="api-g1").exists())

    def test_rotate_mirror_credentials(self):
        """镜像凭证轮转：权限、参数校验、加密落库与响应不回显。"""
        from src.apps.package_proxy.utils.crypto import decrypt_mirror_credentials

        group = SourceGroup.objects.create(group_id="rotation", name="rotation")
        other = SourceGroup.objects.create(group_id="other-api", name="other-api")
        mirror = Mirror.objects.create(group=group, index_url="https://mirror.example/simple")
        path = f"{BASE}/groups/rotation/mirrors"
        data = {"expected_revision": group.policy_revision, "index_url": mirror.index_url,
                "username": "private-account", "secret": "private-password"}
        self._auth_viewer()
        self.assertEqual(self.client.put(path, data, format="json").status_code, 403)
        self._auth_admin()
        for invalid in ({"expected_revision": True}, {"secret": ""}, {"extra": 1}):
            self.assertEqual(self.client.put(path, data | invalid, format="json").status_code, 400)
        self.assertEqual(self.client.put(f"{BASE}/groups/other-api/mirrors", data, format="json").status_code, 404)
        other.refresh_from_db()
        self.assertEqual(other.policy_revision, data["expected_revision"])
        result = self.client.put(path, data, format="json")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(self.client.put(path, data | {"secret": "overwritten"}, format="json").status_code, 409)
        mirror.refresh_from_db()
        self.assertEqual(decrypt_mirror_credentials(mirror.encrypted_credentials), (data["username"], data["secret"]))
        for response in (result, self.client.get(path), self.client.get(f"{BASE}/groups/rotation")):
            self.assertNotIn(data["secret"], str(response.json()))
            self.assertNotIn(data["username"], str(response.json()))

    def test_cleanup_guard_receipt_and_result_scope(self):
        """清理守卫回执核销、载荷绑定与结果查询作用域隔离。"""
        from unittest.mock import patch
        from django.core import signing
        from src.apps.core.guard.contracts import ActorKind, GuardActor, GuardIntent
        from src.apps.core.guard.services.entry import GuardEntry
        from src.apps.package_proxy.services.cleanup import KIND

        self._auth_admin()
        path = f"{BASE}/cleanup"
        data = {"target_free_bytes": 512}
        actor = GuardActor(kind=ActorKind.USER, user_id=self.admin_user.pk)
        receipt = GuardEntry().preflight(GuardIntent(kind_id=KIND, payload=data), actor).receipt
        headers = {"HTTP_X_GUARD_RECEIPT": receipt.token}
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="one") as send:
            wrong = self.client.post(path, {"target_free_bytes": 513}, format="json", **headers)
            self.assertEqual(wrong.status_code, 403)
            result = self.client.post(path, data, format="json", **headers)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(self.client.post(path, data, format="json", **headers).status_code, 403)
            send.assert_called_once()
        ticket = result.json()["data"]["ticket"]
        foreign = signing.dumps([self.viewer_user.pk, "one"], salt=KIND)
        with patch("src.apps.workers.task_queue.TaskQueue.get_result") as get:
            self.assertEqual(self.client.get(path, {"ticket": foreign}).status_code, 404)
            get.assert_not_called()
            get.return_value = {"status": "ok", "result": {"evicted": 1, "freed_bytes": 512, "failed_skipped": 0}}
            self.assertEqual(self.client.get(path, {"ticket": ticket}).json()["data"]["freed_bytes"], 512)

    def test_cleanup_worker_reports_after_execution(self):
        """清理 Worker 执行后经 guard 上报结果，含失败与部分成功路径。"""
        from unittest.mock import patch
        from types import SimpleNamespace
        from src.apps.package_proxy.services import cleanup, maintenance
        from src.apps.package_proxy import tasks
        from src.apps.workers.task_queue import get_terminal_failure_handler

        ctx = SimpleNamespace(actor=SimpleNamespace(user_id=self.admin_user.pk),
                              payload={"target_free_bytes": 64}, guard_id="approval-id")
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="task") as send, \
             patch("src.apps.core.guard.services.entry.GuardEntry.report_result") as report, \
             patch("src.apps.package_proxy.services.streams.cleanup_parts"), \
             patch.object(maintenance, "run_lru_cleanup") as run:
            self.assertTrue(cleanup.CleanupGuard().execute(ctx).accepted)
            payload = send.call_args.args[2]
            self.assertEqual(payload["guard_id"], ctx.guard_id)
            report.assert_not_called()
            run.return_value = maintenance.CleanupOutcome(1, 1, 0, 0, 64)
            result = tasks.handle_maintenance_cleanup(payload)
            report.assert_called_once_with(ctx.guard_id, ok=True, detail=result)
            with patch.object(tasks, "report", side_effect=RuntimeError("unavailable")):
                with self.assertRaises(RuntimeError):
                    tasks.handle_maintenance_cleanup(payload)
            self.assertEqual(tasks.handle_maintenance_cleanup(payload), result)
            run.assert_called_once()
            ctx.guard_id = "partial-id"
            payload = payload | {"guard_id": ctx.guard_id}
            run.return_value = maintenance.CleanupOutcome(1, 0, 0, 0, 0, 1)
            result = tasks.handle_maintenance_cleanup(payload)
            report.assert_called_with(ctx.guard_id, ok=False, detail=result)
            ctx.guard_id = "failed-id"
            get_terminal_failure_handler(cleanup.TASK)(payload | {"guard_id": ctx.guard_id}, None)
            report.assert_called_with(ctx.guard_id, ok=False, detail={"reason": "worker_failed"})

    def test_cleanup_enqueued_not_synchronous(self) -> None:
        """手动清理入队 Worker 受理，HTTP 内不执行 S3 删除。"""
        from unittest import mock as _mock

        self._auth_admin()
        with _mock.patch(
            "src.apps.package_proxy.services.maintenance.run_lru_cleanup"
        ) as fake_cleanup, _mock.patch(
            "src.apps.workers.task_queue.TaskQueue.enqueue"
        ) as fake_enqueue:
            resp = self.client.post(f"{BASE}/cleanup", {"target_free_bytes": 1024}, format="json")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertTrue(data["accepted"])
        self.assertEqual(data["target_free_bytes"], 1024)
        # HTTP 路径零外部 IO：同步清理未被调用，入队携带目标
        fake_cleanup.assert_not_called()
        self.assertEqual(fake_enqueue.call_count, 1)
        enqueued = fake_enqueue.call_args
        self.assertEqual(enqueued.args[0], "package_proxy")
        self.assertEqual(enqueued.args[1], "package_proxy.maintenance_cleanup")
        self.assertEqual(enqueued.kwargs.get("payload", enqueued.args[2] if len(enqueued.args) > 2 else {}).get("target_free_bytes"), 1024)

    def test_cleanup_invalid_target_rejected(self) -> None:
        """非法目标字节（负数/布尔/字符串）拒绝。"""
        self._auth_admin()
        for bad in (-1, True, "many"):
            resp = self.client.post(f"{BASE}/cleanup", {"target_free_bytes": bad}, format="json")
            self.assertEqual(resp.status_code, 400, f"target={bad!r} 应拒绝")

    def test_admin_mirror_credentials_not_echoed(self) -> None:
        """镜像凭证写入后任何响应不回显。"""
        self._auth_admin()
        self.client.post(f"{BASE}/groups", {
            "group_id": "api-g2", "name": "g2", "index_hosts": [], "file_hosts": [],
        }, format="json")
        resp = self.client.post(f"{BASE}/groups/api-g2/mirrors", {
            "index_url": "https://mirror.example/simple",
            "username": "uploader", "secret": "super-secret-token",
        }, format="json")
        self.assertEqual(resp.status_code, 200)
        mirror = Mirror.objects.get(index_url="https://mirror.example/simple")
        self.assertTrue(mirror.has_credentials)
        self.assertNotIn("super-secret-token", mirror.encrypted_credentials)
        # 详情响应只含 has_credentials
        detail = self.client.get(f"{BASE}/groups/api-g2").json()["data"]
        self.assertIn("has_credentials", detail["mirrors"][0])
        self.assertNotIn("secret", str(detail))
        self.assertNotIn("super-secret-token", str(detail))
        Mirror.objects.create(group=mirror.group, index_url="https://query.example/simple?token=synthetic-test")
        self._auth_viewer()
        group = next(g for g in self.client.get(f"{BASE}/groups").json()["data"] if g["group_id"] == "api-g2")
        self.assertEqual(group["mirror_urls"], ["https://mirror.example/simple", "https://query.example/simple"])
        self.assertNotIn("synthetic-test", str(group))
        self.assertNotIn("super-secret-token", str(group))
        self.assertNotIn("uploader", str(group))

    def test_source_group_only_requires_index_urls_and_preserves_legacy_authorization(self) -> None:
        """仅用 index_urls 建组，普通更新不覆盖既有授权与镜像凭证。"""
        self._auth_admin()
        urls = ["https://pypi.org/simple/", "https://download.pytorch.org/whl/cu126"]
        result = self.client.post(f"{BASE}/groups", {
            "group_id": "simple-index-group", "name": "CUDA 12.6", "index_urls": urls,
        }, format="json")
        self.assertEqual(result.status_code, 200, result.json())
        group = SourceGroup.objects.get(group_id="simple-index-group")
        self.assertEqual(group.index_hosts, [])
        self.assertEqual(group.file_hosts, [])
        self.assertCountEqual(group.mirrors.values_list("index_url", flat=True), urls)
        # 既有的额外授权与镜像凭证不会被普通更新覆盖。
        group.index_hosts = ["https://legacy-index.example"]
        group.file_hosts = ["https://legacy-files.example"]
        group.save()
        old = group.mirrors.get(index_url=urls[0])
        old.encrypted_credentials = "opaque-test-credentials"
        old.has_credentials = True
        old.save()
        new_urls = [urls[1], "https://public.example/simple"]
        result = self.client.put(f"{BASE}/groups/simple-index-group", {
            "expected_revision": group.policy_revision, "name": "Training CUDA 12.6", "index_urls": new_urls,
        }, format="json")
        self.assertEqual(result.status_code, 200, result.json())
        group.refresh_from_db()
        old.refresh_from_db()
        self.assertFalse(old.enabled)
        self.assertEqual(old.encrypted_credentials, "opaque-test-credentials")
        self.assertTrue(old.has_credentials)
        self.assertEqual(group.index_hosts, ["https://legacy-index.example"])
        self.assertEqual(group.file_hosts, ["https://legacy-files.example"])
        self.assertCountEqual(group.mirrors.filter(enabled=True).values_list("index_url", flat=True), new_urls)
        self._auth_viewer()
        summary = next(g for g in self.client.get(f"{BASE}/groups").json()["data"] if g["group_id"] == group.group_id)
        self.assertCountEqual(summary["mirror_urls"], new_urls)
        self.assertNotIn("opaque-test-credentials", str(summary))

    def test_new_index_url_rejects_non_https_credentials_and_query(self) -> None:
        """非 https、带凭证或带 query 的 index_url 拒绝建组。"""
        self._auth_admin()
        for invalid in ["http://pypi.org/simple", "https://u:p@pypi.org/simple", "https://pypi.org/simple?token=secret", "https://pypi.org:bad/simple"]:
            result = self.client.post(f"{BASE}/groups", {
                "group_id": "invalid-index-group", "name": "invalid", "index_urls": [invalid],
            }, format="json")
            self.assertEqual(result.status_code, 400, result.json())
            self.assertFalse(SourceGroup.objects.filter(group_id="invalid-index-group").exists())

    def test_unknown_fields_rejected(self) -> None:
        """未知字段拒绝（默认收紧）。"""
        self._auth_admin()
        resp = self.client.post(f"{BASE}/groups", {
            "group_id": "api-g3", "name": "x", "index_hosts": [], "file_hosts": [],
            "sneaky_field": "should-reject",
        }, format="json")
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(SourceGroup.objects.filter(group_id="api-g3").exists())

    def test_http_url_rejected(self) -> None:
        """http 与带凭证 URL 拒绝。"""
        self._auth_admin()
        resp = self.client.post(f"{BASE}/groups", {
            "group_id": "api-g4", "name": "x",
            "index_hosts": ["http://insecure.example"], "file_hosts": [],
        }, format="json")
        self.assertEqual(resp.status_code, 400)
        resp = self.client.post(f"{BASE}/groups", {
            "group_id": "api-g4", "name": "x",
            "index_hosts": ["https://user:pass@mirror.example"], "file_hosts": [],
        }, format="json")
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(SourceGroup.objects.filter(group_id="api-g4").exists())

    def test_batch_preheat_and_plugin_requester(self) -> None:
        self._auth_admin()
        payload = {"requirements_text": "six==1.17.0", "idempotency_key": "api-batch-preheat",
                   "targets": [{"platform": "linux", "architecture": "x86_64", "python_version": "3.13"},
                               {"platform": "windows", "architecture": "x86_64", "python_version": "3.13"},
                               {"platform": "linux", "architecture": "loongarch64", "python_version": "3.12"}]}
        response = self.client.post(f"{BASE}/preheats", payload, format="json")
        self.assertEqual(response.status_code, 200)
        jobs = response.json()["data"]["jobs"]
        self.assertEqual(len(jobs), 3)
        replay = self.client.post(f"{BASE}/preheats", payload, format="json").json()["data"]["jobs"]
        self.assertEqual([j["job_id"] for j in jobs], [j["job_id"] for j in replay])
        self.assertTrue(all(not j["created"] for j in replay))
        invalid = {**payload, "targets": [payload["targets"][0]]}
        self.assertEqual(self.client.post(f"{BASE}/preheats", invalid, format="json").status_code, 400)
        invalid = {**payload, "idempotency_key": "api-invalid-batch", "targets": [payload["targets"][0], payload["targets"][0]]}
        self.assertEqual(self.client.post(f"{BASE}/preheats", invalid, format="json").status_code, 400)
        from src.apps.plugin.models import Plugin
        Plugin.objects.update_or_create(name="test-preheat-plugin", defaults={"manifest": {"name": "Readable plugin"}, "version": "1", "directory_name": "test-preheat-plugin"})
        job = PreheatJob.objects.get(pk=jobs[0]["job_id"])
        job.plugin_id = "test-preheat-plugin"
        job.requested_by = "plugin:test-preheat-plugin"
        job.save(update_fields=["plugin_id", "requested_by"])
        detail = self.client.get(f"{BASE}/preheats/{job.pk}").json()["data"]
        self.assertEqual(detail["requested_by_display"], "Readable plugin")

    def test_preheat_lifecycle(self) -> None:
        """预热创建→详情→取消，状态机与幂等复用。"""
        self._auth_admin()
        resp = self.client.post(f"{BASE}/preheats", {
            "requirements_text": "requests==2.31.0\n",
            "idempotency_key": "api-preheat-1",
        }, format="json")
        self.assertEqual(resp.status_code, 200)
        job_id = resp.json()["data"]["job_id"]
        self.assertTrue(PreheatJob.objects.filter(pk=job_id).exists())

        # 同幂等键同载荷复用
        resp = self.client.post(f"{BASE}/preheats", {
            "requirements_text": "requests==2.31.0\n",
            "idempotency_key": "api-preheat-1",
        }, format="json")
        self.assertEqual(resp.json()["data"]["job_id"], job_id)
        self.assertFalse(resp.json()["data"]["created"])

        # 同键不同载荷冲突
        resp = self.client.post(f"{BASE}/preheats", {
            "requirements_text": "flask==2.0\n",
            "idempotency_key": "api-preheat-1",
        }, format="json")
        self.assertEqual(resp.status_code, 400)

        # 取消
        resp = self.client.post(f"{BASE}/preheats/{job_id}", {"action": "cancel"}, format="json")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["data"]["accepted"])
        self.assertEqual(resp.json()["data"]["status"], "cancelled")
        detail_response = self.client.get(f"{BASE}/preheats/{job_id}")
        self.assertIn("no-store", detail_response["Cache-Control"])
        self.assertIn("no-store", self.client.get(f"{BASE}/preheats")["Cache-Control"])
        row = detail_response.json()["data"]
        self.assertEqual(row["requirements"], [{"name": "requests", "version": "==2.31.0", "direct": False}])
        self.assertFalse(row["can_cancel"])
        self.assertIsNotNone(row["finished_at"])

        # 终态拒绝重试
        resp = self.client.post(f"{BASE}/preheats/{job_id}", {"action": "retry"}, format="json")
        self.assertEqual(resp.status_code, 400)

    def test_locks_only_own(self) -> None:
        """加锁幂等；只能解除自己的锁。"""
        self._auth_admin()
        from src.apps.package_proxy.services import catalog

        group = SourceGroup.objects.create(group_id="lg", name="lg", index_hosts=[], file_hosts=[])
        snapshot = catalog.ensure_snapshot(group, "demo")
        artifact = catalog.ensure_artifact(
            snapshot, kind=Artifact.KIND_WHEEL, original_filename="x.whl"
        )
        resp = self.client.post(
            f"{BASE}/artifacts/{artifact.id}/locks", {"holder_kind": "admin"}, format="json"
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(ArtifactLock.objects.filter(artifact=artifact).count(), 1)
        # 再加幂等
        self.client.post(f"{BASE}/artifacts/{artifact.id}/locks", {"holder_kind": "admin"}, format="json")
        self.assertEqual(ArtifactLock.objects.filter(artifact=artifact).count(), 1)

    def test_unlock_foreign_lock_returns_400_not_500(self) -> None:
        """他人（插件）持有的锁：解除按 400 业务错误返回，不冒 500。

        回归审查必修①：原实现 except LockError 引用未导入名，
        该路径触发 NameError → 500。
        """
        self._auth_admin()
        from src.apps.package_proxy.services import catalog, locks as locks_svc

        group = SourceGroup.objects.create(group_id="lg2", name="lg2", index_hosts=[], file_hosts=[])
        snapshot = catalog.ensure_snapshot(group, "demo")
        artifact = catalog.ensure_artifact(
            snapshot, kind=Artifact.KIND_WHEEL, original_filename="foreign.whl"
        )
        locks_svc.lock_artifact(artifact, holder_kind="plugin", holder_id="demo-worker")
        resp = self.client.delete(f"{BASE}/artifacts/{artifact.id}/locks")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("插件锁定", str(resp.json()))
        # 他人锁原样保留
        self.assertEqual(ArtifactLock.objects.filter(artifact=artifact).count(), 1)

    def test_origin_create_success(self) -> None:
        """直链登记正向链路（回归审查必修②：原实现任何载荷都 400）。"""
        self._auth_admin()
        self.client.post(f"{BASE}/groups", {
            "group_id": "origin-g1", "name": "g", "index_hosts": [], "file_hosts": [],
        }, format="json")
        resp = self.client.post(f"{BASE}/origins", {
            "group_id": "origin-g1",
            "url": "https://files.example/wheels/demo-1.0.whl",
            "label": "demo 直链",
        }, format="json")
        self.assertEqual(resp.status_code, 200)
        from src.apps.package_proxy.models import AllowedFileOrigin

        origin = AllowedFileOrigin.objects.get(group__group_id="origin-g1")
        self.assertEqual(origin.url, "https://files.example/wheels/demo-1.0.whl")
        self.assertEqual(origin.label, "demo 直链")

    # ---- 权限矩阵 ----

    def test_viewer_read_only(self) -> None:
        """受限管理员：读通过、写拒绝（HTTP 403）。"""
        self._auth_admin()
        self.client.post(f"{BASE}/groups", {
            "group_id": "perm-g1", "name": "g", "index_hosts": [], "file_hosts": [],
        }, format="json")
        self._auth_viewer()
        resp = self.client.get(f"{BASE}/groups")
        self.assertEqual(resp.status_code, 200)
        resp = self.client.post(f"{BASE}/groups", {
            "group_id": "perm-g2", "name": "g", "index_hosts": [], "file_hosts": [],
        }, format="json")
        self.assertEqual(resp.status_code, 403)
        self.assertFalse(SourceGroup.objects.filter(group_id="perm-g2").exists())

    def test_regular_user_denied_everything(self) -> None:
        """普通成员：全部端点拒绝（含读）。"""
        self._auth_regular()
        for method, path in (
            ("get", f"{BASE}/groups"),
            ("post", f"{BASE}/groups"),
            ("get", f"{BASE}/usage"),
            ("post", f"{BASE}/preheats"),
            ("post", f"{BASE}/cleanup"),
        ):
            resp = getattr(self.client, method)(path, {}, format="json")
            body = resp.json()
            self.assertEqual(body["status"], 0, f"{method} {path} 应被权限拒绝")

    def test_no_auth_rejected(self) -> None:
        """无凭证直打 URL 拒绝（中间件层 401/403）。"""
        self.client.credentials()
        resp = self.client.get(f"{BASE}/groups")
        self.assertIn(resp.status_code, (401, 403))

    def test_missing_resource_not_found_no_leak(self) -> None:
        """不存在资源统一 404，不泄露存在性差异。"""
        self._auth_admin()
        resp = self.client.get(f"{BASE}/groups/ghost-group")
        self.assertEqual(resp.status_code, 404)
        resp = self.client.get(f"{BASE}/preheats/00000000-0000-0000-0000-000000000000")
        self.assertEqual(resp.status_code, 404)

    def test_group_delete_conflict_with_facts(self) -> None:
        """存在运行事实的源组拒绝删除（409）。"""
        self._auth_admin()
        from src.apps.package_proxy.services import catalog

        self.client.post(f"{BASE}/groups", {
            "group_id": "fact-g1", "name": "g", "index_hosts": [], "file_hosts": [],
        }, format="json")
        group = SourceGroup.objects.get(group_id="fact-g1")
        snapshot = catalog.ensure_snapshot(group, "demo")
        catalog.ensure_artifact(snapshot, kind=Artifact.KIND_WHEEL, original_filename="x.whl")
        resp = self.client.delete(f"{BASE}/groups/fact-g1")
        self.assertEqual(resp.status_code, 409)
        self.assertTrue(SourceGroup.objects.filter(group_id="fact-g1").exists())

    def test_policy_update_persists(self) -> None:
        """缓存策略写入落库。"""
        self._auth_admin()
        resp = self.client.put(f"{BASE}/policy", {
            "max_cache_bytes": 12345, "lru_eviction_enabled": False,
        }, format="json")
        self.assertEqual(resp.status_code, 200)
        policy = CachePolicy.load()
        self.assertEqual(policy.max_cache_bytes, 12345)
        self.assertFalse(policy.lru_eviction_enabled)

    def test_usage_view(self) -> None:
        """用量统计端点。"""
        self._auth_admin()
        resp = self.client.get(f"{BASE}/usage")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertIn("used_bytes", data)
        self.assertIn("max_cache_bytes", data)
