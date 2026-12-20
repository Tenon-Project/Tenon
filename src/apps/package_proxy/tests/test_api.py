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
        PreheatJob.objects.filter(pk=job_id).update(status="cancelled")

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
        locks_svc.lock_artifact(artifact, holder_kind="plugin", holder_id="training-core")
        resp = self.client.delete(f"{BASE}/artifacts/{artifact.id}/locks")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("其他持有者", str(resp.json()))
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
