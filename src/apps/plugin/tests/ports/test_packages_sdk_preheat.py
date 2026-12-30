"""插件 SDK packages 扩展验收（T14）：预热/锁定与身份边界。

任务单要求：宿主从调用上下文推导权限，拒绝伪造身份；插件只见
自己发起的任务；跨插件越权访问拒绝；训练离线链路 --no-index 安装
保持不变（由对应插件侧既有测试覆盖，本层只验证 SDK 契约）。
"""

from __future__ import annotations

from unittest import mock

from django.test import TestCase

from src.apps.package_proxy.models import (
    Artifact,
    ArtifactLock,
    PreheatJob,
    SourceGroup,
)
from src.apps.package_proxy.services import catalog, preheats
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.plugin_sdk.context import _PackagesApi


def _group() -> SourceGroup:
    """取或建启用源组。"""
    existing = SourceGroup.objects.filter(group_id="sdk-g1").first()
    if existing:
        return existing
    return SourceGroup.objects.create(group_id="sdk-g1", name="sdk", index_hosts=[], file_hosts=[])


def _adapter(plugin_id: str = "demo-worker", *, permission_ok: bool = True) -> mock.MagicMock:
    """构造最小可测的 adapter 形态（绕过完整插件装配）。"""
    adapter = object.__new__(PluginGatewayAdapter)
    fake_plugin = mock.MagicMock()
    fake_plugin.plugin_id = plugin_id
    adapter._plugin = fake_plugin
    adapter.permissions = mock.MagicMock()
    # _require_permission 按场景放行或拒绝
    fake_plugin.__class__ = mock.MagicMock
    with mock.patch.object(
        PluginGatewayAdapter, "__init__", lambda self: None
    ):
        pass
    return adapter


class SdkPackagesContractTests(TestCase):
    """插件 SDK 契约：上下文推导身份与越权拒绝。"""

    def _make_adapter(self, plugin_id: str) -> PluginCapabilityGateway:
        """构造真实网关形态（manifest 最小化；插件以 MagicMock 注入）。"""
        fake = mock.MagicMock()
        fake.plugin_id = plugin_id
        fake.plugin_dir = f"/tmp/plugins/{plugin_id}"
        return PluginCapabilityGateway(fake, {"api_version": 2})

    def test_preheat_binds_plugin_identity(self) -> None:
        """预热任务身份绑定 plugin:<id>，幂等键按插件隔离。"""
        group = _group()
        adapter = self._make_adapter("demo-worker")
        with mock.patch(
            "src.apps.plugin.base.BasePlugin._require_permission"
        ) as fake_perm:
            result = adapter._packages_preheat(
                requirements_text="requests==2.31.0\n",
                idempotency_key="torch-preheat",
            )
        fake_perm.assert_called_once()
        self.assertTrue(result["created"])
        job = PreheatJob.objects.get(pk=result["job_id"])
        self.assertEqual(job.requested_by, "plugin:demo-worker")
        self.assertEqual(job.plugin_id, "demo-worker")
        self.assertTrue(job.idempotency_key.startswith("plugin:demo-worker:"))

    def test_preheat_project_out_of_scope_rejected(self) -> None:
        """项目越权：project_id 不在可信调用项目范围内拒绝。"""
        _group()
        adapter = self._make_adapter("demo-worker")
        fake_identity = mock.MagicMock()
        fake_identity.project_ids = ("proj-allowed",)
        fake_identity.final_user_id = 42
        with mock.patch.object(
            adapter, "_trusted_invocation_identity", return_value=fake_identity
        ):
            with self.assertRaises(ValueError) as ctx:
                adapter._packages_preheat(
                    requirements_text="requests==2.31.0\n",
                    idempotency_key="scope-1",
                    project_id="proj-other",
                )
        self.assertIn("项目授权范围", str(ctx.exception))
        # 授权范围内项目通过，且任务落到该范围
        with mock.patch.object(
            adapter, "_trusted_invocation_identity", return_value=fake_identity
        ), mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            result = adapter._packages_preheat(
                requirements_text="requests==2.31.0\n",
                idempotency_key="scope-2",
                project_id="proj-allowed",
            )
        job = PreheatJob.objects.get(pk=result["job_id"])
        self.assertEqual(job.project_id, "proj-allowed")

    def test_preheat_project_requires_invocation_scope(self) -> None:
        """无 invocation 上下文（后台 Worker）时指定项目一律拒绝。"""
        _group()
        adapter = self._make_adapter("demo-worker")
        empty_identity = mock.MagicMock()
        empty_identity.project_ids = ()
        with mock.patch.object(
            adapter, "_trusted_invocation_identity", return_value=empty_identity
        ), mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            with self.assertRaises(ValueError) as ctx:
                adapter._packages_preheat(
                    requirements_text="requests==2.31.0\n",
                    idempotency_key="scope-3",
                    project_id="proj-any",
                )
        self.assertIn("项目授权范围", str(ctx.exception))

    def test_preheat_idempotency_scoped_by_plugin(self) -> None:
        """同幂等键不同插件互不冲突（键带插件前缀）。"""
        _group()
        adapter_a = self._make_adapter("plugin-a")
        adapter_b = self._make_adapter("plugin-b")
        with mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            first = adapter_a._packages_preheat(
                requirements_text="requests==2.31.0\n", idempotency_key="same-key",
            )
            second = adapter_b._packages_preheat(
                requirements_text="requests==2.31.0\n", idempotency_key="same-key",
            )
        self.assertNotEqual(first["job_id"], second["job_id"])

    def test_preheat_invalid_payload_rejected(self) -> None:
        """非法载荷（空文本/非字符串/非对象 target）拒绝。"""
        adapter = self._make_adapter("p")
        with mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            with self.assertRaises(ValueError):
                adapter._packages_preheat(requirements_text="", idempotency_key="k1")
            with self.assertRaises(ValueError):
                adapter._packages_preheat(requirements_text="x==1\n", idempotency_key=123)
            with self.assertRaises(ValueError):
                adapter._packages_preheat(
                    requirements_text="x==1\n", idempotency_key="k2", target="not-dict"
                )

    def test_status_only_sees_own_jobs(self) -> None:
        """插件查询他插件任务统一 found=False（不泄露存在性）。"""
        _group()
        adapter_owner = self._make_adapter("owner-plugin")
        adapter_other = self._make_adapter("other-plugin")
        with mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            created = adapter_owner._packages_preheat(
                requirements_text="requests==2.31.0\n", idempotency_key="vis-1",
            )
        job_id = created["job_id"]
        with mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            own = adapter_owner._packages_preheat_status(job_id)
            foreign = adapter_other._packages_preheat_status(job_id)
        self.assertTrue(own["found"])
        self.assertEqual(own["status"], PreheatJob.STATUS_QUEUED)
        self.assertFalse(foreign["found"])

    def test_status_and_cancel_bind_final_user(self):
        """状态查询与取消均绑定最终用户与项目范围，身份或项目变化后不再可见/可取消。"""
        _group()
        adapter = self._make_adapter("owner-plugin")
        identity = mock.Mock(project_ids=("project",), final_user_id=11)
        with mock.patch.object(adapter, "_trusted_invocation_identity", return_value=identity), \
                mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            job = adapter._packages_preheat(
                requirements_text="requests==2.31.0", project_id="project", idempotency_key="owner"
            )["job_id"]
            self.assertTrue(adapter._packages_preheat_status(job)["found"])
            identity.final_user_id = 12
            self.assertFalse(adapter._packages_preheat_status(job)["found"])
            self.assertFalse(adapter._packages_preheat_cancel(job)["accepted"])
            identity.final_user_id = 11
            identity.project_ids = ()
            self.assertFalse(adapter._packages_preheat_status(job)["found"])

    def test_cancel_only_own_jobs(self) -> None:
        """他插件取消本插件任务：found=False 不受理。"""
        _group()
        adapter_owner = self._make_adapter("owner-plugin")
        adapter_other = self._make_adapter("other-plugin")
        with mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            created = adapter_owner._packages_preheat(
                requirements_text="requests==2.31.0\n", idempotency_key="cancel-1",
            )
        job_id = created["job_id"]
        with mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            foreign = adapter_other._packages_preheat_cancel(job_id)
            own = adapter_owner._packages_preheat_cancel(job_id)
        self.assertFalse(foreign["found"])
        self.assertTrue(own["found"])
        self.assertTrue(own["accepted"])

    @mock.patch("src.apps.plugin.base.BasePlugin._require_permission")
    def test_preheat_files_ownership_locks_and_redaction(self, permission):
        owner = self._make_adapter("demo-worker")
        other = self._make_adapter("other-worker")
        packages = _PackagesApi(owner)
        group = _group()
        artifact = catalog.ensure_artifact(catalog.ensure_snapshot(group, "demo"),
            kind=Artifact.KIND_WHEEL, original_filename="demo-1-py3-none-any.whl")
        artifact.status = Artifact.STATUS_READY
        artifact.object_key = "pip-cache/sdk-g1/demo/demo-1-py3-none-any.whl"
        artifact.size_bytes = 15
        artifact.sha256 = "a" * 64
        artifact.save()
        for key in ("first", "second"):
            jid = owner._packages_preheat(requirements_text="demo==1", idempotency_key=key)["job_id"]
            job = PreheatJob.objects.get(pk=jid)
            job.status = "succeeded"
            job.progress_json = {"stage": "publish_file", "source": "internal", "filename": "https://x/?secret=1"}
            job.save()
            job.items.create(canonical_name="demo", filename=artifact.original_filename,
                             result="skipped", artifact=artifact)
            progress = owner._packages_preheat_status(jid)["progress"]
            self.assertEqual(progress["filename"], "")
            self.assertNotIn("source", progress)
            for action in ("lock", "sign", "release"):
                with self.assertRaises(ValueError):
                    _PackagesApi(other).preheat_files(jid, operation=action)
            with self.assertRaises(ValueError):
                packages.preheat_files(jid, operation="sign")
            locked = packages.preheat_files(jid, operation="lock")
            self.assertEqual(locked, packages.preheat_files(jid, operation="lock"))
            with mock.patch("src.util.s3Utils.get_presigned_url", return_value="https://objects.test/demo"):
                signed = packages.preheat_files(jid, operation="sign")
            self.assertEqual(locked["sha256"], signed["sha256"])
            self.assertNotIn("presigned_url", locked["files"][0])
            self.assertEqual(signed["files"][0]["presigned_url"], "https://objects.test/demo")
        self.assertEqual(artifact.locks.count(), 2)
        packages.preheat_files(jid, operation="release")
        packages.preheat_files(jid, operation="release")
        self.assertEqual(artifact.locks.count(), 1)

    def test_lock_holder_is_plugin_identity(self) -> None:
        """锁 holder 由宿主推导为 plugin:<id>（载荷不可伪造他人身份）。"""
        group = _group()
        snapshot = catalog.ensure_snapshot(group, "demo")
        artifact = catalog.ensure_artifact(
            snapshot, kind=Artifact.KIND_WHEEL, original_filename="x.whl"
        )
        adapter = self._make_adapter("demo-worker")
        with mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            result = adapter._packages_lock_artifact(str(artifact.id))
        lock = ArtifactLock.objects.get(pk=result["lock_id"])
        self.assertEqual(lock.holder_kind, "plugin")
        self.assertEqual(lock.holder_id, "demo-worker")

    def test_unlock_rejects_foreign_lock(self) -> None:
        """解除他人（管理员）持有的锁拒绝。"""
        group = _group()
        snapshot = catalog.ensure_snapshot(group, "demo")
        artifact = catalog.ensure_artifact(
            snapshot, kind=Artifact.KIND_WHEEL, original_filename="y.whl"
        )
        from src.apps.package_proxy.services import locks as locks_svc

        locks_svc.lock_artifact(artifact, holder_kind="admin", holder_id="admin-1")
        adapter = self._make_adapter("demo-worker")
        with mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            with self.assertRaises(ValueError) as ctx:
                adapter._packages_unlock_artifact(str(artifact.id))
        self.assertIn("其他持有者", str(ctx.exception))

    def test_unlock_own_lock(self) -> None:
        """解除自己持有的锁成功。"""
        group = _group()
        snapshot = catalog.ensure_snapshot(group, "demo")
        artifact = catalog.ensure_artifact(
            snapshot, kind=Artifact.KIND_WHEEL, original_filename="z.whl"
        )
        adapter = self._make_adapter("demo-worker")
        with mock.patch("src.apps.plugin.base.BasePlugin._require_permission"):
            adapter._packages_lock_artifact(str(artifact.id))
            result = adapter._packages_unlock_artifact(str(artifact.id))
        self.assertTrue(result["removed"])
        self.assertEqual(ArtifactLock.objects.filter(artifact=artifact).count(), 0)
