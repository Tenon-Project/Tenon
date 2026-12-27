"""S3 降级（本地/票据代理模式）节点侧 URL 绝对化与 503 映射契约回归。

降级/纯本地模式下 ``get_presigned_url`` / ``get_presigned_put_url`` 返回站内
相对票据代理路径（``/api/s3/storage/object/{ticket}``）。浏览器消费方与页面
同源可解析；节点是独立进程，相对路径会按节点自身基址解析而丢失 Panel
Host，必须绝对化后下发。本文件固定各节点/构建导出点的真实行为链（走真实
票根签发与本地后端，仅替身对象存储的读写 IO），并为
``S3StorageUnavailable`` 钉住 503 + ``S3_UNAVAILABLE`` 映射与插件 SDK 侧的
类型化错误收敛。
"""
from __future__ import annotations

import uuid
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

from django.conf import settings
from django.test import override_settings
from django.utils import timezone

from src.tests.base import BaseTestCase

#: 纯本地（未配置）模式的 S3 设置快照：ENDPOINT 为空即触发本地分流。
LOCAL_S3_SETTINGS = {
    "ENDPOINT": "",
    "ACCESS_KEY": "test",
    "SECRET_KEY": "test",
    "BUCKET": "file-distribution",
    "SECURE": False,
    "PUBLIC_BASE": "https://panel.example.test",
    "LOCAL_ROOT": "/tmp/sm-s3-url-contract-test",
}
PANEL_BASE = "https://panel.example.test"


class S3NodeUrlContractTestCase(BaseTestCase):
    """基类：用例级进入纯本地模式（快照 S3、清降级键，防并发 dev server 串扰）。"""

    def setUp(self):
        """快照 S3 设置并进入纯本地模式。"""
        super().setUp()
        self._s3_snapshot = dict(settings.S3)
        from src.apps.s3_storage import state

        state._cache_clear_degraded()
        settings.S3.clear()
        settings.S3.update(LOCAL_S3_SETTINGS)

    def tearDown(self):
        """恢复 S3 设置快照并清理降级缓存。"""
        from src.apps.s3_storage import state

        settings.S3.clear()
        settings.S3.update(self._s3_snapshot)
        state._cache_clear_degraded()
        super().tearDown()

    def _assert_local_mode(self):
        """断言当前处于纯本地模式。"""
        from src.apps.s3_storage import state

        self.assertTrue(
            state.current_mode().use_local,
            f"应处于本地模式，实际: {state.current_mode()}",
        )

    # -- 节点：诊断包上传授权（派发到节点独立进程执行） --

    def test_diagnostic_upload_url_is_absolute_in_local_mode(self):
        """真实链路：本地票根签发 → 绝对化 → NodeCommandBus 下发节点。"""
        from src.apps.node_manager.models import DiagnosticArtifact, NodeDiagnosticJob
        from src.apps.node_manager.services.diagnostics import NodeDiagnosticService

        self._assert_local_mode()
        node = self.create_node(name="s3-url-diag-node")
        job = NodeDiagnosticJob.objects.create(
            node=node,
            request_id=uuid.uuid4(),
            idempotency_key=f"diag-url-{uuid.uuid4().hex[:12]}",
            template="default",
            upload_request_id=uuid.uuid4(),
            status=NodeDiagnosticJob.Status.UPLOADING,
            execution_deadline_at=timezone.now() + timedelta(minutes=20),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        DiagnosticArtifact.objects.create(job=job, object_key=f"node-diag/{job.job_id}.tar.gz")

        with patch("src.apps.node_manager.services.diagnostics.default_file_rpc") as file_rpc:
            NodeDiagnosticService.issue_upload(str(job.job_id), str(job.upload_request_id), "/tmp/diag")

        file_rpc.artifact_upload.assert_called_once()
        upload_url = file_rpc.artifact_upload.call_args.kwargs["presigned_url"]
        self.assertTrue(
            upload_url.startswith(f"{PANEL_BASE}/api/s3/storage/object/"),
            f"诊断包上传授权必须绝对化（节点独立进程无法解析相对路径），实际: {upload_url!r}",
        )
        job.refresh_from_db()
        self.assertEqual(job.status, NodeDiagnosticJob.Status.UPLOADING)
        self.assertIsNotNone(job.upload_authorization_expires_at)

    # -- 门面对照：absolute_url / 票据 TTL 钳制自身契约 --

    def test_absolute_url_helper_contract(self):
        """验证 absolute_url 契约：相对路径绝对化、绝对 URL 原样、None 返回 None。"""
        from src.util.s3Utils import absolute_url

        self.assertEqual(
            absolute_url("/api/s3/storage/object/t"),
            f"{PANEL_BASE}/api/s3/storage/object/t",
        )
        self.assertEqual(absolute_url("https://other.example/x"), "https://other.example/x")
        self.assertIsNone(absolute_url(None))

    def test_presigned_get_expires_clamped_to_ticket_ttl(self):
        """超出票据 TTL 上限（3600s）的有效期在本地模式下单也不静默 None。

        历史断链：6 小时有效期（构建上下文）被 issue_ticket 拒绝后吞错返回
        None，节点侧整条下载链接失声瓦全。钳制后必须签发可校验的有效票据。
        """
        import time

        from src.apps.s3_storage.tickets import MAX_TICKET_TTL, verify_ticket
        from src.util.s3Utils import get_presigned_put_url, get_presigned_url

        self._assert_local_mode()
        url = get_presigned_url("url-clamp/get.bin", expires=21600)
        self.assertIsNotNone(
            url,
            f"6h 有效期的下载授权在本地模式不得静默失败（应钳制到票据上限 {MAX_TICKET_TTL}s）",
        )
        self.assertTrue(url.startswith("/api/s3/storage/object/"), f"应为票据代理相对路径: {url!r}")
        ticket = verify_ticket(url.rsplit("/", 1)[-1])
        self.assertEqual(ticket.op, "get")
        self.assertEqual(ticket.key, "url-clamp/get.bin")
        remaining = ticket.exp - int(time.time())
        self.assertLessEqual(remaining, MAX_TICKET_TTL, f"6h 请求的 TTL 必须钳制: {remaining}s")
        self.assertGreater(remaining, MAX_TICKET_TTL - 30, f"钳制不得过度缩水: {remaining}s")
        put_url = get_presigned_put_url("url-clamp/put.bin", expires=999999)
        self.assertIsNotNone(put_url, "999999s 有效期的 PUT 票据同样必须钳制后签发")
        self.assertEqual(verify_ticket(put_url.rsplit("/", 1)[-1]).op, "put")

    # -- 构建：Build Context 下载地址（构建客户端 / 节点下载） --

    def test_build_context_url_is_absolute_in_local_mode(self):
        """验证构建上下文下载地址在本地模式下绝对化。"""
        from src.apps.container_image.models import ContainerImageBuildContext, ContainerImageBuildContextVersion
        from src.apps.container_image.services.build_context_service import (
            BUILD_CONTEXT_ARCHIVE_EXPIRES,
            get_build_context_url,
        )

        self._assert_local_mode()
        self.assertGreater(BUILD_CONTEXT_ARCHIVE_EXPIRES, 3600, "前置事实：构建上下文保留期 > 票据上限")
        creator = self.admin_user
        context = ContainerImageBuildContext.objects.create(
            id=uuid.uuid4(),
            name="url-clamp-context",
            source_type="directory",
            creator=creator,
        )
        version = ContainerImageBuildContextVersion.objects.create(
            id=uuid.uuid4(),
            context=context,
            version="1.0.0",
            source_type="directory",
            status="ready",
            object_name="container-image-build-contexts/test/arch.tar",
            creator=creator,
        )
        url = get_build_context_url(version)
        self.assertTrue(
            url.startswith(f"{PANEL_BASE}/api/s3/storage/object/"),
            f"构建上下文下载地址必须绝对化，实际: {url!r}",
        )

    # -- 分发：bundle manifest 下载 URL（节点拉取） --

    def test_bundle_manifest_base_uses_absolute_url(self):
        """bundle_manifest 的 download_url / manifest_url 两条导出点已套 absolute_url（契约锚点）。"""
        import inspect

        from src.apps.group.file_send.services import bundle_manifest

        source = inspect.getsource(bundle_manifest)
        self.assertGreaterEqual(
            source.count("absolute_url("),
            2,
            "bundle_manifest 的 download/manifest 两条导出点都必须绝对化",
        )

    # -- 插件：distribute_artifact 向节点下发文件的 download_url --

    def test_host_ops_distribute_artifact_download_url_is_absolute(self):
        """HostOpsPortAdapter.distribute_artifact 真实执行到绝对化出口（行为级）。

        走真实 get_presigned_url（本地票根）+ 真实 absolute_url，仅替身对象
        存储的读写 IO（真实环境本应由 S3/本地后端承担）。
        """
        from src.apps.plugin.core.port_adapters import HostOpsPortAdapter
        from src.util import s3Utils

        node = self.create_node(name="s3-url-port-node")
        adapter = HostOpsPortAdapter("x")
        calls: dict = {}

        def _fake_dispatch(actor_context, node_uuid, operation, payload):
            """替身派发：记录 payload 并返回假请求 ID。"""
            calls.update(payload)
            return {"request_id": "demo-req"}

        object_info = SimpleNamespace(size=128)
        with (
            patch.object(s3Utils, "file_exists_in_s3", return_value=True),
            patch.object(s3Utils, "calculate_s3_object_sha256", return_value="0" * 64),
            patch.object(s3Utils, "copy_s3_object", return_value=True),
            patch.object(s3Utils, "get_s3_object_info", return_value=object_info),
            patch.object(adapter, "dispatch_node_file_action", side_effect=_fake_dispatch),
        ):
            result = adapter.distribute_artifact(
                actor_context=None,
                artifact={"source_plugin_id": "x", "object_key": "plugin/x/src.bin", "sha256": "0" * 64},
                remote_path="/opt/file.bin",
                node_uuid=str(node.uuid),
            )

        self.assertTrue(result.get("object_key"), f"分发结果应含 artifact 键: {result!r}")
        self.assertTrue(
            calls["download_url"].startswith(PANEL_BASE),
            f"下发节点的 download_url 必须绝对化，实际: {calls['download_url']!r}",
        )
        self.assertTrue(calls["download_url"].startswith(f"{PANEL_BASE}/api/s3/storage/object/"))
        self.assertEqual(calls["file_name"], "file.bin")
        self.assertEqual(calls["target_dir"], "/opt")


class S3Unavailability503Tests(BaseTestCase):
    """本地模式下不可用 S3 能力 → 503 + S3_UNAVAILABLE（不是裸 500）。"""

    def setUp(self):
        """快照 S3 设置并进入纯本地模式。"""
        super().setUp()
        self._s3_snapshot = dict(settings.S3)
        from src.apps.s3_storage import state

        state._cache_clear_degraded()
        settings.S3.clear()
        settings.S3.update(LOCAL_S3_SETTINGS)

    def tearDown(self):
        """恢复 S3 设置快照并清理降级缓存。"""
        from src.apps.s3_storage import state

        settings.S3.clear()
        settings.S3.update(self._s3_snapshot)
        state._cache_clear_degraded()
        super().tearDown()

    def test_local_mode_sts_raises_type_error(self):
        """验证本地模式下 get_s3_sts_credentials 抛 ``S3StorageUnavailable``。"""
        from src.apps.s3_storage import state
        from src.util.s3Utils import S3StorageUnavailable, get_s3_sts_credentials

        self.assertTrue(state.current_mode().use_local, "前置：用例必须在纯本地模式运行")
        with self.assertRaises(S3StorageUnavailable):
            get_s3_sts_credentials("{}")

    def test_exception_handler_maps_s3_unavailable_to_503(self):
        """验证异常处理器把 ``S3StorageUnavailable`` 映射为 503 + ``S3_UNAVAILABLE``。"""
        from src.util.drfExceptionHandler import exception_handler
        from src.util.s3Utils import S3StorageUnavailable

        response = exception_handler(S3StorageUnavailable("本地模式 STS 不可用"), context={"request": None})
        self.assertEqual(response.status_code, 503)
        data = response.data
        self.assertEqual(data.get("code"), "S3_UNAVAILABLE")
        self.assertNotEqual(data.get("status"), 1)


@override_settings(S3=LOCAL_S3_SETTINGS)
class StorageStsPortSdkTests(BaseTestCase):
    """插件存储 STS：本地模式 port 真实抛类型错误，SDK 层收敛为 PluginUnavailableError。"""

    def setUp(self):
        """清理 S3 降级缓存（模式由 override_settings 固定为本地）。"""
        super().setUp()
        from src.apps.s3_storage import state

        state._cache_clear_degraded()

    def tearDown(self):
        """清理 S3 降级缓存。"""
        from src.apps.s3_storage import state

        state._cache_clear_degraded()
        super().tearDown()

    def test_port_local_mode_sts_raises_type_error(self):
        """真实 port 调用：本地模式 temporary_credentials → S3StorageUnavailable。"""
        from src.apps.plugin.core.port_adapters import StorageQuotaConfig, StoragePortAdapter
        from src.util.s3Utils import S3StorageUnavailable

        adapter = StoragePortAdapter(
            "my-plugin", "/tmp",
            quota_config=StorageQuotaConfig(
                bucket_quota_bytes=1 << 30,
                max_object_bytes=1 << 30,
                allowed_content_types=("application/octet-stream",),
                retention_days=30,
            ),
            bucket="plugins-bucket",
        )
        with (
            patch.object(adapter, "_namespace_usage_bytes", return_value=0),
            self.assertRaises(S3StorageUnavailable) as ctx,
        ):
            adapter.temporary_credentials(
                "my-plugin", "prefix/",
                expires_seconds=600,
                max_size_bytes=1,
            )
        self.assertIsInstance(ctx.exception, S3StorageUnavailable)

    def test_sdk_layer_wraps_local_mode_sts_as_plugin_unavailable(self):
        """SDK 能力网关层：同一本地模式失败收敛为 STORAGE_STS_UNAVAILABLE 类型错误。

        链路：``PluginCapabilityGateway._object_storage_temporary_credentials``
        （SDK→宿主能力桥）→ 真实 ``StoragePortAdapter.temporary_credentials``
        → 本地模式 ``get_s3_sts_credentials`` 抛 ``S3StorageUnavailable``
        → 网关收敛为类型化 ``PluginUnavailableError``。
        """
        from src.apps.plugin.core import sdk_adapter
        from src.apps.plugin.core.port_adapters import (
            StorageQuotaConfig,
            StoragePortAdapter,
        )
        from src.plugin_sdk.errors import PluginUnavailableError

        adapter = StoragePortAdapter(
            "my-plugin", "/tmp",
            quota_config=StorageQuotaConfig(
                bucket_quota_bytes=1 << 30,
                max_object_bytes=1 << 30,
                allowed_content_types=("application/octet-stream",),
                retention_days=30,
            ),
            bucket="plugins-bucket",
        )

        class _StubPlugin:
            """替身插件：仅提供存储 Port 上下文。"""

            plugin_id = "my-plugin"

            def __init__(self):
                """把存储 Port 适配器绑定到插件上下文。"""
                self.context = SimpleNamespace(storage=adapter)

        gateway = sdk_adapter.PluginCapabilityGateway(_StubPlugin(), {})

        def _fake_require_permission(target, permission):
            """替身权限校验：直接放行。"""
            return None

        with (
            patch.object(adapter, "_namespace_usage_bytes", return_value=0),
            patch(
                "src.apps.plugin.base.BasePlugin._require_permission",
                side_effect=_fake_require_permission,
            ),
            self.assertRaises(PluginUnavailableError) as ctx,
        ):
            gateway._object_storage_temporary_credentials(
                "prefix/",
                expires_seconds=600,
                max_size_bytes=1,
                content_type="application/octet-stream",
            )
        self.assertEqual(ctx.exception.code, "STORAGE_STS_UNAVAILABLE")

    def test_port_sts_success_shape_unchanged(self):
        """正常模式（mock 凭据）下返回结构不变：字段、expiry、actions 集合。"""
        from src.apps.plugin.core.port_adapters import StorageQuotaConfig, StoragePortAdapter

        adapter = StoragePortAdapter(
            "my-plugin", "/tmp",
            quota_config=StorageQuotaConfig(
                bucket_quota_bytes=1 << 30,
                max_object_bytes=1 << 30,
                allowed_content_types=("application/octet-stream",),
                retention_days=30,
            ),
            bucket="plugins-bucket",
            clock=lambda: 1_799_000_000,
        )
        fake = {
            "access_key": "AK",
            "secret_key": "SK",
            "session_token": "TK",
            "expiration": "2026-11-16T12:00:00Z",
        }
        with (
            patch.object(adapter, "_namespace_usage_bytes", return_value=0),
            patch("src.util.s3Utils.get_s3_sts_credentials", return_value=fake),
            patch("src.util.s3Utils.get_s3_public_base_url", return_value="https://s3.example"),
        ):
            result = adapter.temporary_credentials(
                "my-plugin", "prefix/",
                expires_seconds=600,
                max_size_bytes=1,
            )
        self.assertEqual(result.access_key, "AK")
        self.assertEqual(result.secret_key, "SK")
        self.assertEqual(result.session_token, "TK")
        self.assertEqual(result.bucket, "plugins-bucket")
        self.assertEqual(result.expiration, "2026-11-16T12:00:00Z")
        self.assertEqual(result.endpoint, "https://s3.example")
        self.assertEqual(result.expires_at, 1_799_000_000 + 600)
        self.assertTrue(result.prefix.endswith("/"))

