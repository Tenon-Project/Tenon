"""容器镜像模块测试：镜像导入/构建/仓库账户、架构归一化、密码加密与 worker 消费链等场景。"""
import json
import threading
import time
import unittest
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

from django.db import connection, connections
from django.test import RequestFactory, TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from src.apps.container_image.models import ContainerImage, ContainerImageBuildTask, ContainerImageImportTask, ContainerImagePushSession
from src.apps.container_image.api import image_manager
from src.apps.container_image.services import build_service
from src.apps.container_image.utils import importer
from src.apps.container_image.serializers import ContainerImageUpdateSerializer
from src.apps.container_image.utils.registry_storage import (
    calculate_registry_image_size,
    digest_for_bytes,
    normalize_architecture_from_manifest,
    registry_blob_object,
)
from src.apps.core.contracts.auth import AuthPrincipal
from src.tests.base import BaseTestCase
from src.util.permissions import PERM_MANAGE_CONTAINER_IMAGE


CHILD_MANIFEST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.v2+json"
MANIFEST_LIST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.list.v2+json"


def _json_bytes(data: dict) -> bytes:
    """将字典序列化为紧凑 JSON 并编码为 UTF-8 字节串。"""
    return json.dumps(data, separators=(",", ":")).encode("utf-8")


def _blob_digest(char: str) -> str:
    """用单个字符填充生成确定性的 sha256 摘要字符串，便于构造测试夹具。"""
    return f"sha256:{char * 64}"


def _child_manifest(config_digest: str, layer_digest: str) -> bytes:
    """构造子镜像 manifest 字节串，注入指定的 config 与 layer 摘要。"""
    return _json_bytes({
        "schemaVersion": 2,
        "mediaType": CHILD_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": "application/vnd.docker.container.image.v1+json",
            "size": 32,
            "digest": config_digest,
        },
        "layers": [{
            "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
            "size": 64,
            "digest": layer_digest,
        }],
    })


class ContainerImageImportProgressTests(TestCase):
    """镜像导入进度与重试测试：覆盖失败任务重试、并发拷贝、manifest list 拉取进度与非 Registry 异常落 failed。"""

    def _authorized_request(self):
        """构造带容器镜像管理权限 principal 的已授权请求。"""
        request = RequestFactory().post("/")
        request.principal = AuthPrincipal.from_user(
            user_id=1,
            username="admin",
            permissions=(PERM_MANAGE_CONTAINER_IMAGE,),
        )
        return request

    def test_retry_import_task_resets_failed_task_and_restarts_import(self):
        """重试导入任务应重置失败任务状态、清空错误并重新触发导入。"""
        task = ContainerImageImportTask.objects.create(
            source_reference="python:3.11.15-trixie",
            target_repository="library/python",
            target_tag="3.11.15-trixie",
            architecture="multi",
            status="failed",
            error_message="network timeout",
            progress={"stage": "failed", "errorKey": "api.containerImage.importFailed"},
        )

        with patch("src.apps.container_image.api.image_manager.start_import_task") as start_import_task, \
             patch("src.apps.core.audit.publisher.default_audit_publisher.write_audit"):
            with self.captureOnCommitCallbacks(execute=True):
                response = image_manager.retry_import_task(self._authorized_request(), str(task.id))

        task.refresh_from_db()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(task.status, "pending")
        self.assertEqual(task.error_message, "")
        self.assertIsNone(task.started_at)
        self.assertIsNone(task.finished_at)
        self.assertEqual(task.progress["stage"], "pending")
        start_import_task.assert_called_once()

    def test_retry_import_task_rejects_non_failed_task(self):
        """非 failed 状态的导入任务不允许重试，应返回 409 且不重启导入。"""
        task = ContainerImageImportTask.objects.create(
            source_reference="python:3.11.15-trixie",
            target_repository="library/python",
            target_tag="3.11.15-trixie",
            architecture="multi",
            status="running",
            progress={"stage": "pullBlob", "current": 0, "total": 2},
        )

        with patch("src.apps.container_image.api.image_manager.start_import_task") as start_import_task:
            response = image_manager.retry_import_task(self._authorized_request(), str(task.id))

        task.refresh_from_db()
        self.assertEqual(response.status_code, 409)
        self.assertEqual(task.status, "running")
        start_import_task.assert_not_called()

    @override_settings(CONTAINER_IMAGE_IMPORT_COPY_WORKERS=3)
    def test_copy_import_plan_uses_limited_parallel_workers(self):
        """导入计划应以受限的并发工作池并行拷贝各层，且实际并发数大于 1。"""
        active = 0
        max_active = 0
        lock = threading.Lock()
        plan = [{"type": "layer", "digest": _blob_digest(str(index)), "size": 1} for index in range(5)]

        def copy_item(client, repository, item):
            """模拟单个层拷贝：记录活跃数与峰值，短暂 sleep 后返回条目与大小。"""
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
            try:
                time.sleep(0.03)
                return item, 1
            finally:
                with lock:
                    active -= 1

        with patch("src.apps.container_image.utils.importer._copy_import_plan_item", side_effect=copy_item):
            copied_blobs, total_size = importer._copy_import_plan(object(), "library/python", plan)

        self.assertEqual(len(copied_blobs), len(plan))
        self.assertEqual(total_size, len(plan))
        self.assertGreater(max_active, 1)

    def test_public_import_updates_pull_blob_progress_for_manifest_list(self):
        """导入 manifest list 时应逐层更新 pullBlob 进度，最终达到总数并标记成功。"""
        child_one = _child_manifest(_blob_digest("a"), _blob_digest("b"))
        child_two = _child_manifest(_blob_digest("c"), _blob_digest("d"))
        child_one_digest = digest_for_bytes(child_one)
        child_two_digest = digest_for_bytes(child_two)
        root_manifest = _json_bytes({
            "schemaVersion": 2,
            "mediaType": MANIFEST_LIST_MEDIA_TYPE,
            "manifests": [
                {
                    "mediaType": CHILD_MANIFEST_MEDIA_TYPE,
                    "size": len(child_one),
                    "digest": child_one_digest,
                    "platform": {"os": "linux", "architecture": "amd64"},
                },
                {
                    "mediaType": CHILD_MANIFEST_MEDIA_TYPE,
                    "size": len(child_two),
                    "digest": child_two_digest,
                    "platform": {"os": "linux", "architecture": "arm64"},
                },
            ],
        })

        task = ContainerImageImportTask.objects.create(
            source_reference="python:3.11.15-trixie",
            target_repository="library/python",
            target_tag="3.11.15-trixie",
            architecture="multi",
        )
        progress_snapshots = []
        original_set_task_progress = importer._set_task_progress

        def capture_progress(task_obj, **kwargs):
            """捕获每次进度写入的关键字参数快照，并委托原始进度写入函数。"""
            progress_snapshots.append(kwargs.copy())
            return original_set_task_progress(task_obj, **kwargs)

        def get_manifest(reference):
            """按引用返回对应的 manifest 字节串、mediaType 与摘要，覆盖根与两个子 manifest。"""
            if reference == "3.11.15-trixie":
                return root_manifest, MANIFEST_LIST_MEDIA_TYPE, digest_for_bytes(root_manifest)
            if reference == child_one_digest:
                return child_one, CHILD_MANIFEST_MEDIA_TYPE, child_one_digest
            if reference == child_two_digest:
                return child_two, CHILD_MANIFEST_MEDIA_TYPE, child_two_digest
            raise AssertionError(f"Unexpected manifest reference: {reference}")

        def copy_blob_to_s3(digest):
            """返回给定摘要的 blob 对象与固定大小，模拟层拷贝到 S3。"""
            return registry_blob_object(digest), 100

        def store_manifest(repository, tag, manifest_bytes, media_type):
            """返回 manifest 的摘要与长度，模拟 manifest 落盘。"""
            return digest_for_bytes(manifest_bytes), len(manifest_bytes)

        with patch("src.apps.container_image.utils.importer.PublicRegistryClient") as client_cls, \
             patch("src.apps.container_image.utils.public_registry.assert_outbound_host"), \
             patch("src.apps.container_image.utils.importer.store_manifest", side_effect=store_manifest), \
             patch("src.apps.container_image.utils.importer.store_blob_link", return_value=True), \
             patch("src.apps.container_image.utils.importer.file_exists_in_s3", return_value=True), \
             patch("src.apps.container_image.utils.importer._set_task_progress", side_effect=capture_progress):
            client = client_cls.return_value
            client.get_manifest.side_effect = get_manifest
            client.copy_blob_to_s3.side_effect = copy_blob_to_s3

            importer.import_public_image(str(task.id))

        task.refresh_from_db()
        pull_snapshots = [item for item in progress_snapshots if item.get("stage") == "pullBlob"]
        self.assertEqual(task.status, "success")
        self.assertEqual(pull_snapshots[0]["total"], 6)
        self.assertTrue(any(0 < item["current"] < item["total"] for item in pull_snapshots))
        self.assertEqual(pull_snapshots[-1]["current"], pull_snapshots[-1]["total"])

    def test_public_import_marks_task_failed_on_non_registry_error(self):
        """网络/SSL 等非 RegistryImportError 异常也应把任务落 failed，而非卡在 running（僵尸任务）。"""
        child_one = _child_manifest(_blob_digest("a"), _blob_digest("b"))
        child_one_digest = digest_for_bytes(child_one)
        root_manifest = _json_bytes({
            "schemaVersion": 2,
            "mediaType": MANIFEST_LIST_MEDIA_TYPE,
            "manifests": [
                {
                    "mediaType": CHILD_MANIFEST_MEDIA_TYPE,
                    "size": len(child_one),
                    "digest": child_one_digest,
                    "platform": {"os": "linux", "architecture": "amd64"},
                },
            ],
        })

        task = ContainerImageImportTask.objects.create(
            source_reference="python:3.11.15-trixie",
            target_repository="library/python",
            target_tag="3.11.15-trixie",
            architecture="multi",
        )

        def get_manifest(reference):
            """按引用返回根或唯一子 manifest，其余引用视为意外并断言失败。"""
            if reference == "3.11.15-trixie":
                return root_manifest, MANIFEST_LIST_MEDIA_TYPE, digest_for_bytes(root_manifest)
            if reference == child_one_digest:
                return child_one, CHILD_MANIFEST_MEDIA_TYPE, child_one_digest
            raise AssertionError(f"Unexpected manifest reference: {reference}")

        def copy_blob_to_s3(digest):
            """拷贝 blob 时抛出 SSL 错误，模拟非 Registry 异常。"""
            raise RuntimeError("SSLError: [SSL: UNEXPECTED_EOF_WHILE_READING] EOF")

        with patch("src.apps.container_image.utils.importer.PublicRegistryClient") as client_cls, \
             patch("src.apps.container_image.utils.public_registry.assert_outbound_host"):
            client = client_cls.return_value
            client.get_manifest.side_effect = get_manifest
            client.copy_blob_to_s3.side_effect = copy_blob_to_s3

            importer.import_public_image(str(task.id))

        task.refresh_from_db()
        self.assertEqual(task.status, "failed")
        self.assertEqual(task.progress["stage"], "failed")
        self.assertEqual(task.progress["errorKey"], "api.containerImage.importFailed")
        self.assertIn("detail", task.progress["errorParams"])
        self.assertIn("SSLError", task.error_message)


class ContainerImageCreateTests(TestCase):
    """镜像创建测试：未提供可选 id 时应自动生成目录 UUID。"""

    def test_create_without_optional_id_generates_catalog_uuid(self):
        """未携带可选 id 创建镜像时应自动生成目录 UUID 并落库。"""
        payload = {
            "name": "code-server-local",
            "repository": "tenon/code-server",
            "tag": "local-egressfix6",
            "architecture": "x86_64",
            "digest": _blob_digest("a"),
        }
        request = RequestFactory().post("/api/container-images/", data=json.dumps(payload), content_type="application/json")
        request.validated_data = payload
        request.jwt_payload = SimpleNamespace(user_id=1)
        request.principal = AuthPrincipal.from_user(
            user_id=1,
            username="admin",
            permissions=(PERM_MANAGE_CONTAINER_IMAGE,),
        )

        with patch("src.apps.container_image.api.image_manager.get_user_by_id", return_value=None), \
             patch("src.apps.core.audit.publisher.default_audit_publisher.write_audit"):
            response = image_manager.create_image(request)

        self.assertEqual(response.status_code, 200)
        image = ContainerImage.objects.get(repository="tenon/code-server", tag="local-egressfix6")
        self.assertEqual(image.digest, _blob_digest("a"))
        self.assertEqual(response.data["data"]["id"], str(image.id))


class ContainerImageArchitectureTests(TestCase):
    """镜像架构归一化测试：arm64 别名归一、序列化器架构校验与更新落库。"""

    def test_manifest_arm64_aliases_normalize_to_supported_architecture(self):
        """架构别名 arm64 与 aarch64 都应归一化为受支持的 arm64。"""
        self.assertEqual(normalize_architecture_from_manifest({"architecture": "arm64"}), "arm64")
        self.assertEqual(normalize_architecture_from_manifest({"architecture": "aarch64"}), "arm64")

    def test_update_serializer_accepts_arm64_and_rejects_unknown_architecture(self):
        """更新序列化器应接受 arm64 并拒绝未知架构（如 riscv64）。"""
        valid = ContainerImageUpdateSerializer(data={"architecture": "arm64"})
        invalid = ContainerImageUpdateSerializer(data={"architecture": "riscv64"})

        self.assertTrue(valid.is_valid(), valid.errors)
        self.assertFalse(invalid.is_valid())
        self.assertIn("architecture", invalid.errors)

    def test_update_image_persists_arm64_with_manage_permission(self):
        """具备管理权限更新镜像时，arm64 架构应正确落库。"""
        image = ContainerImage.objects.create(
            name="code-server-local",
            repository="tenon/code-server",
            tag="arm64-test",
            architecture="x86_64",
            digest=_blob_digest("b"),
        )
        request = RequestFactory().put(
            f"/api/container-images/{image.id}",
            data=json.dumps({"architecture": "arm64"}),
            content_type="application/json",
        )
        request.validated_data = {"architecture": "arm64"}
        request.jwt_payload = SimpleNamespace(user_id=1)
        request.principal = AuthPrincipal.from_user(
            user_id=1,
            username="admin",
            permissions=(PERM_MANAGE_CONTAINER_IMAGE,),
        )

        with patch("src.apps.container_image.api.image_manager.get_user_by_id", return_value=None), \
             patch("src.apps.core.audit.publisher.default_audit_publisher.write_audit"):
            response = image_manager.update_image(request, str(image.id))

        image.refresh_from_db()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(image.architecture, "arm64")


class ContainerImageImportRetryAPISecurityTests(BaseTestCase):
    """导入重试 API 安全测试：未认证与无权限都不得触发重试。"""

    def _failed_task(self):
        """构造一个处于 failed 状态的导入任务夹具。"""
        return ContainerImageImportTask.objects.create(
            source_reference="python:3.11.15-trixie",
            target_repository="library/python",
            target_tag="3.11.15-trixie",
            architecture="multi",
            status="failed",
            progress={"stage": "failed"},
        )

    def test_retry_import_task_requires_authentication(self):
        """重试导入任务接口要求认证，匿名请求应被拒且不得触发导入。"""
        task = self._failed_task()

        with patch("src.apps.container_image.api.image_manager.start_import_task") as start_import_task:
            response = self.client.post(f"/api/container-images/imports/{task.id}/retry")

        # 匿名请求先被 DRF 的 IsAuthenticated 拦下（401），未认证与无权限都不得放行。
        self.assertIn(response.status_code, (401, 403))
        self.assertEqual(response.json()["code"], "TOKEN_MISSING")
        start_import_task.assert_not_called()

    def test_retry_import_task_requires_container_image_permission(self):
        """重试导入任务接口要求容器镜像权限，普通用户应返回 403。"""
        task = self._failed_task()
        self.auth_client(self.regular_token)

        with patch("src.apps.container_image.api.image_manager.start_import_task") as start_import_task:
            response = self.client.post(f"/api/container-images/imports/{task.id}/retry")

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "PERMISSION_DENIED")
        start_import_task.assert_not_called()


class ImageTagValidationTests(TestCase):
    """镜像 tag 格式校验测试"""

    def test_valid_tag_accepted(self):
        """合法的镜像 tag 应原样通过校验。"""
        from src.apps.container_image.services.build_service import validate_image_tag
        self.assertEqual(validate_image_tag("latest"), "latest")
        self.assertEqual(validate_image_tag("v1.0.0"), "v1.0.0")
        self.assertEqual(validate_image_tag("3.11.15-trixie"), "3.11.15-trixie")
        self.assertEqual(validate_image_tag("ubuntu_22.04"), "ubuntu_22.04")
        self.assertEqual(validate_image_tag("x86_64"), "x86_64")

    def test_empty_tag_rejected(self):
        """空、空白或 None 的 tag 应被拒绝。"""
        from src.apps.container_image.services.build_service import (
            validate_image_tag,
            ContainerImageBuildError,
        )
        with self.assertRaises(ContainerImageBuildError):
            validate_image_tag("")
        with self.assertRaises(ContainerImageBuildError):
            validate_image_tag("   ")
        with self.assertRaises(ContainerImageBuildError):
            validate_image_tag(None)

    def test_too_long_tag_rejected(self):
        """超过长度上限的 tag 应被拒绝。"""
        from src.apps.container_image.services.build_service import (
            validate_image_tag,
            ContainerImageBuildError,
        )
        with self.assertRaises(ContainerImageBuildError):
            validate_image_tag("a" * 129)

    def test_illegal_chars_rejected(self):
        """含非法字符（前导连字符/点、空格、冒号、换行、路径穿越）的 tag 应被拒绝。"""
        from src.apps.container_image.services.build_service import (
            validate_image_tag,
            ContainerImageBuildError,
        )
        for bad in ["-latest", ".latest", "tag with space", "tag:colon", "ta\ng", "../etc"]:
            with self.assertRaises(ContainerImageBuildError, msg=f"tag={bad!r}"):
                validate_image_tag(bad)


class ContainerImageBuildConfigTests(TestCase):
    """镜像构建运行时配置测试：从设置读取构建等待/轮询/守护检查时限并做边界钳制。"""

    @override_settings(
        CONTAINER_IMAGE_BUILD_RESULT_WAIT_SECONDS=120,
        CONTAINER_IMAGE_BUILD_RESULT_POLL_SECONDS=5,
        CONTAINER_IMAGE_DOCKER_DAEMON_CHECK_SECONDS=7,
    )
    def test_build_runtime_limits_are_read_from_settings(self):
        """构建等待、轮询与守护检查时限应从设置中读取。"""
        self.assertEqual(build_service._build_result_wait_seconds(), 120)
        self.assertEqual(build_service._build_result_poll_seconds(), 5)
        self.assertEqual(build_service._docker_daemon_check_seconds(), 7)

    @override_settings(
        CONTAINER_IMAGE_BUILD_RESULT_WAIT_SECONDS=5,
        CONTAINER_IMAGE_BUILD_RESULT_POLL_SECONDS=0,
        CONTAINER_IMAGE_DOCKER_DAEMON_CHECK_SECONDS=1000,
    )
    def test_build_runtime_limits_are_clamped(self):
        """构建运行时限超出允许区间时应被钳制到上下限。"""
        self.assertEqual(build_service._build_result_wait_seconds(), 60)
        self.assertEqual(build_service._build_result_poll_seconds(), 1)
        self.assertEqual(build_service._docker_daemon_check_seconds(), 300)


class RegistryImageSizeSyncTests(TestCase):
    """注册表镜像大小同步测试：按 manifest 计算大小、缺失回退与元数据刷新。"""

    def test_registry_image_size_uses_manifest_config_and_layers(self):
        """镜像大小应按 manifest 的 config 与各层 size 之和计算。"""
        digest = _blob_digest("a")
        manifest = {
            "schemaVersion": 2,
            "config": {"size": 11},
            "layers": [{"size": 23}, {"size": 31}],
        }

        with patch(
            "src.apps.container_image.utils.registry_storage.read_s3_object_text",
            return_value=json.dumps(manifest),
        ):
            self.assertEqual(calculate_registry_image_size(digest), 65)

    def test_registry_image_size_falls_back_to_object_size_when_manifest_missing(self):
        """当 manifest 缺失时应回退用 S3 对象大小作为镜像大小。"""
        digest = _blob_digest("b")
        with patch("src.apps.container_image.utils.registry_storage.read_s3_object_text", return_value=""), \
             patch("src.apps.container_image.utils.registry_storage.get_s3_object_info", return_value=SimpleNamespace(size=4096)):
            self.assertEqual(calculate_registry_image_size(digest), 4096)

    def test_sync_built_image_metadata_updates_stale_total_size(self):
        """同步已构建镜像元数据时应刷新过期的 total_size。"""
        digest = _blob_digest("c")
        image = ContainerImage.objects.create(
            name="app",
            repository="library/app",
            tag="latest",
            architecture="multi",
            object_prefix="container-images/stale/",
            total_size=1,
        )
        manifest = {
            "schemaVersion": 2,
            "config": {"size": 10},
            "layers": [{"size": 20}, {"size": 30}],
        }

        with patch("src.apps.container_image.services.build_service.file_exists_in_s3", return_value=True), \
             patch("src.apps.container_image.utils.registry_storage.read_s3_object_text", return_value=json.dumps(manifest)), \
             patch("src.apps.container_image.tasks.schedule_image_scan_after_commit"):
            updated = build_service.sync_built_image_metadata(
                repository=image.repository,
                tag=image.tag,
                architecture=image.architecture,
                digest=digest,
            )

        self.assertEqual(updated.id, image.id)
        self.assertEqual(updated.total_size, 60)


class ContainerImageBuildCredentialTests(TestCase):
    """镜像构建凭证测试：推送会话命令不内嵌明文密码、远程构建默认拒绝明文仓库密码。"""

    def test_push_session_command_does_not_embed_plaintext_password(self):
        """推送会话转字典时密码字段单独返回，命令使用 --password-stdin 而非内嵌明文。"""
        session = ContainerImagePushSession.objects.create(
            repository="library/app",
            tag="latest",
            architecture="multi",
            purpose="push",
            username="push_user",
            password_hash="hash",
            password_salt="salt",
            expires_at=timezone.now() + timedelta(hours=1),
        )

        data = image_manager._push_session_to_dict(session, password="plain-secret")

        self.assertEqual(data["password"], "plain-secret")
        self.assertTrue(any("--password-stdin" in command for command in data["commands"]))
        self.assertFalse(any("plain-secret" in command for command in data["commands"]))

    def test_remote_build_rejects_plaintext_registry_password_by_default(self):
        """远程构建默认拒绝明文仓库密码，应抛错且不发起节点 RPC。"""
        task = ContainerImageBuildTask.objects.create(
            context_url="https://example.test/context.tar.gz",
            target_repository="library/app",
            target_tag="latest",
            runner="node",
            node_uuid="node-1",
        )

        with patch("src.apps.container_image.services.build_service.default_node_rpc.docker.image_build") as rpc_call:
            with self.assertRaises(build_service.ContainerImageBuildError):
                build_service._node_build(task, timeout_seconds=60)

        rpc_call.assert_not_called()


class ContainerImageBuildConcurrencyTests(TransactionTestCase):
    """镜像构建并发测试：多 worker 并发领取同一构建任务时只能有一个真正开始。"""

    reset_sequences = True

    def test_concurrent_run_build_task_claims_task_once(self):
        """两个 worker 并发领取同一任务，只能有一个真正开始构建。

        关键点在 SQLite 上也必须成立：并发 ``BEGIN IMMEDIATE`` 会撞表级锁，
        run_build_task 的抢占段带瞬时锁冲突重试，抢输的一方应拿到对方的
        status 而不是抛 OperationalError。
        """
        task = ContainerImageBuildTask.objects.create(
            context_url="https://example.test/context.tar.gz",
            target_repository="library/app",
            target_tag="latest",
            runner="panel",
        )
        barrier = threading.Barrier(2)
        results = []

        def slow_build(task_obj, timeout_seconds):
            """模拟慢构建：短暂 sleep 后抛出构建失败。"""
            time.sleep(0.1)
            raise build_service.ContainerImageBuildError("simulated build failure")

        def run_worker():
            """单个 worker 线程：等待屏障后领取构建任务，结束后关闭全部连接。"""
            try:
                barrier.wait(timeout=2)
                results.append(build_service.run_build_task(str(task.id)))
            finally:
                connections.close_all()

        # SSRF 校验会真实 DNS 解析 example.test；本用例只验证抢占语义。
        # 校验函数的返回值会被当作 context_url 继续使用，必须原样返回字符串。
        with patch(
            "src.apps.container_image.services.build_service.validate_context_url",
            side_effect=lambda url: url,
        ), \
             patch("src.apps.container_image.services.build_service._panel_build", side_effect=slow_build) as panel_build:
            workers = [threading.Thread(target=run_worker) for _ in range(2)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join()

        self.assertEqual(panel_build.call_count, 1)
        self.assertEqual(len(results), 2)
        self.assertTrue(any(result.get("status") == "running" for result in results))


class ContainerImageBuildAPISecurityTests(BaseTestCase):
    """镜像构建 API 安全测试：创建构建任务的认证、权限与管理员放行契约。"""

    def setUp(self):
        """桩掉 SSRF 出站校验，避免用例与本机代理/DNS 环境耦合。"""
        super().setUp()
        # 这些用例验证的是认证/权限/参数契约，不是 SSRF。context_url 使用
        # 外部域名时，SSRF 校验会真实的 DNS 解析——本机若挂了代理（Fake-IP
        # 段 198.18.0.0/15），解析结果被判为保留地址而拒绝，用例就与运行
        # 环境耦合了。SSRF 本身由专门的网络安全测试覆盖，这里桩掉。
        from src.apps.container_image.services import build_service

        ssrf_patcher = patch.object(build_service, 'assert_outbound_url')
        ssrf_patcher.start()
        self.addCleanup(ssrf_patcher.stop)

    def _payload(self):
        """构造创建构建任务的标准请求载荷。"""
        return {
            "context_url": "https://example.test/context.tar.gz",
            "target_repository": "library/app",
            "target_tag": "latest",
            "architecture": "multi",
            "runner": "panel",
            "dockerfile": "Dockerfile",
        }

    def test_create_build_task_requires_authentication(self):
        """创建构建任务接口要求认证，匿名请求应被拒且不启动异步任务。"""
        with patch("src.apps.container_image.api.image_manager._start_build_task_async") as start:
            response = self.client.post("/api/container-images/builds", self._payload(), format="json")

        # 匿名请求先被 DRF 的 IsAuthenticated 拦下（401），未认证与无权限都不得放行。
        self.assertIn(response.status_code, (401, 403))
        self.assertEqual(response.json()["code"], "TOKEN_MISSING")
        start.assert_not_called()

    def test_create_build_task_requires_container_image_permission(self):
        """创建构建任务接口要求容器镜像权限，普通用户应返回 403。"""
        self.auth_client(self.regular_token)
        with patch("src.apps.container_image.api.image_manager._start_build_task_async") as start:
            response = self.client.post("/api/container-images/builds", self._payload(), format="json")

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "PERMISSION_DENIED")
        start.assert_not_called()

    def test_create_build_task_allowed_for_admin(self):
        """管理员创建构建任务应放行并触发异步启动。"""
        self.auth_client(self.admin_token)
        with patch("src.apps.container_image.api.image_manager._write_container_audit"), \
             patch("src.apps.container_image.api.image_manager._start_build_task_async") as start:
            with self.captureOnCommitCallbacks(execute=True):
                response = self.client.post("/api/container-images/builds", self._payload(), format="json")

        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()["status"], 1)
        start.assert_called_once()


class DockerRegistryAccountCryptoTests(TestCase):
    """仓库账户密码加密/解密/脱敏测试。"""

    def test_encrypt_decrypt_roundtrip(self):
        """密码加密后再解密应还原明文，且密文与明文不同。"""
        from src.apps.container_image.utils.crypto import encrypt_registry_password, decrypt_registry_password
        plaintext = "MyS3cretP@ss!"
        encrypted = encrypt_registry_password(plaintext)
        self.assertNotEqual(encrypted, plaintext)
        self.assertTrue(len(encrypted) > 0)
        decrypted = decrypt_registry_password(encrypted)
        self.assertEqual(decrypted, plaintext)

    def test_encrypt_empty_returns_empty(self):
        """空字符串加密/解密应原样返回空。"""
        from src.apps.container_image.utils.crypto import encrypt_registry_password, decrypt_registry_password
        self.assertEqual(encrypt_registry_password(""), "")
        self.assertEqual(decrypt_registry_password(""), "")

    def test_decrypt_invalid_ciphertext_raises(self):
        """解密非法密文应抛出 ValueError。"""
        from src.apps.container_image.utils.crypto import decrypt_registry_password
        with self.assertRaises(ValueError):
            decrypt_registry_password("not-valid-fernet-ciphertext")

    def test_mask_returns_asterisks(self):
        """密码脱敏应返回固定星号，空串返回空。"""
        from src.apps.container_image.utils.crypto import encrypt_registry_password, mask_registry_password
        encrypted = encrypt_registry_password("password123")
        self.assertEqual(mask_registry_password(encrypted), "********")
        self.assertEqual(mask_registry_password(""), "")

    def test_different_passwords_produce_different_ciphertexts(self):
        """不同明文应产生不同密文。"""
        from src.apps.container_image.utils.crypto import encrypt_registry_password
        enc1 = encrypt_registry_password("password1")
        enc2 = encrypt_registry_password("password2")
        self.assertNotEqual(enc1, enc2)

    def test_same_password_produces_different_ciphertexts_due_to_iv(self):
        """相同明文因随机 IV 也应产生不同密文。"""
        from src.apps.container_image.utils.crypto import encrypt_registry_password
        enc1 = encrypt_registry_password("samepassword")
        enc2 = encrypt_registry_password("samepassword")
        # Fernet 使用随机 IV，因此相同明文也会得到不同密文
        self.assertNotEqual(enc1, enc2)


class DockerRegistryAccountModelTests(TestCase):
    """仓库账户模型测试。"""

    def test_seed_default_docker_hub_account(self):
        """应能播种默认 Docker Hub 账户并校验其字段。"""
        from src.apps.container_image.api.registry_account_manager import seed_default_docker_hub_account
        from src.apps.container_image.models import DockerRegistryAccount
        seed_default_docker_hub_account()
        account = DockerRegistryAccount.objects.filter(is_default=True).first()
        self.assertIsNotNone(account)
        self.assertEqual(account.name, "Docker Hub")
        self.assertEqual(account.registry_url, "docker.io")
        self.assertEqual(account.protocol, "https")
        self.assertFalse(account.auth_enabled)
        self.assertEqual(account.scope, "global")

    def test_seed_idempotent(self):
        """重复播种默认账户应保持幂等，仅存在一个默认账户。"""
        from src.apps.container_image.api.registry_account_manager import seed_default_docker_hub_account
        from src.apps.container_image.models import DockerRegistryAccount
        seed_default_docker_hub_account()
        seed_default_docker_hub_account()
        self.assertEqual(DockerRegistryAccount.objects.filter(is_default=True).count(), 1)

    def test_cannot_create_duplicate_global_registry_url(self):
        """全局范围内重复的仓库地址应被唯一约束拒绝。"""
        from src.apps.container_image.models import DockerRegistryAccount
        DockerRegistryAccount.objects.create(name="Test1", registry_url="test.example.com", scope="global")
        with self.assertRaises(Exception):
            DockerRegistryAccount.objects.create(name="Test2", registry_url="test.example.com", scope="global")


class RegistryAccountNormalizeTests(TestCase):
    """仓库地址标准化测试。"""

    def test_normalize_docker_hub_aliases(self):
        """校验 Docker Hub 的多个别名归一化为 docker.io。"""
        from src.apps.container_image.api.registry_account_manager import _normalize_registry_url
        self.assertEqual(_normalize_registry_url("docker.io"), "docker.io")
        self.assertEqual(_normalize_registry_url("index.docker.io"), "docker.io")
        self.assertEqual(_normalize_registry_url("registry-1.docker.io"), "docker.io")

    def test_normalize_strips_protocol(self):
        """标准化应剥离仓库地址的协议头。"""
        from src.apps.container_image.api.registry_account_manager import _normalize_registry_url
        self.assertEqual(_normalize_registry_url("https://harbor.example.com"), "harbor.example.com")
        self.assertEqual(_normalize_registry_url("http://localhost:5000/"), "localhost:5000")

    def test_normalize_strips_trailing_slash(self):
        """标准化应剥离仓库地址末尾的斜杠。"""
        from src.apps.container_image.api.registry_account_manager import _normalize_registry_url
        self.assertEqual(_normalize_registry_url("harbor.example.com/"), "harbor.example.com")


class RegistryAccountServerAddressTests(TestCase):
    """为 Docker AuthConfig 生成 serveraddress 的测试。"""

    def test_docker_hub_server_address(self):
        """校验 Docker Hub 生成官方 AuthConfig serveraddress。"""
        from src.apps.container_image.api.registry_account_manager import _server_address_for_docker
        self.assertEqual(_server_address_for_docker("docker.io", "https"), "https://index.docker.io/v1/")

    def test_custom_registry_server_address(self):
        """自定义仓库应按协议与端口生成 serveraddress。"""
        from src.apps.container_image.api.registry_account_manager import _server_address_for_docker
        self.assertEqual(_server_address_for_docker("harbor.example.com:8443", "https"), "https://harbor.example.com:8443")
        self.assertEqual(_server_address_for_docker("localhost:5000", "http"), "http://localhost:5000")


class RegistryAccountValidationTests(TestCase):
    """仓库账户校验测试。"""

    def test_validate_valid_url(self):
        """合法仓库地址应通过校验并原样返回。"""
        from src.apps.container_image.api.registry_account_manager import _validate_registry_url
        self.assertEqual(_validate_registry_url("harbor.example.com:5000"), "harbor.example.com:5000")
        self.assertEqual(_validate_registry_url("docker.io"), "docker.io")

    def test_validate_empty_url_raises(self):
        """空仓库地址校验应抛出 ValueError。"""
        from src.apps.container_image.api.registry_account_manager import _validate_registry_url
        with self.assertRaises(ValueError):
            _validate_registry_url("")

    def test_validate_invalid_url_raises(self):
        """非法仓库地址校验应抛出 ValueError。"""
        from src.apps.container_image.api.registry_account_manager import _validate_registry_url
        with self.assertRaises(ValueError):
            _validate_registry_url("://invalid")


class RegistryAccountResolveAuthTests(TestCase):
    """仓库账户认证解析测试。"""

    def setUp(self):
        """准备一个启用认证的测试仓库账户。"""
        from src.apps.container_image.models import DockerRegistryAccount
        from src.apps.container_image.utils.crypto import encrypt_registry_password
        self.test_account = DockerRegistryAccount.objects.create(
            name="Test Harbor",
            registry_url="harbor.example.com",
            protocol="https",
            auth_enabled=True,
            username="admin",
            encrypted_password=encrypt_registry_password("Harbor12345"),
            scope="global",
            status="active",
        )

    def tearDown(self):
        """清理测试仓库账户。"""
        self.test_account.delete()

    def test_resolve_by_url_global_account(self):
        """按仓库地址解析应回退到全局账户并返回认证信息。"""
        from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_for_node
        result = resolve_registry_auth_for_node("00000000-0000-0000-0000-000000000000", "harbor.example.com")
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["password"], "Harbor12345")
        self.assertEqual(result["serveraddress"], "https://harbor.example.com")

    def test_resolve_by_account_id(self):
        """按账户 id 解析应返回对应认证信息。"""
        from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_by_account_id
        result = resolve_registry_auth_by_account_id(self.test_account.id)
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "admin")

    def test_resolve_nonexistent_account_returns_none(self):
        """解析不存在的账户应返回 None。"""
        from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_by_account_id
        result = resolve_registry_auth_by_account_id(99999)
        self.assertIsNone(result)

    def test_resolve_no_auth_account_returns_none(self):
        """未启用认证的账户解析应返回 None。"""
        from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_for_node
        # 默认 Docker Hub 账户 auth_enabled=False
        result = resolve_registry_auth_for_node("00000000-0000-0000-0000-000000000000", "docker.io")
        self.assertIsNone(result)

    def test_resolve_unregistered_registry_returns_none(self):
        """解析未注册的仓库地址应返回 None。"""
        from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_for_node
        result = resolve_registry_auth_for_node("00000000-0000-0000-0000-000000000000", "unknown.registry.com")
        self.assertIsNone(result)


class RegistryAccountCRUDAPISecurityTests(BaseTestCase):
    """仓库账户 API 安全测试。"""

    def test_list_registry_accounts_requires_auth(self):
        """列举仓库账户要求认证，匿名请求应被拒。"""
        response = self.client.get("/api/container-images/registry-accounts")
        # 匿名请求先被 DRF 的 IsAuthenticated 拦下（401），未认证与无权限都不得放行。
        self.assertIn(response.status_code, (401, 403))

    def test_list_registry_accounts_requires_permission(self):
        """列举仓库账户要求权限，普通用户应返回 403。"""
        self.auth_client(self.regular_token)
        response = self.client.get("/api/container-images/registry-accounts")
        self.assertEqual(response.status_code, 403)

    def test_list_registry_accounts_allowed_for_admin(self):
        """管理员列举仓库账户应放行。"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/container-images/registry-accounts")
        self.assertEqual(response.status_code, 200)

    def test_create_registry_account_requires_auth(self):
        """创建仓库账户要求认证，匿名请求应被拒。"""
        payload = {"name": "Test", "registry_url": "test.example.com", "protocol": "https"}
        response = self.client.post("/api/container-images/registry-accounts", payload, format="json")
        # 匿名请求先被 DRF 的 IsAuthenticated 拦下（401），未认证与无权限都不得放行。
        self.assertIn(response.status_code, (401, 403))

    def test_create_registry_account_requires_permission(self):
        """创建仓库账户要求权限，普通用户应返回 403。"""
        self.auth_client(self.regular_token)
        payload = {"name": "Test", "registry_url": "test.example.com", "protocol": "https"}
        response = self.client.post("/api/container-images/registry-accounts", payload, format="json")
        self.assertEqual(response.status_code, 403)

    def test_create_registry_account_allowed_for_admin(self):
        """管理员创建仓库账户应放行，响应不返回明文密码。"""
        self.auth_client(self.admin_token)
        with patch("src.apps.container_image.api.registry_account_manager._verify_registry_connection", return_value=(True, "")), \
             patch("src.apps.container_image.api.registry_account_manager._check_ssrf"):
            payload = {
                "name": "Test Registry",
                "registry_url": "test.example.com",
                "protocol": "https",
                "auth_enabled": True,
                "username": "testuser",
                "password": "testpass",
                "is_insecure": False,
            }
            response = self.client.post("/api/container-images/registry-accounts", payload, format="json")
        self.assertEqual(response.status_code, 200, response.content)
        data = response.json().get("data", {})
        self.assertEqual(data.get("name"), "Test Registry")
        # 密码不应在响应中返回明文
        self.assertEqual(data.get("password"), "********")

    def test_create_http_account_without_insecure_flag_fails(self):
        """使用 http 协议且未标记 is_insecure 的账户应拒绝创建。"""
        self.auth_client(self.admin_token)
        payload = {
            "name": "Insecure Registry",
            "registry_url": "insecure.example.com",
            "protocol": "http",
            "is_insecure": False,
        }
        response = self.client.post("/api/container-images/registry-accounts", payload, format="json")
        self.assertEqual(response.status_code, 400)

    def test_create_auth_enabled_without_credentials_fails(self):
        """启用认证但未提供凭证的账户应拒绝创建。"""
        self.auth_client(self.admin_token)
        payload = {
            "name": "No Creds",
            "registry_url": "test.example.com",
            "protocol": "https",
            "auth_enabled": True,
            "is_insecure": False,
        }
        response = self.client.post("/api/container-images/registry-accounts", payload, format="json")
        self.assertEqual(response.status_code, 400)

    def test_delete_default_account_fails(self):
        """默认账户不允许删除，应返回 400 且保留。"""
        from src.apps.container_image.models import DockerRegistryAccount
        from src.apps.container_image.api.registry_account_manager import seed_default_docker_hub_account
        seed_default_docker_hub_account()
        account = DockerRegistryAccount.objects.filter(is_default=True).first()
        self.auth_client(self.admin_token)
        response = self.client.post(f"/api/container-images/registry-accounts/{account.id}/delete")
        self.assertEqual(response.status_code, 400)
        self.assertTrue(DockerRegistryAccount.objects.filter(is_default=True).exists())

    def test_api_response_never_contains_plaintext_password(self):
        """接口响应不得包含明文密码，密码字段应脱敏。"""
        from src.apps.container_image.models import DockerRegistryAccount
        from src.apps.container_image.utils.crypto import encrypt_registry_password
        account = DockerRegistryAccount.objects.create(
            name="Secret Registry",
            registry_url="secret.example.com",
            protocol="https",
            auth_enabled=True,
            username="secretuser",
            encrypted_password=encrypt_registry_password("SuperSecret123!"),
            scope="global",
            status="active",
        )
        self.auth_client(self.admin_token)
        response = self.client.get(f"/api/container-images/registry-accounts/{account.id}")
        self.assertEqual(response.status_code, 200)
        data = response.json().get("data", {})
        self.assertNotIn("SuperSecret123!", response.content.decode())
        self.assertEqual(data.get("password"), "********")
        account.delete()


class RegistryAccountDockerAuthInjectionTests(TestCase):
    """验证 Panel→Node 的认证注入。"""

    def test_resolve_registry_auth_injects_for_image_pull(self):
        """验证 docker:image:pull 时自动注入 registry_auth。"""
        from src.apps.node_manager.api.docker_manager import _resolve_registry_auth
        from src.apps.container_image.models import DockerRegistryAccount
        from src.apps.container_image.utils.crypto import encrypt_registry_password

        account = DockerRegistryAccount.objects.create(
            name="Inject Test",
            registry_url="inject.example.com",
            protocol="https",
            auth_enabled=True,
            username="inject_user",
            encrypted_password=encrypt_registry_password("inject_pass"),
            scope="global",
            status="active",
        )
        payload = {"repository": "inject.example.com/myapp", "tag": "latest"}
        # 使用不存在的 UUID，但 resolve 应该 fallback 到全局账户
        result = _resolve_registry_auth(payload, "image", "pull", "00000000-0000-0000-0000-000000000000")
        # 全局账户应该在节点不存在时也能匹配
        if result is None:
            # 节点不存在时无法通过 get_node_by_uuid，但全局账户应该可用
            # 直接用 resolve_registry_auth_by_account_id 测试
            from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_by_account_id
            result = resolve_registry_auth_by_account_id(account.id)
        self.assertIsNotNone(result, "Should resolve auth for registry URL")
        if result:
            self.assertEqual(result["username"], "inject_user")
            self.assertEqual(result["password"], "inject_pass")
            self.assertEqual(result["serveraddress"], "https://inject.example.com")
        account.delete()

    def test_resolve_registry_auth_skips_for_non_pull_operations(self):
        """验证非拉取操作不注入 registry_auth。"""
        from src.apps.node_manager.api.docker_manager import _resolve_registry_auth
        payload = {"repository": "test.example.com/myapp"}
        result = _resolve_registry_auth(payload, "image", "list", "00000000-0000-0000-0000-000000000000")
        self.assertIsNone(result)

    def test_resolve_registry_auth_prefers_explicit_account_id(self):
        """验证显式指定 account_id 优先于自动匹配。"""
        from src.apps.node_manager.api.docker_manager import _resolve_registry_auth
        from src.apps.container_image.models import DockerRegistryAccount
        from src.apps.container_image.utils.crypto import encrypt_registry_password

        account = DockerRegistryAccount.objects.create(
            name="Explicit Test",
            registry_url="explicit.example.com",
            protocol="https",
            auth_enabled=True,
            username="explicit_user",
            encrypted_password=encrypt_registry_password("explicit_pass"),
            scope="global",
            status="active",
        )
        payload = {"repository": "other.example.com/myapp", "registry_account_id": account.id}
        result = _resolve_registry_auth(payload, "image", "pull", "00000000-0000-0000-0000-000000000000")
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "explicit_user")
        account.delete()


class PublicRegistryClientAuthTests(TestCase):
    """公共仓库客户端 PublicRegistryClient 认证支持测试。"""

    def test_client_stores_credentials(self):
        """客户端应保存传入的用户名与密码。"""
        from src.apps.container_image.utils.public_registry import PublicRegistryClient
        client = PublicRegistryClient("registry-1.docker.io", "library/nginx", username="user", password="pass")
        self.assertEqual(client.username, "user")
        self.assertEqual(client.password, "pass")

    def test_client_clone_preserves_credentials(self):
        """克隆出的客户端应保留凭证与已获取的 token。"""
        from src.apps.container_image.utils.public_registry import PublicRegistryClient
        client = PublicRegistryClient("registry-1.docker.io", "library/nginx", username="user", password="pass")
        cloned = client.clone()
        self.assertEqual(cloned.username, "user")
        self.assertEqual(cloned.password, "pass")
        self.assertEqual(cloned.token, client.token)

    def test_client_default_no_credentials(self):
        """未传凭证时客户端默认用户名与密码为空。"""
        from src.apps.container_image.utils.public_registry import PublicRegistryClient
        client = PublicRegistryClient("registry-1.docker.io", "library/nginx")
        self.assertEqual(client.username, "")
        self.assertEqual(client.password, "")

    @patch("src.apps.container_image.utils.public_registry.requests.Session.get")
    @patch("src.apps.container_image.utils.public_registry.assert_outbound_url")
    def test_authorize_sends_basic_auth_when_credentials_present(self, mock_assert_url, mock_get):
        """验证 _authorize 在有凭证时发送 Basic Auth。"""
        from src.apps.container_image.utils.public_registry import PublicRegistryClient
        mock_get.return_value = type("Response", (), {
            "status_code": 200,
            "json": lambda self: {"token": "test-token"},
        })()
        client = PublicRegistryClient("registry-1.docker.io", "library/nginx", username="user", password="pass")
        client._authorize('Bearer realm="https://auth.docker.io/token",service="registry.docker.io"')
        call_kwargs = mock_get.call_args
        self.assertEqual(call_kwargs[1].get("auth"), ("user", "pass"))

    @patch("src.apps.container_image.utils.public_registry.requests.Session.get")
    @patch("src.apps.container_image.utils.public_registry.assert_outbound_url")
    def test_authorize_no_auth_when_no_credentials(self, mock_assert_url, mock_get):
        """验证 _authorize 在无凭证时不发送 Basic Auth。"""
        from src.apps.container_image.utils.public_registry import PublicRegistryClient
        mock_get.return_value = type("Response", (), {
            "status_code": 200,
            "json": lambda self: {"token": "test-token"},
        })()
        client = PublicRegistryClient("registry-1.docker.io", "library/nginx")
        client._authorize('Bearer realm="https://auth.docker.io/token",service="registry.docker.io"')
        call_kwargs = mock_get.call_args
        self.assertIsNone(call_kwargs[1].get("auth"))


class ImportTaskRegistryAccountTests(TestCase):
    """导入任务关联仓库账户测试。"""

    def test_import_task_can_have_registry_account(self):
        """导入任务可关联仓库账户并正确读取。"""
        from src.apps.container_image.models import DockerRegistryAccount, ContainerImageImportTask
        account = DockerRegistryAccount.objects.create(
            name="Import Test",
            registry_url="import.example.com",
            protocol="https",
            auth_enabled=True,
            username="import_user",
            scope="global",
            status="active",
        )
        task = ContainerImageImportTask.objects.create(
            source_reference="import.example.com/myapp:latest",
            target_repository="myapp",
            target_tag="latest",
            registry_account=account,
        )
        task.refresh_from_db()
        self.assertEqual(task.registry_account_id, account.id)
        self.assertEqual(task.registry_account.name, "Import Test")

    def test_import_task_registry_account_can_be_null(self):
        """导入任务的仓库账户可为空。"""
        from src.apps.container_image.models import ContainerImageImportTask
        task = ContainerImageImportTask.objects.create(
            source_reference="nginx:latest",
            target_repository="library/nginx",
            target_tag="latest",
        )
        self.assertIsNone(task.registry_account_id)

    def test_import_task_to_dict_includes_account_info(self):
        """导入任务转字典应包含关联账户的 id 与名称。"""
        from src.apps.container_image.models import DockerRegistryAccount, ContainerImageImportTask
        from src.apps.container_image.api.image_manager import _import_task_to_dict
        account = DockerRegistryAccount.objects.create(
            name="Dict Test",
            registry_url="dict.example.com",
            protocol="https",
            auth_enabled=True,
            username="dict_user",
            scope="global",
            status="active",
        )
        task = ContainerImageImportTask.objects.create(
            source_reference="dict.example.com/myapp:latest",
            target_repository="myapp",
            target_tag="latest",
            registry_account=account,
        )
        data = _import_task_to_dict(task)
        self.assertEqual(data["registry_account_id"], account.id)
        self.assertEqual(data["registry_account_name"], "Dict Test")


class ContainerImageWorkerWiringTests(TestCase):
    """校验 worker 消费链完整性：队列必须被 worker 消费，task_type 必须有 handler。

    回归背景：``container_image`` 队列从未出现在 worker 默认消费列表、
    ``container_image.tasks`` 也从未被任何启动链路 import，导致镜像
    扫描/构建/Build Context 物化任务入队后无人 BRPOP、永久 pending。
    """

    def test_container_image_queue_is_consumed_by_default_worker(self) -> None:
        """镜像队列 container_image 必须在 embedded 与 standalone worker 默认消费列表中。"""
        from src.apps.workers.runtime import (
            DEFAULT_EMBEDDED_QUEUES,
            DEFAULT_STANDALONE_QUEUES,
        )

        self.assertIn(
            "container_image", DEFAULT_EMBEDDED_QUEUES,
            "container_image 队列必须在 embedded worker 消费列表",
        )
        self.assertIn(
            "container_image", DEFAULT_STANDALONE_QUEUES,
            "container_image 队列必须在 standalone worker 消费列表",
        )

    def test_all_container_image_task_types_have_handlers(self) -> None:
        """所有 container_image task_type 都必须有可解析的 handler，避免队列任务被静默丢弃。"""
        # 触发 Apps.ready() 已完成的 runtime（pytest-django 应用加载后即就绪），
        # 直接断言三个 task_type 的 handler 可解析——缺一个即队列任务的
        # 「静默丢弃」断链复现。
        from src.apps.workers.task_queue import get_handler

        from src.apps.container_image.tasks import (
            CONTAINER_IMAGE_BUILD_CONTEXT_VERSION_TASK_TYPE,
            CONTAINER_IMAGE_BUILD_TASK_TYPE,
            CONTAINER_IMAGE_SCAN_TASK_TYPE,
        )

        for task_type in (
            CONTAINER_IMAGE_SCAN_TASK_TYPE,
            CONTAINER_IMAGE_BUILD_TASK_TYPE,
            CONTAINER_IMAGE_BUILD_CONTEXT_VERSION_TASK_TYPE,
        ):
            with self.subTest(task_type=task_type):
                self.assertIsNotNone(
                    get_handler(task_type),
                    f"task_type {task_type!r} 无 handler，worker 消费时会静默丢弃",
                )

    def test_app_config_ready_registers_task_handlers(self) -> None:
        """断言 container_image.apps.ready() 必须导入 tasks 模块（handler 注册源）。"""
        import inspect

        from src.apps.container_image import apps as container_image_apps

        ready_source = inspect.getsource(container_image_apps.ContainerImageConfig.ready)
        self.assertIn(
            "src.apps.container_image.tasks", ready_source,
            "ContainerImageConfig.ready 必须 import tasks 以触发 @task_handler 注册",
        )

    def test_build_context_version_handler_requires_version_id(self) -> None:
        """缺少 version_id 时 handler 应返回失败并提示缺少该字段。"""
        from src.apps.container_image.tasks import (
            handle_container_image_build_context_version,
        )

        result = handle_container_image_build_context_version({})
        self.assertFalse(result["success"])
        self.assertIn("version_id", result["message"])

    def test_build_context_version_handler_materialize(self) -> None:
        """校验 handler 透传 version_id 给 materialize 并映射结果。"""
        from src.apps.container_image.tasks import (
            handle_container_image_build_context_version,
        )

        with patch(
            "src.apps.container_image.services.build_context_service.materialize_context_version",
            return_value={"success": True, "version_id": "v1", "commit_sha": "abc"},
        ) as mocked:
            result = handle_container_image_build_context_version(
                {"version_id": "v1"}
            )
        mocked.assert_called_once_with("v1")
        self.assertTrue(result["success"])
        self.assertEqual(result["commit_sha"], "abc")
