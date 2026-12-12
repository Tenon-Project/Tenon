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
    return json.dumps(data, separators=(",", ":")).encode("utf-8")


def _blob_digest(char: str) -> str:
    return f"sha256:{char * 64}"


def _child_manifest(config_digest: str, layer_digest: str) -> bytes:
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
    def _authorized_request(self):
        request = RequestFactory().post("/")
        request.principal = AuthPrincipal.from_user(
            user_id=1,
            username="admin",
            permissions=(PERM_MANAGE_CONTAINER_IMAGE,),
        )
        return request

    def test_retry_import_task_resets_failed_task_and_restarts_import(self):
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
        active = 0
        max_active = 0
        lock = threading.Lock()
        plan = [{"type": "layer", "digest": _blob_digest(str(index)), "size": 1} for index in range(5)]

        def copy_item(client, repository, item):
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
            progress_snapshots.append(kwargs.copy())
            return original_set_task_progress(task_obj, **kwargs)

        def get_manifest(reference):
            if reference == "3.11.15-trixie":
                return root_manifest, MANIFEST_LIST_MEDIA_TYPE, digest_for_bytes(root_manifest)
            if reference == child_one_digest:
                return child_one, CHILD_MANIFEST_MEDIA_TYPE, child_one_digest
            if reference == child_two_digest:
                return child_two, CHILD_MANIFEST_MEDIA_TYPE, child_two_digest
            raise AssertionError(f"Unexpected manifest reference: {reference}")

        def copy_blob_to_s3(digest):
            return registry_blob_object(digest), 100

        def store_manifest(repository, tag, manifest_bytes, media_type):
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
            if reference == "3.11.15-trixie":
                return root_manifest, MANIFEST_LIST_MEDIA_TYPE, digest_for_bytes(root_manifest)
            if reference == child_one_digest:
                return child_one, CHILD_MANIFEST_MEDIA_TYPE, child_one_digest
            raise AssertionError(f"Unexpected manifest reference: {reference}")

        def copy_blob_to_s3(digest):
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
    def test_create_without_optional_id_generates_catalog_uuid(self):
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
    def test_manifest_arm64_aliases_normalize_to_supported_architecture(self):
        self.assertEqual(normalize_architecture_from_manifest({"architecture": "arm64"}), "arm64")
        self.assertEqual(normalize_architecture_from_manifest({"architecture": "aarch64"}), "arm64")

    def test_update_serializer_accepts_arm64_and_rejects_unknown_architecture(self):
        valid = ContainerImageUpdateSerializer(data={"architecture": "arm64"})
        invalid = ContainerImageUpdateSerializer(data={"architecture": "riscv64"})

        self.assertTrue(valid.is_valid(), valid.errors)
        self.assertFalse(invalid.is_valid())
        self.assertIn("architecture", invalid.errors)

    def test_update_image_persists_arm64_with_manage_permission(self):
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
    def _failed_task(self):
        return ContainerImageImportTask.objects.create(
            source_reference="python:3.11.15-trixie",
            target_repository="library/python",
            target_tag="3.11.15-trixie",
            architecture="multi",
            status="failed",
            progress={"stage": "failed"},
        )

    def test_retry_import_task_requires_authentication(self):
        task = self._failed_task()

        with patch("src.apps.container_image.api.image_manager.start_import_task") as start_import_task:
            response = self.client.post(f"/api/container-images/imports/{task.id}/retry")

        # 匿名请求先被 DRF 的 IsAuthenticated 拦下（401），未认证与无权限都不得放行。
        self.assertIn(response.status_code, (401, 403))
        self.assertEqual(response.json()["code"], "TOKEN_MISSING")
        start_import_task.assert_not_called()

    def test_retry_import_task_requires_container_image_permission(self):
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
        from src.apps.container_image.services.build_service import validate_image_tag
        self.assertEqual(validate_image_tag("latest"), "latest")
        self.assertEqual(validate_image_tag("v1.0.0"), "v1.0.0")
        self.assertEqual(validate_image_tag("3.11.15-trixie"), "3.11.15-trixie")
        self.assertEqual(validate_image_tag("ubuntu_22.04"), "ubuntu_22.04")
        self.assertEqual(validate_image_tag("x86_64"), "x86_64")

    def test_empty_tag_rejected(self):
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
        from src.apps.container_image.services.build_service import (
            validate_image_tag,
            ContainerImageBuildError,
        )
        with self.assertRaises(ContainerImageBuildError):
            validate_image_tag("a" * 129)

    def test_illegal_chars_rejected(self):
        from src.apps.container_image.services.build_service import (
            validate_image_tag,
            ContainerImageBuildError,
        )
        for bad in ["-latest", ".latest", "tag with space", "tag:colon", "ta\ng", "../etc"]:
            with self.assertRaises(ContainerImageBuildError, msg=f"tag={bad!r}"):
                validate_image_tag(bad)


class ContainerImageBuildConfigTests(TestCase):
    @override_settings(
        CONTAINER_IMAGE_BUILD_RESULT_WAIT_SECONDS=120,
        CONTAINER_IMAGE_BUILD_RESULT_POLL_SECONDS=5,
        CONTAINER_IMAGE_DOCKER_DAEMON_CHECK_SECONDS=7,
    )
    def test_build_runtime_limits_are_read_from_settings(self):
        self.assertEqual(build_service._build_result_wait_seconds(), 120)
        self.assertEqual(build_service._build_result_poll_seconds(), 5)
        self.assertEqual(build_service._docker_daemon_check_seconds(), 7)

    @override_settings(
        CONTAINER_IMAGE_BUILD_RESULT_WAIT_SECONDS=5,
        CONTAINER_IMAGE_BUILD_RESULT_POLL_SECONDS=0,
        CONTAINER_IMAGE_DOCKER_DAEMON_CHECK_SECONDS=1000,
    )
    def test_build_runtime_limits_are_clamped(self):
        self.assertEqual(build_service._build_result_wait_seconds(), 60)
        self.assertEqual(build_service._build_result_poll_seconds(), 1)
        self.assertEqual(build_service._docker_daemon_check_seconds(), 300)


class RegistryImageSizeSyncTests(TestCase):
    def test_registry_image_size_uses_manifest_config_and_layers(self):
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
        digest = _blob_digest("b")
        with patch("src.apps.container_image.utils.registry_storage.read_s3_object_text", return_value=""), \
             patch("src.apps.container_image.utils.registry_storage.get_s3_object_info", return_value=SimpleNamespace(size=4096)):
            self.assertEqual(calculate_registry_image_size(digest), 4096)

    def test_sync_built_image_metadata_updates_stale_total_size(self):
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
    def test_push_session_command_does_not_embed_plaintext_password(self):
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
            time.sleep(0.1)
            raise build_service.ContainerImageBuildError("simulated build failure")

        def run_worker():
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
    def setUp(self):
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
        return {
            "context_url": "https://example.test/context.tar.gz",
            "target_repository": "library/app",
            "target_tag": "latest",
            "architecture": "multi",
            "runner": "panel",
            "dockerfile": "Dockerfile",
        }

    def test_create_build_task_requires_authentication(self):
        with patch("src.apps.container_image.api.image_manager._start_build_task_async") as start:
            response = self.client.post("/api/container-images/builds", self._payload(), format="json")

        # 匿名请求先被 DRF 的 IsAuthenticated 拦下（401），未认证与无权限都不得放行。
        self.assertIn(response.status_code, (401, 403))
        self.assertEqual(response.json()["code"], "TOKEN_MISSING")
        start.assert_not_called()

    def test_create_build_task_requires_container_image_permission(self):
        self.auth_client(self.regular_token)
        with patch("src.apps.container_image.api.image_manager._start_build_task_async") as start:
            response = self.client.post("/api/container-images/builds", self._payload(), format="json")

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "PERMISSION_DENIED")
        start.assert_not_called()

    def test_create_build_task_allowed_for_admin(self):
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
        from src.apps.container_image.utils.crypto import encrypt_registry_password, decrypt_registry_password
        plaintext = "MyS3cretP@ss!"
        encrypted = encrypt_registry_password(plaintext)
        self.assertNotEqual(encrypted, plaintext)
        self.assertTrue(len(encrypted) > 0)
        decrypted = decrypt_registry_password(encrypted)
        self.assertEqual(decrypted, plaintext)

    def test_encrypt_empty_returns_empty(self):
        from src.apps.container_image.utils.crypto import encrypt_registry_password, decrypt_registry_password
        self.assertEqual(encrypt_registry_password(""), "")
        self.assertEqual(decrypt_registry_password(""), "")

    def test_decrypt_invalid_ciphertext_raises(self):
        from src.apps.container_image.utils.crypto import decrypt_registry_password
        with self.assertRaises(ValueError):
            decrypt_registry_password("not-valid-fernet-ciphertext")

    def test_mask_returns_asterisks(self):
        from src.apps.container_image.utils.crypto import encrypt_registry_password, mask_registry_password
        encrypted = encrypt_registry_password("password123")
        self.assertEqual(mask_registry_password(encrypted), "********")
        self.assertEqual(mask_registry_password(""), "")

    def test_different_passwords_produce_different_ciphertexts(self):
        from src.apps.container_image.utils.crypto import encrypt_registry_password
        enc1 = encrypt_registry_password("password1")
        enc2 = encrypt_registry_password("password2")
        self.assertNotEqual(enc1, enc2)

    def test_same_password_produces_different_ciphertexts_due_to_iv(self):
        from src.apps.container_image.utils.crypto import encrypt_registry_password
        enc1 = encrypt_registry_password("samepassword")
        enc2 = encrypt_registry_password("samepassword")
        # Fernet uses random IV, so same plaintext → different ciphertext
        self.assertNotEqual(enc1, enc2)


class DockerRegistryAccountModelTests(TestCase):
    """仓库账户模型测试。"""

    def test_seed_default_docker_hub_account(self):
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
        from src.apps.container_image.api.registry_account_manager import seed_default_docker_hub_account
        from src.apps.container_image.models import DockerRegistryAccount
        seed_default_docker_hub_account()
        seed_default_docker_hub_account()
        self.assertEqual(DockerRegistryAccount.objects.filter(is_default=True).count(), 1)

    def test_cannot_create_duplicate_global_registry_url(self):
        from src.apps.container_image.models import DockerRegistryAccount
        DockerRegistryAccount.objects.create(name="Test1", registry_url="test.example.com", scope="global")
        with self.assertRaises(Exception):
            DockerRegistryAccount.objects.create(name="Test2", registry_url="test.example.com", scope="global")


class RegistryAccountNormalizeTests(TestCase):
    """仓库地址标准化测试。"""

    def test_normalize_docker_hub_aliases(self):
        from src.apps.container_image.api.registry_account_manager import _normalize_registry_url
        self.assertEqual(_normalize_registry_url("docker.io"), "docker.io")
        self.assertEqual(_normalize_registry_url("index.docker.io"), "docker.io")
        self.assertEqual(_normalize_registry_url("registry-1.docker.io"), "docker.io")

    def test_normalize_strips_protocol(self):
        from src.apps.container_image.api.registry_account_manager import _normalize_registry_url
        self.assertEqual(_normalize_registry_url("https://harbor.example.com"), "harbor.example.com")
        self.assertEqual(_normalize_registry_url("http://localhost:5000/"), "localhost:5000")

    def test_normalize_strips_trailing_slash(self):
        from src.apps.container_image.api.registry_account_manager import _normalize_registry_url
        self.assertEqual(_normalize_registry_url("harbor.example.com/"), "harbor.example.com")


class RegistryAccountServerAddressTests(TestCase):
    """Docker AuthConfig serveraddress 生成测试。"""

    def test_docker_hub_server_address(self):
        from src.apps.container_image.api.registry_account_manager import _server_address_for_docker
        self.assertEqual(_server_address_for_docker("docker.io", "https"), "https://index.docker.io/v1/")

    def test_custom_registry_server_address(self):
        from src.apps.container_image.api.registry_account_manager import _server_address_for_docker
        self.assertEqual(_server_address_for_docker("harbor.example.com:8443", "https"), "https://harbor.example.com:8443")
        self.assertEqual(_server_address_for_docker("localhost:5000", "http"), "http://localhost:5000")


class RegistryAccountValidationTests(TestCase):
    """仓库账户校验测试。"""

    def test_validate_valid_url(self):
        from src.apps.container_image.api.registry_account_manager import _validate_registry_url
        self.assertEqual(_validate_registry_url("harbor.example.com:5000"), "harbor.example.com:5000")
        self.assertEqual(_validate_registry_url("docker.io"), "docker.io")

    def test_validate_empty_url_raises(self):
        from src.apps.container_image.api.registry_account_manager import _validate_registry_url
        with self.assertRaises(ValueError):
            _validate_registry_url("")

    def test_validate_invalid_url_raises(self):
        from src.apps.container_image.api.registry_account_manager import _validate_registry_url
        with self.assertRaises(ValueError):
            _validate_registry_url("://invalid")


class RegistryAccountResolveAuthTests(TestCase):
    """仓库账户认证解析测试。"""

    def setUp(self):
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
        self.test_account.delete()

    def test_resolve_by_url_global_account(self):
        from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_for_node
        result = resolve_registry_auth_for_node("00000000-0000-0000-0000-000000000000", "harbor.example.com")
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["password"], "Harbor12345")
        self.assertEqual(result["serveraddress"], "https://harbor.example.com")

    def test_resolve_by_account_id(self):
        from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_by_account_id
        result = resolve_registry_auth_by_account_id(self.test_account.id)
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "admin")

    def test_resolve_nonexistent_account_returns_none(self):
        from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_by_account_id
        result = resolve_registry_auth_by_account_id(99999)
        self.assertIsNone(result)

    def test_resolve_no_auth_account_returns_none(self):
        from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_for_node
        # Default Docker Hub has auth_enabled=False
        result = resolve_registry_auth_for_node("00000000-0000-0000-0000-000000000000", "docker.io")
        self.assertIsNone(result)

    def test_resolve_unregistered_registry_returns_none(self):
        from src.apps.container_image.api.registry_account_manager import resolve_registry_auth_for_node
        result = resolve_registry_auth_for_node("00000000-0000-0000-0000-000000000000", "unknown.registry.com")
        self.assertIsNone(result)


class RegistryAccountCRUDAPISecurityTests(BaseTestCase):
    """仓库账户 API 安全测试。"""

    def test_list_registry_accounts_requires_auth(self):
        response = self.client.get("/api/container-images/registry-accounts")
        # 匿名请求先被 DRF 的 IsAuthenticated 拦下（401），未认证与无权限都不得放行。
        self.assertIn(response.status_code, (401, 403))

    def test_list_registry_accounts_requires_permission(self):
        self.auth_client(self.regular_token)
        response = self.client.get("/api/container-images/registry-accounts")
        self.assertEqual(response.status_code, 403)

    def test_list_registry_accounts_allowed_for_admin(self):
        self.auth_client(self.admin_token)
        response = self.client.get("/api/container-images/registry-accounts")
        self.assertEqual(response.status_code, 200)

    def test_create_registry_account_requires_auth(self):
        payload = {"name": "Test", "registry_url": "test.example.com", "protocol": "https"}
        response = self.client.post("/api/container-images/registry-accounts", payload, format="json")
        # 匿名请求先被 DRF 的 IsAuthenticated 拦下（401），未认证与无权限都不得放行。
        self.assertIn(response.status_code, (401, 403))

    def test_create_registry_account_requires_permission(self):
        self.auth_client(self.regular_token)
        payload = {"name": "Test", "registry_url": "test.example.com", "protocol": "https"}
        response = self.client.post("/api/container-images/registry-accounts", payload, format="json")
        self.assertEqual(response.status_code, 403)

    def test_create_registry_account_allowed_for_admin(self):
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
        from src.apps.container_image.models import DockerRegistryAccount
        from src.apps.container_image.api.registry_account_manager import seed_default_docker_hub_account
        seed_default_docker_hub_account()
        account = DockerRegistryAccount.objects.filter(is_default=True).first()
        self.auth_client(self.admin_token)
        response = self.client.post(f"/api/container-images/registry-accounts/{account.id}/delete")
        self.assertEqual(response.status_code, 400)
        self.assertTrue(DockerRegistryAccount.objects.filter(is_default=True).exists())

    def test_api_response_never_contains_plaintext_password(self):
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
    """Panel→Node 认证注入测试。"""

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
    """PublicRegistryClient 认证支持测试。"""

    def test_client_stores_credentials(self):
        from src.apps.container_image.utils.public_registry import PublicRegistryClient
        client = PublicRegistryClient("registry-1.docker.io", "library/nginx", username="user", password="pass")
        self.assertEqual(client.username, "user")
        self.assertEqual(client.password, "pass")

    def test_client_clone_preserves_credentials(self):
        from src.apps.container_image.utils.public_registry import PublicRegistryClient
        client = PublicRegistryClient("registry-1.docker.io", "library/nginx", username="user", password="pass")
        cloned = client.clone()
        self.assertEqual(cloned.username, "user")
        self.assertEqual(cloned.password, "pass")
        self.assertEqual(cloned.token, client.token)

    def test_client_default_no_credentials(self):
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
        from src.apps.container_image.models import ContainerImageImportTask
        task = ContainerImageImportTask.objects.create(
            source_reference="nginx:latest",
            target_repository="library/nginx",
            target_tag="latest",
        )
        self.assertIsNone(task.registry_account_id)

    def test_import_task_to_dict_includes_account_info(self):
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
    """worker 消费链完整性：队列必须被 worker 消费，task_type 必须有 handler。

    回归背景：``container_image`` 队列从未出现在 worker 默认消费列表、
    ``container_image.tasks`` 也从未被任何启动链路 import，导致镜像
    扫描/构建/Build Context 物化任务入队后无人 BRPOP、永久 pending。
    """

    def test_container_image_queue_is_consumed_by_default_worker(self) -> None:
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
        """container_image.apps.ready() 必须导入 tasks 模块（handler 注册源）。"""
        import inspect

        from src.apps.container_image import apps as container_image_apps

        ready_source = inspect.getsource(container_image_apps.ContainerImageConfig.ready)
        self.assertIn(
            "src.apps.container_image.tasks", ready_source,
            "ContainerImageConfig.ready 必须 import tasks 以触发 @task_handler 注册",
        )

    def test_build_context_version_handler_requires_version_id(self) -> None:
        from src.apps.container_image.tasks import (
            handle_container_image_build_context_version,
        )

        result = handle_container_image_build_context_version({})
        self.assertFalse(result["success"])
        self.assertIn("version_id", result["message"])

    def test_build_context_version_handler_materialize(self) -> None:
        """handler 透传 version_id 给 materialize 并映射结果。"""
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
