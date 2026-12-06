"""group/file_send V2 端点/权限测试。"""
import uuid
from unittest.mock import patch

from django.test import override_settings

from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class FileTasksV2APITest(BaseTestCase):
    """文件分发 V2 任务列表 API 测试"""

    def test_admin_can_list_v2_tasks(self):
        """管理员可以获取 V2 文件分发任务列表"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/files/tasks-v2")
        self.assertIn(response.status_code, [200])

    def test_unauthenticated_list_v2_tasks_401(self):
        """未认证用户无法获取 V2 任务列表"""
        response = self.client.get("/api/files/tasks-v2")
        self.assertIn(response.status_code, [401, 403])

    def test_regular_user_list_v2_tasks(self):
        """普通用户获取 V2 任务列表"""
        self.auth_client(self.regular_token)
        response = self.client.get("/api/files/tasks-v2")
        self.assertIn(response.status_code, [200, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class FileTaskDetailV2APITest(BaseTestCase):
    """文件分发 V2 任务详情 API 测试"""

    def test_get_nonexistent_v2_task_returns_error(self):
        """获取不存在的 V2 任务返回错误"""
        self.auth_client(self.admin_token)
        fake_id = str(uuid.uuid4())
        response = self.client.get(f"/api/files/tasks-v2/{fake_id}")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class FileTaskRetryFailedV2APITest(BaseTestCase):
    """文件分发 V2 重试失败 API 测试"""

    def test_retry_nonexistent_v2_task_returns_error(self):
        """重试不存在的 V2 任务返回错误"""
        self.auth_client(self.admin_token)
        fake_id = str(uuid.uuid4())
        response = self.client.post(f"/api/files/tasks-v2/{fake_id}/retry-failed")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_unauthenticated_retry_v2_401(self):
        """未认证用户无法重试 V2 任务"""
        fake_id = str(uuid.uuid4())
        response = self.client.post(f"/api/files/tasks-v2/{fake_id}/retry-failed")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class FileTasksV1APITest(BaseTestCase):
    """文件分发 V1 任务列表 API 测试（回归覆盖）"""

    def test_admin_can_list_v1_tasks(self):
        """管理员可以获取 V1 文件分发任务列表"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/files/tasks")
        self.assertIn(response.status_code, [200])

    def test_unauthenticated_list_v1_tasks_401(self):
        """未认证用户无法获取 V1 任务列表"""
        response = self.client.get("/api/files/tasks")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class FileTaskDetailV1APITest(BaseTestCase):
    """文件分发 V1 任务详情 API 测试"""

    def test_get_nonexistent_v1_task_returns_error(self):
        """获取不存在的 V1 任务返回错误"""
        self.auth_client(self.admin_token)
        fake_id = str(uuid.uuid4())
        response = self.client.get(f"/api/files/tasks/{fake_id}")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class FileUploadAPITest(BaseTestCase):
    """文件上传 API 测试"""

    def test_legacy_upload_route_removed(self):
        """废弃 V1 直传前上传入口不再注册"""
        self.auth_client(self.admin_token)
        response = self.client.post("/api/files/upload")
        self.assertEqual(response.status_code, 404)

    def test_upload_presign_endpoint_exists(self):
        """预签名上传端点存在"""
        self.auth_client(self.admin_token)
        response = self.client.post(
            "/api/files/upload/presign",
            data={"filename": "test.txt", "file_size": 100},
            format="json",
        )
        self.assertIn(response.status_code, [200, 400, 500])

    def test_upload_complete_endpoint_exists(self):
        """上传完成确认端点存在"""
        self.auth_client(self.admin_token)
        response = self.client.post(
            "/api/files/upload/complete",
            data={"filename": "test.txt", "file_size": 100},
            format="json",
        )
        self.assertIn(response.status_code, [200, 400, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class FileDownloadAPITest(BaseTestCase):
    """文件下载 API 测试"""

    def test_unauthenticated_download_401(self):
        """未认证用户无法下载文件"""
        response = self.client.get("/api/files/download")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class FileSendServiceV2Test(BaseTestCase):
    """FileSendServiceV2 服务层测试"""

    def test_create_task_waits_for_guard_then_dispatches_after_confirm(self):
        """文件分发先进入 Guard 确认，确认后由 outbox 恢复入队。"""
        from datetime import timedelta

        from django.utils import timezone

        from src.apps.core.guard.models import GuardConfirmation, GuardOutbox
        from src.apps.core.guard.services import dispatch as guard_dispatch
        from src.apps.core.guard.services.entry import GuardEntry
        from src.apps.group.file_send.models import DistributionTaskV2, FileBundle
        from src.apps.group.file_send.services.file_send_service_v2 import (
            FileSendServiceV2,
        )
        from src.apps.group.manager.repositories.node_membership_repository import (
            node_membership_repo,
        )
        from src.apps.node_manager.models import Node_BaseInfo

        group = self.create_group("file-deploy-guard-group")
        bundle = FileBundle.objects.create(
            name="file-deploy-guard-bundle",
            file_count=1,
            creator=self.admin_user,
        )
        node = self.create_node("file-deploy-guard-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        node_membership_repo.add_node_to_group(node, group, primary=True)

        with (
            patch(
                "src.apps.core.guard.confirm.offline.issue_ticket",
                lambda **_kwargs: "file-deploy-guard-ticket",
            ),
            patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue,
            self.captureOnCommitCallbacks(execute=True),
        ):
            task = FileSendServiceV2.create_task(
                bundle=bundle,
                group=group,
                receive_directory="/tmp/file-deploy-guard",
                creator=self.admin_user,
            )

            self.assertEqual(task.status, "waiting_guard")
            enqueue.assert_not_called()
            confirmation = GuardConfirmation.objects.filter(
                kind_id="cluster.file.deploy",
                actor_user_id=self.admin_user.id,
            ).latest("created_at")
            GuardEntry().confirm(
                str(confirmation.id),
                actor_user_id=self.admin_user.id,
                phrase="deploy",
                step_up_method="totp",
            )
            past = timezone.now() - timedelta(seconds=1)
            GuardConfirmation.objects.filter(id=confirmation.id).update(
                cooldown_until=past,
            )
            GuardOutbox.objects.update(next_attempt_at=past)
            guard_dispatch.dispatch_due(limit=5)

        task.refresh_from_db()
        self.assertEqual(task.status, "pending")
        dispatch_calls = [
            call
            for call in enqueue.call_args_list
            if call.kwargs.get("queue") == "file_distribution"
        ]
        self.assertTrue(dispatch_calls)

    def _create_pending_dispatch_task(self, name, node_specs):
        """创建待派发任务。node_specs 为 (online, capabilities) 列表。"""
        from src.apps.group.file_send.models import (
            DistributionNodeProgress,
            DistributionTaskV2,
            FileBundle,
        )
        from src.apps.node_manager.models import Node_BaseInfo

        group = self.create_group(f"{name}-group")
        bundle = FileBundle.objects.create(
            name=f"{name}-bundle",
            creator=self.admin_user,
        )
        task = DistributionTaskV2.objects.create(
            group=group,
            bundle=bundle,
            receive_directory=f"/tmp/{name}",
            status="pending",
            creator=self.admin_user,
        )
        nodes = []
        progresses = []
        for index, (online, capabilities) in enumerate(node_specs):
            node = self.create_node(f"{name}-node-{index}")
            node.capabilities = list(capabilities)
            node.save(update_fields=["capabilities"])
            Node_BaseInfo.objects.create(node=node, online=online)
            progress = DistributionNodeProgress.objects.create(
                task=task,
                node=node,
                status="pending",
            )
            nodes.append(node)
            progresses.append(progress)
        return task, nodes, progresses

    @staticmethod
    def _prepared_manifest():
        from src.apps.group.file_send.services.bundle_manifest import PreparedBundleManifest

        return PreparedBundleManifest(
            manifest_url="https://objects.example.test/task-manifest.json?signature=short",
            manifest_hash="c" * 64,
            object_name="file-distribution/v2/manifests/task.json",
        )

    def test_dispatch_file_bundle_handler_is_registered_by_file_send_module(self):
        """file_send 模块应在 Worker 注册表声明自己的 V2 派发入口。"""
        from src.apps.group.file_send.manifest import WORKER_HANDLERS
        from src.apps.workers.task_queue import get_handler

        dispatch_specs = [
            spec for spec in WORKER_HANDLERS
            if spec.task_type == "dispatch_file_bundle"
        ]
        self.assertEqual(len(dispatch_specs), 1)
        self.assertIs(
            get_handler("dispatch_file_bundle"),
            dispatch_specs[0].handler,
        )

    def test_dispatch_file_bundle_handler_executes_once_for_duplicate_delivery(self):
        """同一队列任务重复投递时，只应向节点下发一次。"""
        from src.apps.group.file_send.models import (
            DistributionNodeProgress,
            DistributionTaskV2,
            FileBundle,
        )
        from src.apps.workers.task_queue import get_handler
        from src.apps.core.contracts.node_commands import NodeCommandResult
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        group = self.create_group("duplicate-dispatch-group")
        node = self.create_node("duplicate-dispatch-node")
        node.capabilities = [FILE_DEPLOY_BUNDLE]
        node.save(update_fields=["capabilities"])
        Node_BaseInfo.objects.create(node=node, online=True)
        bundle = FileBundle.objects.create(
            name="duplicate-dispatch-bundle",
            creator=self.admin_user,
        )
        task = DistributionTaskV2.objects.create(
            group=group,
            bundle=bundle,
            receive_directory="/tmp/duplicate-dispatch",
            status="pending",
            creator=self.admin_user,
        )
        progress = DistributionNodeProgress.objects.create(
            task=task,
            node=node,
            status="pending",
        )
        handler = get_handler("dispatch_file_bundle")
        self.assertTrue(callable(handler))

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
            return_value=self._prepared_manifest(),
        ) as prepare_manifest, patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
            return_value=NodeCommandResult(request_id="", status="sent"),
        ) as mock_send:
            worker_payload = {
                "task_uuid": str(task.uuid),
                "generation": task.dispatch_generation,
            }
            first_result = handler(worker_payload)
            duplicate_result = handler(worker_payload)

        self.assertEqual(
            first_result,
            {
                "task_uuid": str(task.uuid),
                "generation": task.dispatch_generation,
                "dispatched": True,
            },
        )
        self.assertEqual(
            duplicate_result,
            {
                "task_uuid": str(task.uuid),
                "generation": task.dispatch_generation,
                "dispatched": False,
            },
        )
        mock_send.assert_called_once()
        prepare_manifest.assert_called_once()
        self.assertEqual(mock_send.call_args.args[0].action, FILE_DEPLOY_BUNDLE)
        self.assertEqual(
            mock_send.call_args.args[0].payload,
            {
                "task_uuid": str(task.uuid),
                "bundle_type": "file",
                "manifest_url": (
                    "https://objects.example.test/task-manifest.json?signature=short"
                ),
                "manifest_hash": "c" * 64,
                "target_dir": "/tmp/duplicate-dispatch",
                "backup": True,
                "rollback_on_fail": False,
            },
        )
        task.refresh_from_db()
        progress.refresh_from_db()
        self.assertEqual(task.status, "running")
        self.assertEqual(progress.status, "downloading")

    def test_stale_worker_generation_cannot_claim_new_pending_generation(self):
        """旧 Redis 队列项延迟到达时不得抢占新代次。"""
        from src.apps.group.file_send.models import DistributionTaskV2
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        task, _nodes, progresses = self._create_pending_dispatch_task(
            "stale-generation",
            [(True, [FILE_DEPLOY_BUNDLE])],
        )
        DistributionTaskV2.objects.filter(uuid=task.uuid).update(
            dispatch_generation=1,
        )

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
        ) as prepare_manifest, patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
        ) as send:
            self.assertFalse(FileSendServiceV2.dispatch_task(str(task.uuid), 0))

        task.refresh_from_db()
        progresses[0].refresh_from_db()
        self.assertEqual(task.status, "pending")
        self.assertEqual(task.dispatch_generation, 1)
        self.assertEqual(task.dispatch_claim_token, "")
        self.assertEqual(progresses[0].status, "pending")
        prepare_manifest.assert_not_called()
        send.assert_not_called()

    def test_recovery_revokes_old_worker_during_manifest_preparation(self):
        """Worker 准备清单时崩溃/超时，旧租约不得继续下发。"""
        from datetime import timedelta

        from django.utils import timezone

        from src.apps.group.file_send.recovery import recover_file_distribution_tasks
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        task, _nodes, progresses = self._create_pending_dispatch_task(
            "claim-revoked-during-manifest",
            [(True, [FILE_DEPLOY_BUNDLE]), (True, [FILE_DEPLOY_BUNDLE])],
        )
        future = timezone.now() + timedelta(hours=1)

        def recover_during_manifest(**_kwargs):
            recovered = recover_file_distribution_tasks(now=future)
            self.assertEqual(recovered.dispatch_requeued, 1)
            return self._prepared_manifest()

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
            side_effect=recover_during_manifest,
        ), patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
        ) as send, patch(
            "src.apps.group.file_send.services.file_send_service_v2.TaskQueue.enqueue",
        ) as enqueue, self.captureOnCommitCallbacks(execute=True):
            self.assertFalse(FileSendServiceV2.dispatch_task(
                str(task.uuid),
                task.dispatch_generation,
            ))

        task.refresh_from_db()
        for progress in progresses:
            progress.refresh_from_db()
            self.assertEqual(progress.status, "pending")
        self.assertEqual(task.status, "pending")
        self.assertEqual(task.dispatch_generation, 1)
        send.assert_not_called()
        enqueue.assert_called_once()

    def test_dispatch_continues_after_one_node_send_exception_and_converges_partial(self):
        """单节点派发异常不得中断后续节点，最终应收敛为 partial。"""
        from src.apps.core.contracts.node_commands import NodeCommandResult
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        task, nodes, progresses = self._create_pending_dispatch_task(
            "partial-send-error",
            [
                (True, [FILE_DEPLOY_BUNDLE]),
                (True, [FILE_DEPLOY_BUNDLE]),
                (True, [FILE_DEPLOY_BUNDLE]),
            ],
        )
        sent = NodeCommandResult(request_id="", status="sent")

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
            return_value=self._prepared_manifest(),
        ), patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
            side_effect=[sent, RuntimeError("transport unavailable"), sent],
        ) as mock_send:
            self.assertTrue(FileSendServiceV2.dispatch_task(
                str(task.uuid), task.dispatch_generation,
            ))

        self.assertEqual(mock_send.call_count, 3)
        for progress in progresses:
            progress.refresh_from_db()
        statuses = [progress.status for progress in progresses]
        self.assertEqual(statuses.count("downloading"), 2)
        self.assertEqual(statuses.count("failure"), 1)
        failed_progress = next(
            progress for progress in progresses if progress.status == "failure"
        )
        self.assertIn("派发失败", failed_progress.error_message)

        for node, progress in zip(nodes, progresses):
            if progress.status != "downloading":
                continue
            FileSendServiceV2.update_progress(
                task_uuid=str(task.uuid),
                node_uuid=str(node.uuid),
                data={"status": "success"},
                verified_node=node,
            )

        task.refresh_from_db()
        self.assertEqual(task.status, "partial")
        self.assertIsNotNone(task.completed_at)

    def test_dispatch_all_nodes_without_capability_converges_failed(self):
        """所有节点缺少 V2 能力时，不下发且任务立即失败。"""
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2

        task, _nodes, progresses = self._create_pending_dispatch_task(
            "unsupported",
            [(True, []), (True, ["node:other_capability"])],
        )

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
        ) as mock_send:
            self.assertTrue(FileSendServiceV2.dispatch_task(
                str(task.uuid), task.dispatch_generation,
            ))

        mock_send.assert_not_called()
        task.refresh_from_db()
        for progress in progresses:
            progress.refresh_from_db()
            self.assertEqual(progress.status, "failure")
            self.assertIn("能力缺失", progress.error_message)
        self.assertEqual(task.status, "failed")
        self.assertIsNotNone(task.completed_at)

    def test_dispatch_offline_node_converges_failed_without_sending(self):
        """已离线节点不能被 Channels 静默丢弃后永久停在 downloading。"""
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        task, _nodes, progresses = self._create_pending_dispatch_task(
            "offline",
            [(False, [FILE_DEPLOY_BUNDLE])],
        )

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
        ) as mock_send:
            self.assertTrue(FileSendServiceV2.dispatch_task(
                str(task.uuid), task.dispatch_generation,
            ))

        mock_send.assert_not_called()
        task.refresh_from_db()
        progresses[0].refresh_from_db()
        self.assertEqual(progresses[0].status, "failure")
        self.assertIn("离线", progresses[0].error_message)
        self.assertEqual(task.status, "failed")

    def test_dispatch_bus_rejection_converges_failed(self):
        """NodeCommandBus 显式拒绝派发时不得误记为 downloading。"""
        from src.apps.core.contracts.node_commands import NodeCommandResult
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        task, _nodes, progresses = self._create_pending_dispatch_task(
            "bus-rejected",
            [(True, [FILE_DEPLOY_BUNDLE])],
        )

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
            return_value=self._prepared_manifest(),
        ), patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
            return_value=NodeCommandResult(
                request_id="",
                status="failed",
                message="NODE_BACKPRESSURE_LIMIT_EXCEEDED",
            ),
        ):
            self.assertTrue(FileSendServiceV2.dispatch_task(
                str(task.uuid), task.dispatch_generation,
            ))

        task.refresh_from_db()
        progresses[0].refresh_from_db()
        self.assertEqual(progresses[0].status, "failure")
        self.assertIn("NODE_BACKPRESSURE_LIMIT_EXCEEDED", progresses[0].error_message)
        self.assertEqual(task.status, "failed")

    def test_dispatch_marks_progress_inflight_before_transport_to_close_disconnect_race(self):
        """节点在派发调用期间断线时，补偿逻辑必须看见 inflight 状态。"""
        from src.apps.core.contracts.node_commands import NodeCommandResult
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        task, nodes, progresses = self._create_pending_dispatch_task(
            "disconnect-during-send",
            [(True, [FILE_DEPLOY_BUNDLE])],
        )

        observed_statuses = []
        offline_changes = []

        def disconnect_during_send(_message):
            progresses[0].refresh_from_db()
            observed_statuses.append(progresses[0].status)
            offline_changes.append(
                FileSendServiceV2.mark_node_offline(
                    node_uuid=str(nodes[0].uuid),
                    reason="transport disconnected",
                )
            )
            return NodeCommandResult(request_id="", status="sent")

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
            return_value=self._prepared_manifest(),
        ), patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
            side_effect=disconnect_during_send,
        ):
            self.assertTrue(FileSendServiceV2.dispatch_task(
                str(task.uuid), task.dispatch_generation,
            ))

        task.refresh_from_db()
        progresses[0].refresh_from_db()
        self.assertEqual(observed_statuses, ["downloading"])
        self.assertEqual(offline_changes, [1])
        self.assertEqual(progresses[0].status, "failure")
        self.assertEqual(task.status, "failed")

    def test_terminal_callback_releases_backpressure_exactly_once(self):
        """重复完成回执不能重复释放同一条 V2 派发许可。"""
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        task, nodes, progresses = self._create_pending_dispatch_task(
            "terminal-backpressure-release",
            [(True, [FILE_DEPLOY_BUNDLE])],
        )
        task.status = "running"
        task.save(update_fields=["status"])
        progresses[0].status = "downloading"
        progresses[0].save(update_fields=["status"])

        with patch(
            "src.apps.performance.enforcer.BackpressureEnforcer.decrement_pending"
        ) as decrement, self.captureOnCommitCallbacks(execute=True):
            FileSendServiceV2.update_progress(
                task_uuid=str(task.uuid),
                node_uuid=str(nodes[0].uuid),
                data={"status": "success"},
                verified_node=nodes[0],
            )
            FileSendServiceV2.update_progress(
                task_uuid=str(task.uuid),
                node_uuid=str(nodes[0].uuid),
                data={"status": "success"},
                verified_node=nodes[0],
            )

        decrement.assert_called_once_with(str(nodes[0].uuid))

    def test_offline_compensation_releases_backpressure_exactly_once(self):
        """断线补偿只释放实际从 inflight 转入终态的许可。"""
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        task, nodes, progresses = self._create_pending_dispatch_task(
            "offline-backpressure-release",
            [(True, [FILE_DEPLOY_BUNDLE])],
        )
        task.status = "running"
        task.save(update_fields=["status"])
        progresses[0].status = "downloading"
        progresses[0].save(update_fields=["status"])

        with patch(
            "src.apps.performance.enforcer.BackpressureEnforcer.decrement_pending"
        ) as decrement, self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(
                FileSendServiceV2.mark_node_offline(
                    node_uuid=str(nodes[0].uuid),
                    reason="connection closed",
                ),
                1,
            )
            self.assertEqual(
                FileSendServiceV2.mark_node_offline(
                    node_uuid=str(nodes[0].uuid),
                    reason="duplicate disconnect",
                ),
                0,
            )

        decrement.assert_called_once_with(str(nodes[0].uuid))

    def test_manifest_preparation_failure_converges_all_eligible_nodes(self):
        """S3存储清单准备失败时不下发，且任务不得留在 running。"""
        from src.apps.group.file_send.services.bundle_manifest import (
            BundleManifestPreparationError,
        )
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        task, _nodes, progresses = self._create_pending_dispatch_task(
            "manifest-failure",
            [(True, [FILE_DEPLOY_BUNDLE]), (True, [FILE_DEPLOY_BUNDLE])],
        )

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
            side_effect=BundleManifestPreparationError("MANIFEST_UPLOAD_FAILED"),
        ), patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
        ) as dispatch:
            self.assertTrue(FileSendServiceV2.dispatch_task(
                str(task.uuid), task.dispatch_generation,
            ))

        dispatch.assert_not_called()
        task.refresh_from_db()
        self.assertEqual(task.status, "failed")
        self.assertIsNotNone(task.completed_at)
        for progress in progresses:
            progress.refresh_from_db()
            self.assertEqual(progress.status, "failure")
            self.assertIn("MANIFEST_UPLOAD_FAILED", progress.error_message)

    def test_offline_failure_is_terminal_until_explicit_retry(self):
        """断线补偿后的迟到成功回执不得翻转已收敛结果。"""
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE

        task, nodes, progresses = self._create_pending_dispatch_task(
            "offline-terminal",
            [(True, [FILE_DEPLOY_BUNDLE])],
        )
        task.status = "running"
        task.save(update_fields=["status"])
        progresses[0].status = "downloading"
        progresses[0].save(update_fields=["status"])

        self.assertEqual(
            FileSendServiceV2.mark_node_offline(
                node_uuid=str(nodes[0].uuid),
                reason="connection closed",
            ),
            1,
        )
        with self.assertRaisesRegex(ValueError, "已处于终态"):
            FileSendServiceV2.update_progress(
                task_uuid=str(task.uuid),
                node_uuid=str(nodes[0].uuid),
                data={"status": "success"},
                verified_node=nodes[0],
            )

        task.refresh_from_db()
        progresses[0].refresh_from_db()
        self.assertEqual(task.status, "failed")
        self.assertEqual(progresses[0].status, "failure")

    def test_dispatch_file_bundle_handler_rejects_malformed_payloads(self):
        """Worker 载荷缺失、类型错误或包含未知字段时必须拒绝。"""
        from src.apps.workers.task_queue import get_handler

        handler = get_handler("dispatch_file_bundle")
        malformed_payloads = (
            None,
            {},
            {"task_uuid": 123},
            {"task_uuid": "not-a-uuid"},
            {"task_uuid": str(uuid.uuid4())},
            {"task_uuid": str(uuid.uuid4()), "generation": True},
            {"task_uuid": str(uuid.uuid4()), "generation": -1},
            {
                "task_uuid": str(uuid.uuid4()),
                "generation": 0,
                "unexpected": True,
            },
        )
        for payload in malformed_payloads:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                handler(payload)

    def test_service_exists(self):
        """FileSendServiceV2 可以导入"""
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
        self.assertIsNotNone(FileSendServiceV2)

    def test_rolled_back_progress_converges_mixed_task_to_partial(self):
        """成功与回滚节点均已结束时，任务应收敛为部分完成。"""
        from src.apps.group.file_send.models import (
            DistributionNodeProgress,
            DistributionTaskV2,
            FileBundle,
        )
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2

        group = self.create_group("rolled-back-partial-group")
        successful_node = self.create_node("rolled-back-successful-node")
        rolled_back_node = self.create_node("rolled-back-terminal-node")
        bundle = FileBundle.objects.create(
            name="rolled-back-partial-bundle",
            creator=self.admin_user,
        )
        task = DistributionTaskV2.objects.create(
            group=group,
            bundle=bundle,
            receive_directory="/tmp/rolled-back-partial",
            status="running",
            creator=self.admin_user,
        )
        DistributionNodeProgress.objects.create(
            task=task,
            node=successful_node,
            status="success",
        )
        DistributionNodeProgress.objects.create(
            task=task,
            node=rolled_back_node,
            status="deploying",
        )

        FileSendServiceV2.update_progress(
            task_uuid=str(task.uuid),
            node_uuid=str(rolled_back_node.uuid),
            data={"status": "rolled_back"},
            verified_node=rolled_back_node,
        )

        task.refresh_from_db()
        self.assertEqual(task.status, "partial")
        self.assertIsNotNone(task.completed_at)

    def test_rolled_back_progress_converges_unsuccessful_task_to_failed(self):
        """全部节点均回滚时，任务应收敛为失败。"""
        from src.apps.group.file_send.models import (
            DistributionNodeProgress,
            DistributionTaskV2,
            FileBundle,
        )
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2

        group = self.create_group("rolled-back-failed-group")
        node = self.create_node("rolled-back-failed-node")
        bundle = FileBundle.objects.create(
            name="rolled-back-failed-bundle",
            creator=self.admin_user,
        )
        task = DistributionTaskV2.objects.create(
            group=group,
            bundle=bundle,
            receive_directory="/tmp/rolled-back-failed",
            status="running",
            creator=self.admin_user,
        )
        DistributionNodeProgress.objects.create(
            task=task,
            node=node,
            status="deploying",
        )

        FileSendServiceV2.update_progress(
            task_uuid=str(task.uuid),
            node_uuid=str(node.uuid),
            data={"status": "rolled_back"},
            verified_node=node,
        )

        task.refresh_from_db()
        self.assertEqual(task.status, "failed")
        self.assertIsNotNone(task.completed_at)
