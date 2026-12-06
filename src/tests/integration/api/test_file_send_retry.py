"""文件分发 retry-failed 端点测试"""
from unittest.mock import patch

from src.tests.base import BaseTestCase

from src.apps.group.file_send.models import (
    DistributionNodeProgress,
    DistributionTaskV2,
    FileBundle,
    FileDistribution_FileList,
    File_DistributionTask,
)
from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository


def _immediate_on_commit(func):
    """测试辅助：让 transaction.on_commit 同步执行回调"""
    func()


class FileSendRetryFailedV2ApiTests(BaseTestCase):
    """POST /api/files/tasks-v2/<uuid>/retry-failed 端点测试"""

    def _create_task_with_progress(self, *, group, statuses):
        """创建一个 V2 分发任务，并按 statuses 列表为每个节点创建进度记录。

        statuses: list of (node, status_str) 元组
        """
        bundle = FileBundle.objects.create(
            name="测试文件包",
            bundle_type="file",
            total_size=100,
            file_count=1,
            creator=self.admin_user,
        )
        task = DistributionTaskV2.objects.create(
            group=group,
            bundle=bundle,
            receive_directory="/tmp",
            status="partial",
            creator=self.admin_user,
        )
        for node, status in statuses:
            DistributionNodeProgress.objects.create(
                task=task,
                node=node,
                status=status,
                total_files=1,
                error_message="出错了" if status == "failure" else "",
            )
        return task

    def test_retry_failed_resets_failed_nodes_and_redispatches(self):
        """重试失败节点后，Worker 应通过真实服务重新向该节点派发。"""
        from src.apps.core.contracts.node_commands import NodeCommandResult
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE
        from src.apps.group.file_send.services.bundle_manifest import PreparedBundleManifest

        self.auth_client()
        group = self.create_group("retry-group")
        failed_node = self.create_node("retry-failed-node")
        ok_node = self.create_node("retry-ok-node")
        GroupAccessRepository.add_membership(failed_node, group)
        GroupAccessRepository.add_membership(ok_node, group)
        failed_node.capabilities = [FILE_DEPLOY_BUNDLE]
        failed_node.save(update_fields=["capabilities"])
        Node_BaseInfo.objects.create(node=failed_node, online=True)

        task = self._create_task_with_progress(
            group=group,
            statuses=[(failed_node, "failure"), (ok_node, "success")],
        )

        def dispatch_immediately(*, payload, **_kwargs):
            FileSendServiceV2.dispatch_task(
                payload["task_uuid"],
                payload["generation"],
            )
            return "worker-task-id"

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2.TaskQueue.enqueue",
            side_effect=dispatch_immediately,
        ) as mock_enqueue, patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
            return_value=PreparedBundleManifest(
                manifest_url="https://objects.example.test/retry-manifest.json",
                manifest_hash="c" * 64,
                object_name="file-distribution/v2/manifests/retry.json",
            ),
        ), patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
        ) as mock_send, self.captureOnCommitCallbacks(execute=True):
            mock_send.return_value = NodeCommandResult(request_id="", status="sent")
            resp = self.client.post(f"/api/files/tasks-v2/{task.uuid}/retry-failed", format="json")

        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["task_uuid"], str(task.uuid))
        self.assertEqual(data["retried_count"], 1)

        # 失败节点被重置后由真实 service 再次下发。
        failed_prog = DistributionNodeProgress.objects.get(task=task, node=failed_node)
        self.assertEqual(failed_prog.status, "downloading")
        self.assertEqual(failed_prog.error_message, "")

        ok_prog = DistributionNodeProgress.objects.get(task=task, node=ok_node)
        self.assertEqual(ok_prog.status, "success")

        task.refresh_from_db()
        self.assertEqual(task.status, "running")

        mock_enqueue.assert_called_once()
        call_kwargs = mock_enqueue.call_args
        self.assertEqual(call_kwargs[1]["queue"], "file_distribution")
        self.assertEqual(call_kwargs[1]["task_type"], "dispatch_file_bundle")
        self.assertEqual(call_kwargs[1]["payload"]["task_uuid"], str(task.uuid))
        self.assertEqual(
            call_kwargs[1]["payload"]["generation"],
            task.dispatch_generation,
        )

        mock_send.assert_called_once()
        message = mock_send.call_args.args[0]
        self.assertEqual(message.node_uuid, str(failed_node.uuid))
        self.assertEqual(message.action, FILE_DEPLOY_BUNDLE)
        self.assertEqual(message.payload["task_uuid"], str(task.uuid))

    def test_retry_failed_returns_error_when_no_failed_nodes(self):
        """没有失败节点时返回受控错误消息"""
        self.auth_client()
        group = self.create_group("no-failed-group")
        node = self.create_node("no-failed-node")
        GroupAccessRepository.add_membership(node, group)

        task = self._create_task_with_progress(
            group=group,
            statuses=[(node, "success")],
        )

        resp = self.client.post(f"/api/files/tasks-v2/{task.uuid}/retry-failed", format="json")

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body.get("status"), 0)
        self.assertIn("没有需要重试的失败节点", self._get_message_text(body))

    def test_retry_failed_repeated_request_enqueues_only_once(self):
        """同一失败批次重复请求时，只有首次重置和入队。"""
        self.auth_client()
        group = self.create_group("repeated-retry-group")
        failed_node = self.create_node("repeated-retry-node")
        GroupAccessRepository.add_membership(failed_node, group)
        task = self._create_task_with_progress(
            group=group,
            statuses=[(failed_node, "failure")],
        )

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2.TaskQueue.enqueue"
        ) as mock_enqueue, self.captureOnCommitCallbacks(execute=True):
            first_response = self.client.post(
                f"/api/files/tasks-v2/{task.uuid}/retry-failed",
                format="json",
            )
            repeated_response = self.client.post(
                f"/api/files/tasks-v2/{task.uuid}/retry-failed",
                format="json",
            )

        self.assertEqual(first_response.json()["status"], 1)
        repeated_body = repeated_response.json()
        self.assertEqual(repeated_body["status"], 0)
        self.assertIn(
            "没有需要重试的失败节点",
            self._get_message_text(repeated_body),
        )
        mock_enqueue.assert_called_once()
        task.refresh_from_db()
        progress = DistributionNodeProgress.objects.get(task=task, node=failed_node)
        self.assertEqual(task.status, "pending")
        self.assertEqual(progress.status, "pending")

    def test_retry_failed_denied_without_permission(self):
        """无集群文件分发权限的用户返回 403"""
        no_perm_user = self.create_user("no-perm-user")
        no_perm_token = self._generate_token(no_perm_user)

        group = self.create_group("denied-group")
        node = self.create_node("denied-node")
        GroupAccessRepository.add_membership(node, group)

        task = self._create_task_with_progress(
            group=group,
            statuses=[(node, "failure")],
        )

        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {no_perm_token}")
        resp = self.client.post(f"/api/files/tasks-v2/{task.uuid}/retry-failed", format="json")

        self.assertEqual(resp.status_code, 403)

    def test_retry_failed_returns_error_for_nonexistent_task(self):
        """不存在的任务 UUID 返回错误"""
        self.auth_client()
        import uuid
        fake_uuid = str(uuid.uuid4())
        resp = self.client.post(f"/api/files/tasks-v2/{fake_uuid}/retry-failed", format="json")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body.get("status"), 0)

    def test_retry_failed_also_resets_rolled_back_nodes(self):
        """已回滚节点也应当被重试"""
        self.auth_client()
        group = self.create_group("rollback-group")
        rb_node = self.create_node("rollback-node")
        ok_node = self.create_node("rollback-ok-node")
        GroupAccessRepository.add_membership(rb_node, group)
        GroupAccessRepository.add_membership(ok_node, group)

        task = self._create_task_with_progress(
            group=group,
            statuses=[(rb_node, "rolled_back"), (ok_node, "success")],
        )

        with patch("src.apps.group.file_send.services.file_send_service_v2.TaskQueue.enqueue"), \
                self.captureOnCommitCallbacks(execute=True):
            resp = self.client.post(f"/api/files/tasks-v2/{task.uuid}/retry-failed", format="json")

        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["retried_count"], 1)

        rb_prog = DistributionNodeProgress.objects.get(task=task, node=rb_node)
        self.assertEqual(rb_prog.status, "pending")

    def _generate_token(self, user):
        from src.util.jwtUtils import generate_access_token
        return generate_access_token(user.id, user.userName)


class FileSendRetryFailedV1ApiTests(BaseTestCase):
    """POST /api/files/tasks/<uuid>/retry-failed 端点测试。"""

    def _create_v1_task_with_progress(self, *, status="Failure"):
        group = self.create_group("retry-v1-group")
        node = self.create_node("retry-v1-node")
        GroupAccessRepository.add_membership(node, group)
        task = File_DistributionTask.objects.create(
            group=group,
            receive_directory="/tmp/retry-v1",
            creator=self.admin_user,
        )
        file_row = FileDistribution_FileList.objects.create(
            file_hash="a" * 64,
            uploader=self.admin_user,
        )
        file_name = FileDistribution_FileList.FileName.objects.create(
            task=task,
            name="retry.txt",
        )
        file_row.file_name.add(file_name)
        task.files.add(file_row)
        progress = File_DistributionTask.Progress.objects.create(node=node, status=status)
        progress.failure_files.add(file_row)
        task.progress.add(progress)
        return task, node, progress

    def test_v1_retry_failed_resets_failed_progress_and_dispatches_only_failed_node(self):
        self.auth_client()
        task, node, progress = self._create_v1_task_with_progress()

        with patch("src.apps.group.file_send.views.default_node_command_bus.send_channel_message_sync") as mock_send, \
                patch("src.apps.group.file_send.views.transaction.on_commit", side_effect=_immediate_on_commit):
            resp = self.client.post(f"/api/files/tasks/{task.uuid}/retry-failed", format="json")

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], 1)
        self.assertEqual(body["data"], {"task_uuid": str(task.uuid), "retried_count": 1})

        progress.refresh_from_db()
        self.assertEqual(progress.status, "Activity")
        self.assertEqual(progress.failure_files.count(), 0)

        mock_send.assert_called_once()
        message = mock_send.call_args.args[0]
        self.assertEqual(message.node_uuid, str(node.uuid))
        self.assertEqual(message.event_type, "download_files")
        self.assertEqual(message.payload["task"], str(task.uuid))
        self.assertEqual(message.payload["save_path"], "/tmp/retry-v1")
        self.assertEqual(message.payload["files"], [{"hash": "a" * 64, "file_name": "retry.txt"}])

    def test_v1_retry_failed_rejects_v2_task_uuid_on_v1_route(self):
        self.auth_client()
        group = self.create_group("retry-v1-route-guard")
        bundle = FileBundle.objects.create(name="v2-route-guard", creator=self.admin_user)
        task = DistributionTaskV2.objects.create(
            group=group,
            bundle=bundle,
            receive_directory="/tmp",
            status="partial",
            creator=self.admin_user,
        )

        resp = self.client.post(f"/api/files/tasks/{task.uuid}/retry-failed", format="json")

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], 0)
        self.assertIn("不存在", self._get_message_text(body))
