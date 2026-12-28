"""V2 集群文件分发派发链路的签名 RPC 与方法策略测试。"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.apps.group.file_send.models import (
    DistributionNodeProgress,
    DistributionTaskV2,
    FileBundle,
)
from src.apps.group.file_send.services.bundle_manifest import PreparedBundleManifest
from src.apps.group.file_send.services.file_send_service_v2 import (
    FILE_DEPLOY_BUNDLE,
    FileSendServiceV2,
)
from src.apps.node_manager.models import Node_BaseInfo
from src.gen.tenon_proto.method_policy import METHOD_POLICIES
from src.tests.base import BaseTestCase


@pytest.mark.security
class FileSendV2DispatchSecurityTests(BaseTestCase):
    """V2 文件分发派发的内部 RPC 与策略绑定验证。"""

    def test_dispatch_uses_signed_deploy_bundle_grpc_rpc(self):
        """V2 分发必须走签名保护的 FileService.DeployBundle 内部 gRPC RPC。"""
        group = self.create_group("secure-file-dispatch-group")
        node = self.create_node("secure-file-dispatch-node")
        node.capabilities = [FILE_DEPLOY_BUNDLE]
        node.save(update_fields=["capabilities"])
        Node_BaseInfo.objects.create(node=node, online=True)
        bundle = FileBundle.objects.create(
            name="secure-file-dispatch-bundle",
            creator=self.admin_user,
        )
        task = DistributionTaskV2.objects.create(
            group=group,
            bundle=bundle,
            receive_directory="/tmp/deploy/secure-file-dispatch",
            creator=self.admin_user,
        )
        DistributionNodeProgress.objects.create(task=task, node=node)

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
            return_value=PreparedBundleManifest(
                manifest_url="https://objects.example.test/security-manifest.json",
                manifest_hash="c" * 64,
                object_name="file-distribution/v2/manifests/security.json",
            ),
        ), patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_file_rpc.deploy_bundle",
            return_value=SimpleNamespace(ok=True, message=""),
        ) as dispatch:
            FileSendServiceV2.dispatch_task(
                str(task.uuid),
                task.dispatch_generation,
            )

        dispatch.assert_called_once()
        self.assertEqual(dispatch.call_args.args[0], str(node.uuid))
        kwargs = dispatch.call_args.kwargs
        self.assertEqual(kwargs["task_uuid"], str(task.uuid))
        self.assertEqual(kwargs["bundle_type"], bundle.bundle_type)
        self.assertTrue(kwargs["manifest_url"].startswith("https://"))
        self.assertEqual(kwargs["manifest_hash"], "c" * 64)
        self.assertEqual(kwargs["target_dir"], "/tmp/deploy/secure-file-dispatch")
        self.assertIs(METHOD_POLICIES["/tenon.node.v1.FileService/DeployBundle"].critical, True)
