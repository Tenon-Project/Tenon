"""FileService.DeployBundle Protobuf 契约字段测试。"""
from __future__ import annotations

from src.gen.tenon_proto.method_policy import METHOD_POLICIES
from src.gen.tenon_proto.tenon.node.v1 import files_pb2


def test_deploy_bundle_proto_fields_match_service_contract():
    """验证部署包请求的契约字段齐备，且该方法要求关键级签名。"""
    fields = set(files_pb2.DeployBundleRequest.DESCRIPTOR.fields_by_name)
    expected = {
        "task_uuid",
        "bundle_type",
        "manifest_url",
        "manifest_hash",
        "target_dir",
        "backup",
        "rollback_on_fail",
    }
    assert expected.issubset(fields)
    assert METHOD_POLICIES["/tenon.node.v1.FileService/DeployBundle"].critical is True
