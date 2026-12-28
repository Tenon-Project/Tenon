"""V2 文件分发创建序列化器的入参校验测试。"""
import pytest

from src.apps.group.file_send.serializers import DistributionTaskV2CreateSerializer


SHA256 = "a" * 64


def _payload(**overrides):
    """构造一份合法的创建请求体，可用 overrides 覆盖指定字段。"""
    payload = {
        "group_id": 1,
        "files": [
            {
                "file_name": "release.txt",
                "rel_path": "releases/release.txt",
                "hash": SHA256,
                "size": 12,
                "mode": "0644",
            }
        ],
    }
    payload.update(overrides)
    return payload


def _validated(**overrides):
    """校验请求体并返回 validated_data；校验失败时直接断言报错。"""
    serializer = DistributionTaskV2CreateSerializer(data=_payload(**overrides))
    assert serializer.is_valid(), serializer.errors
    return serializer.validated_data


def test_v2_create_defaults_to_node_supported_deploy_directory():
    """未指定接收目录时回落到节点支持的默认目录。"""
    data = _validated()

    assert data["receive_directory"] == "/tmp/deploy"


@pytest.mark.parametrize(
    "target_dir",
    (
        "/opt",
        "/opt/releases/app",
        "/srv/app",
        "/home/deployer/app",
        "/tmp/deploy",
        "/tmp/deploy/jobs/1",
    ),
)
def test_v2_create_accepts_only_node_supported_deploy_roots(target_dir):
    """节点支持的部署根目录原样通过校验。"""
    data = _validated(receive_directory=target_dir)

    assert data["receive_directory"] == target_dir


@pytest.mark.parametrize(
    "target_dir",
    (
        "",
        "/",
        "/tmp",
        "/var/lib/app",
        "relative/path",
        "/opt/../etc",
        "/tmp/deployment",
        "/tmp/deploy\\escape",
        "/tmp/deploy\x00escape",
    ),
)
def test_v2_create_rejects_targets_node_would_reject(target_dir):
    """节点侧会拒绝的目录（穿越、越界、含空字节等）在序列化层即被拒。"""
    serializer = DistributionTaskV2CreateSerializer(
        data=_payload(receive_directory=target_dir)
    )

    assert not serializer.is_valid()
    assert "receive_directory" in serializer.errors


@pytest.mark.parametrize(
    "rel_path",
    (
        "/absolute.txt",
        "../escape.txt",
        "releases/../../escape.txt",
        "releases\\escape.txt",
        "releases/escape\x00.txt",
    ),
)
def test_v2_create_rejects_unsafe_manifest_relative_paths(rel_path):
    """不安全的清单相对路径（绝对路径、穿越、反斜杠、空字节）被拒绝。"""
    serializer = DistributionTaskV2CreateSerializer(
        data=_payload(
            files=[
                {
                    "file_name": "release.txt",
                    "rel_path": rel_path,
                    "hash": SHA256,
                }
            ]
        )
    )

    assert not serializer.is_valid()
    assert "files" in serializer.errors


def test_v2_create_rejects_unsupported_file_mode():
    """不在允许清单内的文件权限位被拒绝。"""
    serializer = DistributionTaskV2CreateSerializer(
        data=_payload(
            files=[
                {
                    "file_name": "release.txt",
                    "hash": SHA256,
                    "mode": "0777",
                }
            ]
        )
    )

    assert not serializer.is_valid()
    assert "files" in serializer.errors


@pytest.mark.parametrize(
    "strategy",
    (
        {"backup": "false"},
        {"rollback_on_fail": 1},
        {"unknown": True},
    ),
)
def test_v2_create_rejects_malformed_or_unknown_strategy(strategy):
    """strategy 中的类型错误、非法布尔与未知键均被拒绝。"""
    serializer = DistributionTaskV2CreateSerializer(data=_payload(strategy=strategy))

    assert not serializer.is_valid()
    assert "strategy" in serializer.errors


def test_v2_create_rejects_unknown_top_level_and_file_fields():
    """顶层与文件条目中的未知字段一律拒绝，不静默忽略。"""
    top_level = DistributionTaskV2CreateSerializer(
        data=_payload(unexpected="ignored-before")
    )
    nested = DistributionTaskV2CreateSerializer(
        data=_payload(
            files=[
                {
                    "file_name": "release.txt",
                    "hash": SHA256,
                    "unexpected": "ignored-before",
                }
            ]
        )
    )

    assert not top_level.is_valid()
    assert "unexpected" in top_level.errors
    assert not nested.is_valid()
    assert "files" in nested.errors


def test_v2_create_rejects_ambiguous_bundle_and_inline_files():
    """同时提供 bundle_uuid 与内联 files 时因语义歧义被拒绝。"""
    serializer = DistributionTaskV2CreateSerializer(
        data=_payload(bundle_uuid="00000000-0000-0000-0000-000000000001")
    )

    assert not serializer.is_valid()
    assert "non_field_errors" in serializer.errors
