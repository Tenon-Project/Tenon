import pytest

from src.apps.group.file_send.serializers import DistributionTaskV2CreateSerializer


SHA256 = "a" * 64


def _payload(**overrides):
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
    serializer = DistributionTaskV2CreateSerializer(data=_payload(**overrides))
    assert serializer.is_valid(), serializer.errors
    return serializer.validated_data


def test_v2_create_defaults_to_node_supported_deploy_directory():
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
    serializer = DistributionTaskV2CreateSerializer(data=_payload(strategy=strategy))

    assert not serializer.is_valid()
    assert "strategy" in serializer.errors


def test_v2_create_rejects_unknown_top_level_and_file_fields():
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
    serializer = DistributionTaskV2CreateSerializer(
        data=_payload(bundle_uuid="00000000-0000-0000-0000-000000000001")
    )

    assert not serializer.is_valid()
    assert "non_field_errors" in serializer.errors
