"""宿主运维端口的制品分发、Docker 派发与节点下载授权测试。"""

from types import SimpleNamespace

import pytest

from src.apps.plugin.core.port_adapters import HostOpsPortAdapter


def test_distribute_artifact_rejects_namespace_mismatch():
    """验证制品对象键不属于声明插件的命名空间时被拒绝。"""
    adapter = HostOpsPortAdapter("agent-ops-module")

    with pytest.raises(PermissionError, match="不属于声明的插件命名空间"):
        adapter.distribute_artifact(
            {"user_id": 1, "is_superuser": True},
            {
                "artifact_id": "artifact-1",
                "source_plugin_id": "agent-core",
                "object_key": "plugin/other/workspace/file.bin",
                "file_name": "file.bin",
                "size_bytes": 3,
                "sha256": "a" * 64,
            },
            "/tmp/file.bin",
            node_uuid="node-1",
        )


def test_distribute_artifact_publishes_and_dispatches_single_node(monkeypatch):
    """验证单节点分发会复制对象到插件命名空间并派发单节点文件动作。"""
    adapter = HostOpsPortAdapter("agent-ops-module")
    source_key = "plugin/agent-core/workspace/1/artifact/file.bin"
    digest = "a" * 64
    existing = {source_key}
    copied = []

    import src.util.s3Utils as s3_utils

    monkeypatch.setattr(s3_utils, "file_exists_in_s3", lambda key: key in existing)
    monkeypatch.setattr(s3_utils, "calculate_s3_object_sha256", lambda key: digest)

    def copy_object(source, target):
        """记录复制调用并把目标键标记为已存在。"""
        copied.append((source, target))
        existing.add(target)
        return True

    monkeypatch.setattr(s3_utils, "copy_s3_object", copy_object)
    monkeypatch.setattr(
        s3_utils,
        "get_s3_object_info",
        lambda key: SimpleNamespace(size=3) if key in existing else None,
    )
    monkeypatch.setattr(s3_utils, "get_presigned_url", lambda key, expires=3600: f"https://s3/{key}")

    calls = []

    def dispatch(actor_context, node_uuid, operation, payload):
        """记录节点动作派发并返回固定的派发结果。"""
        calls.append((node_uuid, operation, payload))
        return {"request_id": "request-1", "status": "dispatched"}

    monkeypatch.setattr(adapter, "dispatch_node_file_action", dispatch)

    result = adapter.distribute_artifact(
        {"user_id": 1, "is_superuser": True},
        {
            "artifact_id": "artifact-1",
            "source_plugin_id": "agent-core",
            "object_key": source_key,
            "file_name": "file.bin",
            "size_bytes": 3,
            "sha256": digest,
        },
        "/tmp/renamed.bin",
        node_uuid="node-1",
    )

    assert result["request_id"] == "request-1"
    assert result["sha256"] == digest
    assert copied[0][0] == source_key
    assert copied[1][1] == digest
    assert calls[0][1] == "upload"
    assert calls[0][2]["file_name"] == "renamed.bin"
    assert calls[0][2]["target_dir"] == "/tmp"
    assert calls[0][2]["hash"] == digest
    assert "plugin/agent-ops-module/artifacts/artifact-1/renamed.bin" in calls[0][2]["download_url"]


def test_distribute_artifact_creates_group_file_distribution(monkeypatch):
    """验证按节点组分发时创建集群文件分发任务并透传目标目录。"""
    adapter = HostOpsPortAdapter("agent-dev-module")
    source_key = "plugin/agent-dev-module/dev-artifacts/2/x/app.tar.gz"
    digest = "b" * 64
    existing = {source_key}

    import src.util.s3Utils as s3_utils

    monkeypatch.setattr(s3_utils, "file_exists_in_s3", lambda key: key in existing)
    monkeypatch.setattr(s3_utils, "calculate_s3_object_sha256", lambda key: digest)

    def copy_object(source, target):
        """把目标键标记为已存在以模拟复制成功。"""
        existing.add(target)
        return True

    monkeypatch.setattr(s3_utils, "copy_s3_object", copy_object)
    monkeypatch.setattr(
        s3_utils,
        "get_s3_object_info",
        lambda key: SimpleNamespace(size=12) if key in existing else None,
    )
    group_calls = []

    def create_group(actor_context, **kwargs):
        """记录集群文件分发创建调用并返回固定任务结果。"""
        group_calls.append((actor_context, kwargs))
        return {"task_uuid": "task-1", "status": "queued", **kwargs}

    monkeypatch.setattr(adapter, "_create_group_file_distribution", create_group)

    result = adapter.distribute_artifact(
        {"user_id": 2, "is_superuser": False},
        {
            "artifact_id": "upload-1",
            "source_plugin_id": "agent-dev-module",
            "object_key": source_key,
            "file_name": "app.tar.gz",
            "size_bytes": 12,
            "sha256": digest,
        },
        "/opt/app/app.tar.gz",
        group_id=10,
    )

    assert result["task_uuid"] == "task-1"
    assert result["sha256"] == digest
    assert group_calls[0][1] == {
        "group_id": 10,
        "file_name": "app.tar.gz",
        "file_hash": digest,
        "receive_directory": "/opt/app",
    }


def test_dispatch_docker_action_sends_node_command(monkeypatch):
    """验证 Docker 动作派发把操作者身份透传到节点 RPC。"""
    from django.test import override_settings

    adapter = HostOpsPortAdapter("agent-ops-module")
    calls = []
    monkeypatch.setattr(
        "src.apps.plugin.core.port_adapters.default_docker_rpc.dispatch_action",
        lambda node_uuid, resource, operation, payload, **kwargs: calls.append((node_uuid, resource, operation, payload, kwargs)) or {"ok": True},
    )
    monkeypatch.setattr("src.apps.plugin.core.port_adapters.uuid.uuid4", lambda: "docker-request-1")

    with override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}):
        result = adapter.dispatch_docker_action(
            {"user_id": 7, "is_superuser": True},
            "node-1",
            "container",
            "restart",
            {"container": "redis"},
        )

    assert result["request_id"] == "docker-request-1"
    assert result["resource"] == "container"
    assert result["operation"] == "restart"
    assert result["status"] == "completed"
    assert calls[0][0] == "node-1"
    assert calls[0][1] == "container"
    assert calls[0][2] == "restart"
    assert calls[0][3]["container"] == "redis"
    assert calls[0][4]["actor_user_id"] == 7


@pytest.mark.parametrize("path", ["relative/file.bin", "/tmp/../secret", "/tmp/"])
def test_distribute_artifact_rejects_unsafe_remote_path(path):
    """验证远端文件路径校验拒绝相对路径、路径穿越与目录形态。"""
    with pytest.raises(ValueError):
        HostOpsPortAdapter._validate_remote_file_path(path)


@pytest.mark.django_db
def test_node_download_file_requires_node_scoped_authorization(monkeypatch):
    """验证节点下载文件需先获得节点级授权，且未命中对象时返回 404。"""
    from django.test import override_settings
    from src.apps.node_manager.api import file_manager
    from src.apps.node_manager.models import Node

    node_uuid = "00000000-0000-0000-0000-000000000001"
    Node.objects.create(
        uuid=node_uuid,
        name="artifact-download-node",
        token_hash="artifact-download-token-hash",
        token_salt="artifact-download-token-salt",
    )
    digest = "a" * 64
    request = SimpleNamespace(query_params={"file_name": "file.bin"})
    monkeypatch.setattr(file_manager, "is_node_request", lambda req: True)
    monkeypatch.setattr(file_manager, "get_node_uuid_from_request", lambda req: node_uuid)
    monkeypatch.setattr(
        file_manager,
        "file_exists_in_s3",
        lambda key: key == digest,
    )
    monkeypatch.setattr(file_manager, "get_presigned_url", lambda key, expires: f"https://s3/{key}")
    monkeypatch.setattr(
        file_manager,
        "api_fail",
        lambda **kwargs: {"error": kwargs},
    )
    monkeypatch.setattr(
        file_manager,
        "api_success",
        lambda data=None, **kwargs: {"data": data, **kwargs},
    )

    with override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}):
        denied = file_manager.node_download_file(request, node_uuid, digest)
        assert denied["error"]["code"] == "FILE_DOWNLOAD_NOT_AUTHORIZED"

        file_manager.authorize_node_file_download(node_uuid, digest)
        not_found = file_manager.node_download_file(request, node_uuid, digest)
        assert not_found["error"]["http_status"] == 404


@pytest.mark.django_db
def test_node_download_file_resolves_node_file_namespace(monkeypatch):
    """已授权且对象位于 node_files/ 命名空间时返回该对象的预签名 URL。"""
    from django.test import override_settings
    from src.apps.node_manager.api import file_manager
    from src.apps.node_manager.models import Node

    node_uuid = "00000000-0000-0000-0000-000000000002"
    Node.objects.create(
        uuid=node_uuid,
        name="artifact-download-node-2",
        token_hash="artifact-download-token-hash-2",
        token_salt="artifact-download-token-salt-2",
    )
    digest = "b" * 64
    request = SimpleNamespace(query_params={"file_name": "file.bin"})
    monkeypatch.setattr(file_manager, "is_node_request", lambda req: True)
    monkeypatch.setattr(file_manager, "get_node_uuid_from_request", lambda req: node_uuid)
    monkeypatch.setattr(
        file_manager,
        "file_exists_in_s3",
        lambda key: key == f"{file_manager.OBJECT_PREFIX}{digest}",
    )
    monkeypatch.setattr(file_manager, "get_presigned_url", lambda key, expires: f"https://s3/{key}")
    monkeypatch.setattr(
        file_manager,
        "api_success",
        lambda data=None, **kwargs: {"data": data, **kwargs},
    )

    with override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}):
        file_manager.authorize_node_file_download(node_uuid, digest)
        response = file_manager.node_download_file(request, node_uuid, digest)

    assert response["data"]["url"] == f"https://s3/{file_manager.OBJECT_PREFIX}{digest}"
    assert response["data"]["file_name"] == "file.bin"
