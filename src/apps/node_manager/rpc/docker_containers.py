"""Docker 容器、Compose、网络与卷操作声明式注册模块（与 ``docker.py`` 共享注册表）。"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from src.apps.node_manager.rpc.registry import (
    OperationRegistry,
    float_or_zero,
    int_or_zero,
    json_fallback_from_obj,
    str_list,
    str_map,
)
from src.gen.tenon_proto.tenon.common.v1 import common_pb2
from src.gen.tenon_proto.tenon.node.v1 import docker_pb2


def _container_id(data: dict[str, Any]) -> str:
    """从请求字典中按多个候选键提取容器标识。"""
    return str(data.get("container") or data.get("container_id") or data.get("id") or data.get("name") or "")


def _network_id(data: dict[str, Any]) -> str:
    """从请求字典中按多个候选键提取网络标识。"""
    return str(data.get("network") or data.get("network_id") or data.get("id") or data.get("name") or "")


def _volume_id(data: dict[str, Any]) -> str:
    """从请求字典中按多个候选键提取卷标识。"""
    return str(data.get("volume") or data.get("volume_name") or data.get("name") or data.get("id") or "")


def _project_name(data: dict[str, Any]) -> str:
    """从请求字典中按多个候选键提取 Compose 项目名。"""
    return str(data.get("project") or data.get("project_name") or data.get("name") or "")


def _fb(data: dict[str, Any], key: str) -> common_pb2.JsonFallback:
    """把字典中指定键的值转为 JsonFallback；缺失时返回空消息。"""
    return json_fallback_from_obj(data.get(key)) if data.get(key) is not None else common_pb2.JsonFallback()


def register_container_and_compose_ops(registry: OperationRegistry, invoke_unary) -> None:
    """将容器、网络、卷、Compose 及 Config/Builder/Workspace 操作注册到冻结表。"""

    def _reg_unary(
        key: tuple[str, str],
        method: str,
        builder,
        *,
        permission: str = "node.docker.manage",
        write: bool = True,
    ) -> None:
        """注册一个一元 Docker 操作：构造请求并经 invoke_unary 派发到节点。"""

        def _handler(rpc, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
            """实际注册的处理函数：由 builder 构造请求后转发调用。"""
            return invoke_unary(
                rpc, node_uuid, key[0], key[1], method,
                builder(request_id, data),
                actor_user_id=actor_user_id, timeout_ms=timeout_ms,
            )

        registry.register_spec(key, _handler, permission=permission, write=write)

    # ---- Container ----
    _reg_unary(("container", "inspect"), "ContainerInspect", lambda rid, d: docker_pb2.DockerContainerIdRequest(request_id=rid, container=_container_id(d)), permission="node.docker.view", write=False)
    _reg_unary(("container", "start"), "ContainerStart", lambda rid, d: docker_pb2.DockerContainerIdRequest(request_id=rid, container=_container_id(d)))
    _reg_unary(("container", "pause"), "ContainerPause", lambda rid, d: docker_pb2.DockerContainerIdRequest(request_id=rid, container=_container_id(d)))
    _reg_unary(("container", "unpause"), "ContainerUnpause", lambda rid, d: docker_pb2.DockerContainerIdRequest(request_id=rid, container=_container_id(d)))
    _reg_unary(("container", "stop"), "ContainerStop", lambda rid, d: docker_pb2.DockerContainerTimeoutRequest(request_id=rid, container=_container_id(d), timeout=int_or_zero(d.get("timeout"))))
    _reg_unary(("container", "restart"), "ContainerRestart", lambda rid, d: docker_pb2.DockerContainerTimeoutRequest(request_id=rid, container=_container_id(d), timeout=int_or_zero(d.get("timeout"))))
    _reg_unary(("container", "kill"), "ContainerKill", lambda rid, d: docker_pb2.DockerContainerKillRequest(request_id=rid, container=_container_id(d), signal=str(d.get("signal") or "SIGKILL")))
    _reg_unary(("container", "remove"), "ContainerRemove", lambda rid, d: docker_pb2.DockerContainerRemoveRequest(request_id=rid, container=_container_id(d), force=bool(d.get("force", False)), volumes=bool(d.get("volumes", False))))
    _reg_unary(("container", "rename"), "ContainerRename", lambda rid, d: docker_pb2.DockerContainerRenameRequest(request_id=rid, container=_container_id(d), new_name=str(d.get("new_name") or d.get("name") or "")))
    _reg_unary(("container", "update"), "ContainerUpdate", lambda rid, d: docker_pb2.DockerContainerUpdateRequest(request_id=rid, container=_container_id(d), update=json_fallback_from_obj(d.get("update") if "update" in d else d)))
    _reg_unary(
        ("container", "stats"),
        "ContainerStats",
        lambda rid, d: docker_pb2.DockerContainerStatsRequest(
            request_id=rid,
            container=_container_id(d),
            batch=bool(d.get("batch", False)),
            all=bool(d.get("all", False)),
            running_only=bool(d.get("running_only", False)),
            limit=int_or_zero(d.get("limit")),
            filters=_fb(d, "filters"),
        ),
        permission="node.docker.view",
        write=False,
    )

    @registry.register(("container", "create"), permission="node.docker.manage", write=True)
    def _container_create(rpc, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
        """把创建容器请求映射为 DockerContainerCreateRequest 并派发。"""
        from src.apps.node_manager.rpc.registry import registry_auth_from_dict

        cmd_val = data.get("command")
        mounts = [
            docker_pb2.DockerMountSpec(
                type=str(m.get("type") or "bind"),
                source=str(m.get("source") or ""),
                target=str(m.get("target") or ""),
                mode=str(m.get("mode") or ""),
            )
            for m in (data.get("mounts") or []) if isinstance(m, Mapping)
        ]
        mw_raw = data.get("managed_workspace")
        mw_msg = (
            docker_pb2.ManagedWorkspaceSpec(
                workspace_id=str(mw_raw.get("workspace_id") or ""),
                writable_directories=str_list(mw_raw.get("writable_directories")),
            )
            if isinstance(mw_raw, Mapping) and mw_raw else None
        )
        known = {
            "request_id", "resource", "operation", "wait", "image", "name",
            "command", "command_str", "hostname", "user", "detach",
            "environment", "ports", "volumes", "mounts", "network",
            "working_dir", "entrypoint", "labels", "restart_policy",
            "mem_limit", "cpu_shares", "cpu_limit", "nano_cpus", "gpus",
            "privileged", "tty", "stdin_open", "auto_remove", "cap_drop",
            "security_opt", "read_only", "pids_limit", "pull_missing",
            "registry_auth", "registry_account_id", "managed_workspace",
        }
        extra = {k: v for k, v in data.items() if k not in known}
        req = docker_pb2.DockerContainerCreateRequest(
            request_id=request_id,
            image=str(data.get("image") or ""),
            name=str(data.get("name") or ""),
            command=str_list(cmd_val) if isinstance(cmd_val, (list, tuple)) else [],
            command_str=str(cmd_val) if isinstance(cmd_val, str) else str(data.get("command_str") or ""),
            hostname=str(data.get("hostname") or ""),
            user=str(data.get("user") or ""),
            detach=bool(data.get("detach", True)),
            environment=str_map(data.get("environment") or data.get("env")),
            ports=_fb(data, "ports"),
            volumes=_fb(data, "volumes"),
            mounts=mounts,
            network=str(data.get("network") or ""),
            working_dir=str(data.get("working_dir") or ""),
            entrypoint=str_list(data.get("entrypoint")),
            labels=str_map(data.get("labels")),
            restart_policy=_fb(data, "restart_policy"),
            mem_limit=str(data.get("mem_limit") or ""),
            cpu_shares=int_or_zero(data.get("cpu_shares")),
            cpu_limit=float_or_zero(data.get("cpu_limit")),
            nano_cpus=int_or_zero(data.get("nano_cpus")),
            gpus=str(data.get("gpus") or ""),
            privileged=bool(data.get("privileged", False)),
            tty=bool(data.get("tty", False)),
            stdin_open=bool(data.get("stdin_open", False)),
            auto_remove=bool(data.get("auto_remove", False)),
            cap_drop=str_list(data.get("cap_drop")),
            security_opt=str_list(data.get("security_opt")),
            read_only=bool(data.get("read_only", False)),
            pids_limit=int_or_zero(data.get("pids_limit")),
            pull_missing=bool(data.get("pull_missing", False)),
            registry_auth=registry_auth_from_dict(data.get("registry_auth")),
            registry_account_id=int_or_zero(data.get("registry_account_id")),
            managed_workspace=mw_msg,
            options=json_fallback_from_obj(extra) if extra else common_pb2.JsonFallback(),
        )
        return invoke_unary(rpc, node_uuid, "container", "create", "ContainerCreate", req, actor_user_id=actor_user_id, timeout_ms=timeout_ms)

    @registry.register(("container", "exec"), permission="node.docker.manage", write=True)
    def _container_exec(rpc, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
        """把容器内执行命令请求映射为 DockerContainerExecRequest 并派发。"""
        cmd_val = data.get("command")
        req = docker_pb2.DockerContainerExecRequest(
            request_id=request_id,
            container=_container_id(data),
            command=str_list(cmd_val) if isinstance(cmd_val, (list, tuple)) else [],
            command_str=str(cmd_val) if isinstance(cmd_val, str) else str(data.get("command_str") or ""),
            tty=bool(data.get("tty", False)),
            privileged=bool(data.get("privileged", False)),
            user=str(data.get("user") or ""),
            workdir=str(data.get("workdir") or ""),
            environment=str_map(data.get("environment") or data.get("env")),
        )
        return invoke_unary(rpc, node_uuid, "container", "exec", "ContainerExec", req, actor_user_id=actor_user_id, timeout_ms=timeout_ms)

    # ---- Network & Volume ----
    _reg_unary(("network", "inspect"), "NetworkInspect", lambda rid, d: docker_pb2.DockerNetworkIdRequest(request_id=rid, network=_network_id(d)), permission="node.docker.view", write=False)
    _reg_unary(("network", "create"), "NetworkCreate", lambda rid, d: docker_pb2.DockerNetworkCreateRequest(request_id=rid, name=str(d.get("name") or _network_id(d)), options=json_fallback_from_obj(d.get("options") if "options" in d else d)))
    _reg_unary(("network", "remove"), "NetworkRemove", lambda rid, d: docker_pb2.DockerNetworkIdRequest(request_id=rid, network=_network_id(d)))
    _reg_unary(("network", "connect"), "NetworkConnect", lambda rid, d: docker_pb2.DockerNetworkConnectRequest(request_id=rid, network=_network_id(d), container=_container_id(d), options=_fb(d, "options")))
    _reg_unary(("network", "disconnect"), "NetworkDisconnect", lambda rid, d: docker_pb2.DockerNetworkDisconnectRequest(request_id=rid, network=_network_id(d), container=_container_id(d), force=bool(d.get("force", False))))
    _reg_unary(("network", "prune"), "NetworkPrune", lambda rid, d: docker_pb2.DockerPruneRequest(request_id=rid, filters=_fb(d, "filters")))

    _reg_unary(("volume", "inspect"), "VolumeInspect", lambda rid, d: docker_pb2.DockerVolumeIdRequest(request_id=rid, volume=_volume_id(d)), permission="node.docker.view", write=False)
    _reg_unary(("volume", "create"), "VolumeCreate", lambda rid, d: docker_pb2.DockerVolumeCreateRequest(request_id=rid, name=str(d.get("name") or _volume_id(d)), driver=str(d.get("driver") or "local"), driver_opts=str_map(d.get("driver_opts")), labels=str_map(d.get("labels"))))
    _reg_unary(("volume", "remove"), "VolumeRemove", lambda rid, d: docker_pb2.DockerVolumeRemoveRequest(request_id=rid, volume=_volume_id(d), force=bool(d.get("force", False))))
    _reg_unary(("volume", "prune"), "VolumePrune", lambda rid, d: docker_pb2.DockerPruneRequest(request_id=rid, filters=_fb(d, "filters")))

    # ---- Compose ----
    _reg_unary(("compose", "list"), "ComposeList", lambda rid, d: docker_pb2.DockerComposeListRequest(request_id=rid), permission="node.docker.view", write=False)
    _reg_unary(("compose", "ps"), "ComposePs", lambda rid, d: docker_pb2.DockerComposeProjectRequest(request_id=rid, project=_project_name(d)), permission="node.docker.view", write=False)
    _reg_unary(("compose", "config"), "ComposeConfig", lambda rid, d: docker_pb2.DockerComposeProjectRequest(request_id=rid, project=_project_name(d)), permission="node.docker.view", write=False)
    _reg_unary(("compose", "logs"), "ComposeLogs", lambda rid, d: docker_pb2.DockerComposeLogsRequest(request_id=rid, project=_project_name(d), tail=int_or_zero(d.get("tail") or 200), service=str(d.get("service") or "")), permission="node.docker.view", write=False)
    _reg_unary(("compose", "save"), "ComposeSave", lambda rid, d: docker_pb2.DockerComposeSaveRequest(request_id=rid, project=_project_name(d), content=str(d.get("content") or "")))
    _reg_unary(("compose", "up"), "ComposeUp", lambda rid, d: docker_pb2.DockerComposeUpRequest(request_id=rid, project=_project_name(d), build=bool(d.get("build", False))))
    _reg_unary(("compose", "down"), "ComposeDown", lambda rid, d: docker_pb2.DockerComposeDownRequest(request_id=rid, project=_project_name(d), volumes=bool(d.get("volumes", False))))
    _reg_unary(("compose", "delete"), "ComposeDelete", lambda rid, d: docker_pb2.DockerComposeDeleteRequest(request_id=rid, project=_project_name(d), down=bool(d.get("down", True))))
    for op_name, method_name in (("start", "ComposeStart"), ("stop", "ComposeStop"), ("restart", "ComposeRestart"), ("pull", "ComposePull"), ("build", "ComposeBuild"), ("rm", "ComposeRm")):
        _reg_unary(
            ("compose", op_name),
            method_name,
            lambda rid, d: docker_pb2.DockerComposeServiceOpRequest(request_id=rid, project=_project_name(d), service=str(d.get("service") or "")),
        )
