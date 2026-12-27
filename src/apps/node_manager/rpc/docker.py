"""Docker 全域 RPC 客户端（基于 ``@DOCKER_OPS.register`` 冻结注册表 O(1) 分派）。"""
from __future__ import annotations

import base64
import uuid as _uuid
from collections.abc import Mapping
from typing import Any

from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.node_manager.rpc.docker_containers import register_container_and_compose_ops
from src.apps.node_manager.rpc.registry import (
    DomainRpcBase,
    OperationRegistry,
    int_or_zero,
    json_fallback_from_obj,
    json_fallback_to_obj,
    key_values_from_dict,
    msg_to_dict,
    registry_auth_from_dict,
)
from src.gen.tenon_proto.tenon.common.v1 import common_pb2
from src.gen.tenon_proto.tenon.node.v1 import docker_pb2

SVC = "/tenon.node.v1.DockerService"
_DOCKER_REGISTRY = OperationRegistry("node_docker")


def _docker_result_dict(resp: docker_pb2.DockerResultResponse, *, resource: str, operation: str) -> dict[str, Any]:
    """将 Docker 通用结果响应转换为操作结果字典。

    Args:
        resp: 节点返回的通用结果响应。
        resource: 资源名（关键字参数，响应缺省时回填）。
        operation: 操作名（关键字参数，响应缺省时回填）。

    Returns:
        含 request_id、resource、operation、ok、data 及可选错误字段的结果字典。
    """
    out: dict[str, Any] = {
        "request_id": resp.request_id,
        "resource": resp.resource or resource,
        "operation": resp.operation or operation,
        "ok": bool(resp.ok),
        "data": json_fallback_to_obj(resp.data, default={}),
    }
    if resp.error:
        out["error"] = resp.error
    if resp.error_code:
        out["error_code"] = resp.error_code
    if resp.message:
        out["message"] = resp.message
    return out


def _invoke_docker_unary(
    rpc: DomainRpcBase,
    node_uuid: str,
    resource: str,
    operation: str,
    method_name: str,
    req_msg: Any,
    *,
    actor_user_id: Any,
    timeout_ms: int | None,
) -> dict[str, Any]:
    """经一元同步 RPC 调用节点 Docker 服务并把响应转为结果字典。

    Args:
        rpc: 域 RPC 客户端。
        node_uuid: 目标节点 UUID。
        resource: 资源名。
        operation: 操作名。
        method_name: gRPC 方法名。
        req_msg: 请求消息对象。
        actor_user_id: acting 用户 ID（关键字参数）。
        timeout_ms: 超时毫秒数（关键字参数）。

    Returns:
        Docker 操作结果字典。
    """
    resp: docker_pb2.DockerResultResponse = rpc._unary_sync(
        node_uuid, f"{SVC}/{method_name}", req_msg,
        docker_pb2.DockerResultResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return _docker_result_dict(resp, resource=resource, operation=operation)


def _fb(data: dict[str, Any], key: str) -> common_pb2.JsonFallback:
    """把请求字典中指定键的值转换为 JsonFallback；缺失或 None 时返回空对象。

    Args:
        data: 操作参数字典。
        key: 待转换的键名。

    Returns:
        JsonFallback 消息对象。
    """
    return json_fallback_from_obj(data.get(key)) if data.get(key) is not None else common_pb2.JsonFallback()


def _image_id(data: dict[str, Any]) -> str:
    """从请求数据中按 image、image_id、id 顺序提取镜像标识。

    Args:
        data: 操作参数字典。

    Returns:
        镜像标识字符串；均缺失时返回空字符串。
    """
    return str(data.get("image") or data.get("image_id") or data.get("id") or "")


# ---- 声明式注册 List / Stream / System / Image / Config / Registry / Workspace / Builder ----

@_DOCKER_REGISTRY.register(("image", "list"), permission="node.docker.view", write=False)
def _image_list(rpc, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    """列出节点上的 Docker 镜像。"""
    req = docker_pb2.DockerImageListRequest(request_id=request_id, all=bool(data.get("all", False)))
    resp: docker_pb2.DockerImageListResponse = rpc._unary_sync(
        node_uuid, f"{SVC}/ImageList", req, docker_pb2.DockerImageListResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return {"request_id": resp.request_id or request_id, "resource": "image", "operation": "list", "ok": bool(resp.ok), "error": resp.error, "data": {"images": [msg_to_dict(i) for i in resp.images]}}


@_DOCKER_REGISTRY.register(("container", "list"), permission="node.docker.view", write=False)
def _container_list(rpc, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    """列出节点上的容器，并展开端口与网络字段。"""
    req = docker_pb2.DockerContainerListRequest(request_id=request_id, all=bool(data.get("all", False)), filters=_fb(data, "filters"))
    resp: docker_pb2.DockerContainerListResponse = rpc._unary_sync(
        node_uuid, f"{SVC}/ContainerList", req, docker_pb2.DockerContainerListResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    containers = []
    for item in resp.containers:
        d = msg_to_dict(item)
        d["ports"] = json_fallback_to_obj(item.ports, default=[])
        d["networks"] = json_fallback_to_obj(item.networks, default={})
        containers.append(d)
    return {"request_id": resp.request_id or request_id, "resource": "container", "operation": "list", "ok": bool(resp.ok), "error": resp.error, "data": {"containers": containers}}


@_DOCKER_REGISTRY.register(("network", "list"), permission="node.docker.view", write=False)
def _network_list(rpc, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    """列出节点上的 Docker 网络，并展开容器映射。"""
    req = docker_pb2.DockerNetworkListRequest(request_id=request_id, filters=_fb(data, "filters"))
    resp: docker_pb2.DockerNetworkListResponse = rpc._unary_sync(
        node_uuid, f"{SVC}/NetworkList", req, docker_pb2.DockerNetworkListResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    networks = []
    for item in resp.networks:
        d = msg_to_dict(item)
        d["containers"] = json_fallback_to_obj(item.containers, default={})
        networks.append(d)
    return {"request_id": resp.request_id or request_id, "resource": "network", "operation": "list", "ok": bool(resp.ok), "error": resp.error, "data": {"networks": networks}}


@_DOCKER_REGISTRY.register(("volume", "list"), permission="node.docker.view", write=False)
def _volume_list(rpc, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    """列出节点上的 Docker 卷。"""
    req = docker_pb2.DockerVolumeListRequest(request_id=request_id, filters=_fb(data, "filters"))
    resp: docker_pb2.DockerVolumeListResponse = rpc._unary_sync(
        node_uuid, f"{SVC}/VolumeList", req, docker_pb2.DockerVolumeListResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return {"request_id": resp.request_id or request_id, "resource": "volume", "operation": "list", "ok": bool(resp.ok), "error": resp.error, "data": {"volumes": [msg_to_dict(v) for v in resp.volumes]}}


@_DOCKER_REGISTRY.register(("system", "events"), permission="node.docker.view", write=False)
def _system_events(rpc, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    """拉取指定时间窗内的 Docker 系统事件流。"""
    req = docker_pb2.DockerStreamEventsRequest(
        request_id=request_id, since=int_or_zero(data.get("since")), until=int_or_zero(data.get("until")),
        window=int_or_zero(data.get("window") or 5), limit=int_or_zero(data.get("limit") or 100), filters=_fb(data, "filters"),
    )
    chunks = rpc._client.invoke_server_stream_sync(
        node_uuid, f"{SVC}/StreamEvents", req, response_cls=docker_pb2.DockerEventFrame,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    events = [
        {"time": ch.message.time, "type": ch.message.type, "action": ch.message.action, "raw_event": json_fallback_to_obj(ch.message.raw_event, default={})}
        for ch in chunks if isinstance(ch.message, docker_pb2.DockerEventFrame)
    ]
    return {"request_id": request_id, "resource": "system", "operation": "events", "ok": True, "data": {"events": events}}


@_DOCKER_REGISTRY.register(("container", "logs"), permission="node.docker.view", write=False)
def _container_logs(rpc, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    """拉取容器日志流，按流分拆 stdout/stderr 并支持增量偏移与 base64 编码返回。"""
    req = docker_pb2.DockerContainerLogsRequest(
        request_id=request_id,
        container=str(data.get("container") or data.get("container_id") or data.get("id") or ""),
        stdout=bool(data.get("stdout", True)),
        stderr=bool(data.get("stderr", True)),
        tail=int_or_zero(data.get("tail") if data.get("tail") is not None else 200),
        timestamps=bool(data.get("timestamps", False)),
        follow=False,
        stdout_offset=int_or_zero(data.get("stdout_offset")),
        stderr_offset=int_or_zero(data.get("stderr_offset")),
        stream=str(data.get("stream") or ""),
        since_offset=int_or_zero(data.get("since_offset")),
        encoding=str(data.get("encoding") or ""),
    )
    chunks = rpc._client.invoke_server_stream_sync(
        node_uuid, f"{SVC}/ContainerLogs", req, response_cls=docker_pb2.DockerContainerLogChunk,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    lines: list[str] = []
    stdout_bytes = bytearray()
    stderr_bytes = bytearray()
    stdout_text: list[str] = []
    stderr_text: list[str] = []
    stdout_more = stderr_more = False
    for ch in chunks:
        if isinstance(ch.message, docker_pb2.DockerContainerLogChunk):
            message = ch.message
            stream = str(message.stream or "stdout").strip().lower()
            raw = bytes(message.data) if message.data else b""
            text = message.text or raw.decode("utf-8", errors="replace")
            lines.append(text)
            if stream == "stderr":
                stderr_bytes.extend(raw)
                stderr_text.append(text)
            else:
                stdout_bytes.extend(raw)
                stdout_text.append(text)
            stdout_more = stdout_more or bool(message.stdout_has_more)
            stderr_more = stderr_more or bool(message.stderr_has_more)
    encoding = str(data.get("encoding") or "").strip().lower()
    dual_offsets = "stdout_offset" in data or "stderr_offset" in data
    if dual_offsets and encoding == "base64":
        return {
            "request_id": request_id,
            "resource": "container",
            "operation": "logs",
            "ok": True,
            "data": {
                "stdout_base64": base64.b64encode(bytes(stdout_bytes)).decode("ascii"),
                "stderr_base64": base64.b64encode(bytes(stderr_bytes)).decode("ascii"),
                "stdout_has_more": stdout_more,
                "stderr_has_more": stderr_more,
            },
        }
    if dual_offsets:
        return {
            "request_id": request_id,
            "resource": "container",
            "operation": "logs",
            "ok": True,
            "data": {
                "stdout": "".join(stdout_text),
                "stderr": "".join(stderr_text),
            },
        }
    return {
        "request_id": request_id,
        "resource": "container",
        "operation": "logs",
        "ok": True,
        "data": {
            "logs": "".join(lines),
            "stdout_has_more": stdout_more,
            "stderr_has_more": stderr_more,
        },
    }


for _res, _op, _method, _cls in (
    ("system", "df", "SystemDf", docker_pb2.DockerSystemDfRequest),
    ("system", "info", "SystemInfo", docker_pb2.DockerSystemInfoRequest),
    ("system", "version", "SystemVersion", docker_pb2.DockerSystemVersionRequest),
    ("config", "get", "ConfigGet", docker_pb2.DockerConfigGetRequest),
    ("config", "reload", "ConfigReload", docker_pb2.DockerConfigActionRequest),
    ("config", "restart_service", "ConfigRestartService", docker_pb2.DockerConfigActionRequest),
):
    _DOCKER_REGISTRY.register_spec(
        (_res, _op),
        lambda rpc, node_uuid, rid, d, *, actor_user_id, timeout_ms, r=_res, o=_op, m=_method, c=_cls: _invoke_docker_unary(
            rpc, node_uuid, r, o, m, c(request_id=rid), actor_user_id=actor_user_id, timeout_ms=timeout_ms
        ),
        permission="node.docker.view" if _op in ("df", "info", "version", "get") else "node.docker.manage",
        write=_op not in ("df", "info", "version", "get"),
    )


@_DOCKER_REGISTRY.register(("image", "inspect"), permission="node.docker.view", write=False)
def _img_inspect(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """查看单个镜像的详细信息。"""
    return _invoke_docker_unary(rpc, node_uuid, "image", "inspect", "ImageInspect", docker_pb2.DockerImageInspectRequest(request_id=rid, image=_image_id(d)), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("image", "history"), permission="node.docker.view", write=False)
def _img_history(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """查看镜像的层构建历史。"""
    return _invoke_docker_unary(rpc, node_uuid, "image", "history", "ImageHistory", docker_pb2.DockerImageHistoryRequest(request_id=rid, image=_image_id(d)), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("image", "pull"), permission="node.docker.manage", write=True)
def _img_pull(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """从仓库拉取镜像，支持仓库账户凭据。"""
    req = docker_pb2.DockerImagePullRequest(request_id=rid, repository=str(d.get("repository") or _image_id(d)), tag=str(d.get("tag") or "latest"), registry_auth=registry_auth_from_dict(d.get("registry_auth")), registry_account_id=int_or_zero(d.get("registry_account_id")))
    return _invoke_docker_unary(rpc, node_uuid, "image", "pull", "ImagePull", req, actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("image", "build"), permission="node.docker.manage", write=True)
def _img_build(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """在节点上构建镜像，支持临时构建上下文与仓库登录凭据。"""
    login_raw = d.get("registry_login")
    login_msg = docker_pb2.DockerRegistryLogin(server=str(login_raw.get("server") or ""), username=str(login_raw.get("username") or ""), password=str(login_raw.get("password") or "")) if isinstance(login_raw, Mapping) and login_raw else None
    req = docker_pb2.DockerImageBuildRequest(request_id=rid, context_url=str(d.get("context_url") or ""), dockerfile=str(d.get("dockerfile") or "Dockerfile"), image=str(d.get("image") or ""), repository=str(d.get("repository") or ""), tag=str(d.get("tag") or ""), timeout=int_or_zero(d.get("timeout")), ephemeral=bool(d.get("ephemeral", False)), push=bool(d.get("push", False)), registry_login=login_msg)
    return _invoke_docker_unary(rpc, node_uuid, "image", "build", "ImageBuild", req, actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("image", "remove"), permission="node.docker.manage", write=True)
def _img_remove(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """删除镜像，支持强制删除与跳过回收。"""
    return _invoke_docker_unary(rpc, node_uuid, "image", "remove", "ImageRemove", docker_pb2.DockerImageRemoveRequest(request_id=rid, image=_image_id(d), force=bool(d.get("force", False)), noprune=bool(d.get("noprune", False))), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("image", "tag"), permission="node.docker.manage", write=True)
def _img_tag(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """为镜像添加仓库标签。"""
    return _invoke_docker_unary(rpc, node_uuid, "image", "tag", "ImageTag", docker_pb2.DockerImageTagRequest(request_id=rid, image=_image_id(d), repository=str(d.get("repository") or ""), tag=str(d.get("tag") or ""), force=bool(d.get("force", False))), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("image", "prune"), permission="node.docker.manage", write=True)
def _img_prune(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """清理未被使用的镜像。"""
    return _invoke_docker_unary(rpc, node_uuid, "image", "prune", "ImagePrune", docker_pb2.DockerPruneRequest(request_id=rid, filters=_fb(d, "filters")), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("config", "update"), permission="node.docker.manage", write=True)
def _cfg_update(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """更新 Docker 守护进程配置。"""
    return _invoke_docker_unary(rpc, node_uuid, "config", "update", "ConfigUpdate", docker_pb2.DockerDaemonConfigRequest(request_id=rid, daemon_json=str(d.get("daemon_json") or ""), config=_fb(d, "config")), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("config", "validate"), permission="node.docker.view", write=False)
def _cfg_validate(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """校验 Docker 守护进程配置。"""
    return _invoke_docker_unary(rpc, node_uuid, "config", "validate", "ConfigValidate", docker_pb2.DockerDaemonConfigRequest(request_id=rid, daemon_json=str(d.get("daemon_json") or ""), config=_fb(d, "config")), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("registry", "sync"), permission="node.docker.manage", write=True)
def _registry_sync(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """同步仓库账户凭据到节点，非法账户条目会被丢弃。"""
    accounts = [a for item in (d.get("accounts") or []) if (a := registry_auth_from_dict(item)) is not None]
    return _invoke_docker_unary(rpc, node_uuid, "registry", "sync", "RegistrySync", docker_pb2.DockerRegistrySyncRequest(request_id=rid, accounts=accounts), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("workspace", "collect"), permission="node.docker.manage", write=True)
def _ws_collect(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """按预签名 URL 清单收集工作区文件到节点。"""
    files = [
        docker_pb2.DockerWorkspaceCollectFileSpec(path=str(f.get("path") or ""), presigned_url=str(f.get("presigned_url") or ""), presigned_headers=key_values_from_dict(f.get("headers") or f.get("presigned_headers")), max_size_bytes=int_or_zero(f.get("max_size_bytes")), checksum_algo=str(f.get("checksum_algo") or "sha256"))
        for f in (d.get("files") or []) if isinstance(f, Mapping)
    ]
    return _invoke_docker_unary(rpc, node_uuid, "workspace", "collect", "WorkspaceCollect", docker_pb2.DockerWorkspaceCollectRequest(request_id=rid, workspace_id=str(d.get("workspace_id") or ""), directory=str(d.get("directory") or ""), files=files), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("workspace", "remove"), permission="node.docker.manage", write=True)
def _ws_remove(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """删除节点上的工作区。"""
    return _invoke_docker_unary(rpc, node_uuid, "workspace", "remove", "WorkspaceRemove", docker_pb2.DockerWorkspaceRemoveRequest(request_id=rid, workspace_id=str(d.get("workspace_id") or "")), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


@_DOCKER_REGISTRY.register(("builder", "prune"), permission="node.docker.manage", write=True)
def _builder_prune(rpc, node_uuid: str, rid: str, d: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None):
    """清理 BuildKit 构建缓存。"""
    return _invoke_docker_unary(rpc, node_uuid, "builder", "prune", "BuilderPrune", docker_pb2.DockerBuilderPruneRequest(request_id=rid, keep_storage_gb=int_or_zero(d.get("keep_storage_gb"))), actor_user_id=actor_user_id, timeout_ms=timeout_ms)


register_container_and_compose_ops(_DOCKER_REGISTRY, _invoke_docker_unary)
DOCKER_OPERATIONS = _DOCKER_REGISTRY.freeze()


class DockerRpcClient(DomainRpcBase):
    """强类型 Docker 管理 RPC 客户端（O(1) 冻结表分派）。"""

    SVC = SVC

    def dispatch_action(
        self,
        node_uuid: str,
        resource: str,
        operation: str,
        payload: Mapping[str, Any] | None = None,
        *,
        actor_user_id: int | str | None = None,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        """按资源与操作名在冻结注册表中分派 Docker RPC 调用。

        Args:
            node_uuid: 目标节点 UUID。
            resource: 资源名（如 image、container）。
            operation: 操作名（如 list、pull）。
            payload: 操作参数载荷。
            actor_user_id: acting 用户 ID。
            timeout_ms: 超时毫秒数。

        Returns:
            Docker 操作结果字典。

        Raises:
            GatewayRpcError: 资源与操作组合未在冻结注册表中注册。
        """
        res_name = str(resource or "").strip().lower()
        op_name = str(operation or "").strip().lower().replace("-", "_")
        spec = DOCKER_OPERATIONS.get((res_name, op_name))
        if spec is None:
            raise GatewayRpcError("DOCKER_ACTION_UNSUPPORTED", f"不支持的 Docker RPC 操作: {res_name}:{op_name}")
        data = dict(payload or {})
        request_id = str(data.get("request_id") or _uuid.uuid4())
        return spec.handler(self, node_uuid, request_id, data, actor_user_id=actor_user_id, timeout_ms=timeout_ms)

    def registry_sync(self, node_uuid: str, accounts: list[dict[str, Any]], *, request_id: str = "") -> dict[str, Any]:
        """同步仓库账户凭据到节点。

        Args:
            node_uuid: 目标节点 UUID。
            accounts: 仓库账户凭据字典列表。
            request_id: 请求 ID，缺省时自动生成。

        Returns:
            Docker 操作结果字典。
        """
        return self.dispatch_action(node_uuid, "registry", "sync", {"request_id": request_id or str(_uuid.uuid4()), "accounts": accounts})

    def builder_prune(self, node_uuid: str, *, request_id: str = "", keep_storage_gb: int = 0) -> dict[str, Any]:
        """清理节点 BuildKit 构建缓存。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 请求 ID，缺省时自动生成。
            keep_storage_gb: 保留的缓存存储空间（GB）。

        Returns:
            Docker 操作结果字典。
        """
        return self.dispatch_action(node_uuid, "builder", "prune", {"request_id": request_id or str(_uuid.uuid4()), "keep_storage_gb": keep_storage_gb})

    def image_build(self, node_uuid: str, payload: Mapping[str, Any], *, actor_user_id: int | str | None = None, timeout_ms: int | None = None) -> dict[str, Any]:
        """在节点上构建镜像。

        Args:
            node_uuid: 目标节点 UUID。
            payload: 构建参数（上下文 URL、Dockerfile、镜像名等）。
            actor_user_id: acting 用户 ID。
            timeout_ms: 超时毫秒数。

        Returns:
            Docker 操作结果字典。
        """
        return self.dispatch_action(node_uuid, "image", "build", payload, actor_user_id=actor_user_id, timeout_ms=timeout_ms)


default_docker_rpc = DockerRpcClient()
