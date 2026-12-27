"""节点 RPC 域客户端基础设施与声明式冻结操作注册表。"""
from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from google.protobuf import json_format
from google.protobuf.message import Message

from src.apps.core.realtime.gateway_client import (
    GatewayGrpcClient,
    GatewayRpcError,
    GatewayRpcResult,
    default_gateway_client,
)
from src.gen.tenon_proto.tenon.common.v1 import common_pb2


@dataclass(frozen=True)
class OperationSpec:
    """不可变节点 RPC 操作描述项。"""

    key: str | tuple[str, ...]
    handler: Callable[..., dict[str, Any]]
    permission: str = ""
    write: bool = False
    description: str = ""


class OperationRegistry:
    """模块本地装饰器注册器，导出只读 ``MappingProxyType`` 并拒绝重复注册。"""

    def __init__(self, name: str):
        """初始化注册表：记录名称并建立空的 spec 集合。"""
        self.name = str(name)
        self._specs: dict[Any, OperationSpec] = {}
        self._frozen = False

    def register(
        self,
        key: str | tuple[str, ...],
        *,
        permission: str = "",
        write: bool = False,
        description: str = "",
    ) -> Callable[[Callable[..., dict[str, Any]]], Callable[..., dict[str, Any]]]:
        """返回一个装饰器，把被装饰函数按给定键与元数据注册为操作。"""

        def _decorator(fn: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
            """注册 fn 为操作规格并原样返回 fn。"""
            self.register_spec(
                key,
                fn,
                permission=permission,
                write=write,
                description=description,
            )
            return fn

        return _decorator

    def register_spec(
        self,
        key: str | tuple[str, ...],
        handler: Callable[..., dict[str, Any]],
        *,
        permission: str = "",
        write: bool = False,
        description: str = "",
    ) -> None:
        """注册指定键的操作规格。

        Args:
            key: 操作键（字符串或字符串元组）。
            handler: 操作处理函数。
            permission: 所需权限码。
            write: 是否为写操作。
            description: 操作描述。

        Raises:
            RuntimeError: 注册表已冻结，禁止动态追加。
            ValueError: 操作键重复注册。
        """
        if self._frozen:
            raise RuntimeError(f"注册表 {self.name} 已冻结，禁止动态追加 {key!r}")
        if key in self._specs:
            raise ValueError(f"注册表 {self.name} 重复注册操作键: {key!r}")
        self._specs[key] = OperationSpec(
            key=key,
            handler=handler,
            permission=permission,
            write=write,
            description=description,
        )

    def freeze(self) -> MappingProxyType[Any, OperationSpec]:
        """冻结注册表并返回只读的 ``MappingProxyType`` 视图。"""
        self._frozen = True
        return MappingProxyType(dict(self._specs))


def json_fallback_from_obj(value: Any) -> common_pb2.JsonFallback:
    """将任意 JSON-safe Python 对象编码为 ``JsonFallback``。"""
    if value is None:
        return common_pb2.JsonFallback()
    raw_json = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    fb = common_pb2.JsonFallback(json_bytes=raw_json.encode("utf-8"))
    try:
        clean = json.loads(raw_json)
    except Exception:
        clean = None
    if isinstance(clean, dict):
        try:
            fb.data.update(clean)
        except Exception:
            pass
    return fb


def json_fallback_to_obj(fallback: common_pb2.JsonFallback | None, default: Any = None) -> Any:
    """从 ``JsonFallback`` 解码 Python 对象（优先读取 ``json_bytes``）。"""
    if fallback is None:
        return {} if default is None else default
    if fallback.json_bytes:
        try:
            return json.loads(fallback.json_bytes.decode("utf-8"))
        except Exception:
            pass
    if fallback.HasField("data") and len(fallback.data.fields) > 0:
        return json_format.MessageToDict(fallback.data, preserving_proto_field_name=True)
    return {} if default is None else default


def msg_to_dict(msg: Message) -> dict[str, Any]:
    """将 protobuf Message 转换为 dict（保留 proto 字段名）。"""
    return json_format.MessageToDict(msg, preserving_proto_field_name=True)


def registry_auth_from_dict(raw: Mapping[str, Any] | None) -> common_pb2.RegistryAuth | None:
    """从 dict 构造 RegistryAuth protobuf 消息；输入非 Mapping 或为空时返回 ``None``。"""
    if not isinstance(raw, Mapping) or not raw:
        return None
    return common_pb2.RegistryAuth(
        username=str(raw.get("username") or ""),
        password=str(raw.get("password") or ""),
        email=str(raw.get("email") or ""),
        serveraddress=str(raw.get("serveraddress") or raw.get("server") or ""),
        registry_url=str(raw.get("registry_url") or ""),
        is_insecure=bool(raw.get("is_insecure", False)),
    )


def key_values_from_dict(headers: Mapping[str, Any] | None) -> list[common_pb2.KeyValue]:
    """将请求头 dict 转换为 KeyValue protobuf 列表；输入非 Mapping 时返回空列表。"""
    if not isinstance(headers, Mapping):
        return []
    return [common_pb2.KeyValue(key=str(k), value=str(v)) for k, v in headers.items()]


def str_list(value: Any) -> list[str]:
    """将输入归一为字符串列表：``None`` 转空列表，标量转为单元素列表。"""
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value]
    if value is None:
        return []
    return [str(value)]


def str_map(value: Any) -> dict[str, str]:
    """将输入归一为字符串键值 dict；输入非 Mapping 时返回空 dict。"""
    if not isinstance(value, Mapping):
        return {}
    return {str(k): str(v) for k, v in value.items()}


def int_or_zero(value: Any) -> int:
    """将输入转为 int；``None``、空串或转换失败时返回 0。"""
    try:
        return int(value) if value not in (None, "") else 0
    except (TypeError, ValueError):
        return 0


def float_or_zero(value: Any) -> float:
    """将输入转为 float；``None``、空串或转换失败时返回 0.0。"""
    try:
        return float(value) if value not in (None, "") else 0.0
    except (TypeError, ValueError):
        return 0.0


def ensure_unary_ok(result: GatewayRpcResult, *, node_uuid: str, full_method: str) -> Message:
    """校验一元 RPC 结果并返回响应消息体。

    Args:
        result: 网关返回的 RPC 结果。
        node_uuid: 目标节点 UUID。
        full_method: 完整方法名（用于错误定位）。

    Returns:
        校验通过的响应 protobuf 消息。

    Raises:
        GatewayRpcError: 调用失败（``NODE_RPC_FAILED``）或未返回预期消息体
            （``NODE_RPC_EMPTY_RESPONSE``）时抛出。
    """
    if not result.ok:
        raise GatewayRpcError(
            "NODE_RPC_FAILED",
            result.error_message or f"节点 RPC 调用失败 (grpc_code={result.grpc_code})",
            node_uuid=node_uuid,
            full_method=full_method,
            grpc_code=result.grpc_code,
        )
    if result.message is None:
        raise GatewayRpcError(
            "NODE_RPC_EMPTY_RESPONSE",
            "节点 RPC 未返回预期响应消息体",
            node_uuid=node_uuid,
            full_method=full_method,
            grpc_code=result.grpc_code,
        )
    return result.message


class DomainRpcBase:
    """所有子域 gRPC 包装器的共享基类。"""

    SVC: str = ""

    def __init__(self, client: GatewayGrpcClient | None = None):
        """记录网关客户端，缺省时使用默认客户端。"""
        self._client = client or default_gateway_client

    async def _unary(
        self,
        node_uuid: str,
        full_method: str,
        request: Message,
        response_cls: type[Message],
        *,
        actor_user_id: int | str | None = None,
        timeout_ms: int | None = None,
        bypass_backpressure: bool = False,
    ) -> Any:
        """发起异步一元 RPC 并返回经校验的响应消息体。

        Raises:
            GatewayRpcError: 底层 ``ensure_unary_ok`` 校验失败时抛出。
        """
        res = await self._client.invoke_unary(
            node_uuid,
            full_method,
            request,
            response_cls=response_cls,
            actor_user_id=actor_user_id,
            timeout_ms=timeout_ms,
            bypass_backpressure=bypass_backpressure,
        )
        return ensure_unary_ok(res, node_uuid=node_uuid, full_method=full_method)

    def _unary_sync(
        self,
        node_uuid: str,
        full_method: str,
        request: Message,
        response_cls: type[Message],
        *,
        actor_user_id: int | str | None = None,
        timeout_ms: int | None = None,
        bypass_backpressure: bool = False,
    ) -> Any:
        """发起同步一元 RPC 并返回经校验的响应消息体。

        Raises:
            GatewayRpcError: 底层 ``ensure_unary_ok`` 校验失败时抛出。
        """
        res = self._client.invoke_unary_sync(
            node_uuid,
            full_method,
            request,
            response_cls=response_cls,
            actor_user_id=actor_user_id,
            timeout_ms=timeout_ms,
            bypass_backpressure=bypass_backpressure,
        )
        return ensure_unary_ok(res, node_uuid=node_uuid, full_method=full_method)
