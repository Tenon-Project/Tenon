"""Tenon 插件 HTTP 请求辅助工具。"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import cached_property
from collections.abc import Mapping
from typing import Any

from django.http import QueryDict
from rest_framework.request import Request as DrfRequest

from src.plugin_sdk.params import (
    PaginationSpec,
    first_value,
    normalize_language,
    parse_choice,
    parse_bool,
    parse_list,
    parse_int,
    parse_positive_int,
    parse_text,
)


_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _coerce_dict(value: Any) -> dict[str, Any]:
    """把任意映射类值收敛为普通 dict，失败时返回空 dict。"""
    if value in (None, ""):
        return {}
    if isinstance(value, QueryDict):
        return value.dict()
    if isinstance(value, Mapping):
        return dict(value)

    try:
        return dict(value)
    except Exception:
        return {}


def _clean_text(value: Any) -> str | None:
    """把值清洗为首尾去空白的字符串，空值返回 None。"""
    text = str(value or "").strip()
    return text or None


def _request_method(request: Any) -> str:
    """返回大写形式请求方法名。"""
    return str(request.method or "").upper()


def _request_meta(request: Any) -> dict[str, Any]:
    """读取请求 META 并收敛为普通 dict，缺失时返回空 dict。"""
    try:
        raw_meta = request.META
    except AttributeError:
        raw_meta = {}
    return _coerce_dict(raw_meta)


def _request_headers(request: Any) -> dict[str, str]:
    """读取请求头并统一为字符串映射。

    优先使用 ``request.headers``；不可用时从 META 中的
    ``HTTP_*`` / ``CONTENT_TYPE`` / ``CONTENT_LENGTH`` 还原请求头。
    """
    try:
        raw_headers = request.headers
    except AttributeError:
        raw_headers = {}
    headers = _coerce_dict(raw_headers)
    if headers:
        return {
            str(key): str(value)
            for key, value in headers.items()
            if value not in (None, "")
        }

    meta = _request_meta(request)
    normalized: dict[str, str] = {}
    for key, value in meta.items():
        if value in (None, ""):
            continue
        key = str(key or "")
        header_name = ""
        if key.startswith("HTTP_"):
            header_name = "-".join(part.title() for part in key[5:].split("_") if part)
        elif key in {"CONTENT_TYPE", "CONTENT_LENGTH"}:
            header_name = "-".join(part.title() for part in key.split("_") if part)
        if header_name:
            normalized[header_name] = str(value)
    return normalized


def _header_value(headers: Any, *names: str) -> str | None:
    """按候选名依次读取请求头，返回第一个非空值。"""
    if headers is None:
        return None
    for name in names:
        try:
            value = headers.get(name)
        except Exception:
            value = None
        if value not in (None, ""):
            return str(value)
    return None


@dataclass(frozen=True)
class PluginRequestIdentity:
    """归一化后的请求者身份。"""

    user_id: int | str | None = None
    username: str | None = None
    is_node: bool = False
    node_uuid: str = ""

    @classmethod
    def from_any(cls, payload: Any) -> "PluginRequestIdentity":
        """从 JWT 载荷或任意身份对象构造归一化身份。

        Args:
            payload: ``PluginRequestIdentity``、映射或带同名属性的对象；
                ``None`` 表示匿名请求。

        Returns:
            冻结的 ``PluginRequestIdentity`` 实例。
        """
        if isinstance(payload, cls):
            return payload
        if payload is None:
            return cls()
        if isinstance(payload, Mapping):
            user_id = payload.get("user_id")
            username = payload.get("username")
            is_node = bool(payload.get("is_node", False))
            node_uuid = str(payload.get("node_uuid") or "").strip()
        else:
            user_id = payload.user_id
            username = payload.username
            is_node = bool(payload.is_node)
            node_uuid = str(payload.node_uuid or "").strip()
        return cls(
            user_id=None if user_id in ("",) else user_id,
            username=_clean_text(username),
            is_node=is_node,
            node_uuid=node_uuid,
        )

    @property
    def actor_id(self) -> int | str | None:
        """返回操作者标识：节点请求为 ``node:<uuid>``，否则为用户 ID。"""
        if self.is_node and self.node_uuid:
            return f"node:{self.node_uuid}"
        return self.user_id

    def to_dict(self) -> dict[str, Any]:
        """转换为可序列化字典，存在操作者标识时附加 ``actor_id``。

        Returns:
            包含身份字段与可选 ``actor_id`` 的字典。
        """
        payload: dict[str, Any] = {
            "user_id": self.user_id,
            "username": self.username,
            "is_node": self.is_node,
            "node_uuid": self.node_uuid,
        }
        actor_id = self.actor_id
        if actor_id is not None:
            payload["actor_id"] = actor_id
        return payload


@dataclass(frozen=True)
class PluginRequest:
    """暴露给插件处理器的归一化请求包装器。

    ``data`` 遵循插件通用约定：``GET``/``HEAD``/``OPTIONS``
    返回查询参数，其余方法返回解析后的请求体。
    """

    raw: Any = field(repr=False, compare=False)
    method: str = ""
    jwt_payload: Any = field(default=None, repr=False, compare=False)
    client_ip: str | None = None
    headers: dict[str, str] = field(default_factory=dict, compare=False)
    identity: PluginRequestIdentity = field(default_factory=PluginRequestIdentity)

    @classmethod
    def from_any(cls, request: Any) -> "PluginRequest":
        """从任意请求对象构造归一化包装器，已是本类型时原样返回。

        Args:
            request: Django/DRF 请求或 ``PluginRequest`` 实例。

        Returns:
            携带方法、JWT 载荷、客户端 IP、请求头与身份的包装器。
        """
        if isinstance(request, cls):
            return request
        jwt_payload = request.jwt_payload
        return cls(
            raw=request,
            method=_request_method(request),
            jwt_payload=jwt_payload,
            client_ip=getClientIp(request),
            headers=_request_headers(request),
            identity=PluginRequestIdentity.from_any(jwt_payload),
        )

    @cached_property
    def query(self):
        """懒加载并返回查询参数。"""
        return RequestLoadQuery(self.raw)

    @cached_property
    def body(self):
        """懒加载并返回解析后的请求体（JSON）。"""
        return RequestLoadJson(self.raw)

    @property
    def data(self):
        """安全方法（GET/HEAD/OPTIONS）返回查询参数，其余返回请求体。"""
        if self.method in _SAFE_METHODS:
            return self.query
        return self.body

    @property
    def payload(self):
        """``data`` 的别名。"""
        return self.data

    @property
    def query_params(self):
        """``query`` 的别名。"""
        return self.query

    @property
    def validated_query_params(self):
        """``query`` 的别名（兼容校验式命名）。"""
        return self.query

    @property
    def validated_data(self):
        """``body`` 的别名（兼容校验式命名）。"""
        return self.body

    @property
    def GET(self):
        """``query`` 的别名（兼容 Django 风格命名）。"""
        return self.query

    @property
    def user_id(self):
        """返回请求对应的用户 ID。"""
        return self.identity.user_id

    @property
    def username(self):
        """返回请求对应的用户名。"""
        return self.identity.username

    @property
    def is_node(self):
        """返回请求是否来自节点。"""
        return self.identity.is_node

    @property
    def node_uuid(self):
        """返回节点请求的节点 UUID。"""
        return self.identity.node_uuid

    @property
    def actor_id(self):
        """返回操作者标识（节点请求为 ``node:<uuid>``）。"""
        return self.identity.actor_id

    def query_dict(self, default: dict[str, Any] | None = None) -> dict[str, Any]:
        """把查询参数收敛为普通 dict，失败时返回 ``default`` 或空 dict。"""
        try:
            return _coerce_dict(self.query)
        except Exception:
            return {} if default is None else default

    def body_dict(self, default: dict[str, Any] | None = None) -> dict[str, Any]:
        """把请求体收敛为普通 dict，失败时返回 ``default`` 或空 dict。"""
        try:
            return _coerce_dict(self.body)
        except Exception:
            return {} if default is None else default

    def data_dict(self, default: dict[str, Any] | None = None) -> dict[str, Any]:
        """把 ``data`` 收敛为普通 dict，失败时返回 ``default`` 或空 dict。"""
        try:
            return _coerce_dict(self.data)
        except Exception:
            return {} if default is None else default

    def query_any(self, *keys: str, default=None):
        """按候选键名依次读取查询参数，返回第一个非空值。"""
        query = self.query_dict()
        return first_value(*(query.get(str(key)) for key in keys), default=default)

    def body_any(self, *keys: str, default=None):
        """按候选键名依次读取请求体，返回第一个非空值。"""
        body = self.body_dict()
        return first_value(*(body.get(str(key)) for key in keys), default=default)

    def value_any(self, *keys: str, default=None):
        """按候选键名依次读取 ``data``，返回第一个非空值。"""
        data = self.data_dict()
        return first_value(*(data.get(str(key)) for key in keys), default=default)

    def _multi_value(self, source: Any, *keys: str, allow_direct_source: bool = False):
        """从源容器中按候选键名取出第一个多值（QueryDict 取 getlist）。"""
        if not keys:
            if allow_direct_source and isinstance(source, (list, tuple, set, frozenset, str, bytes)):
                return source
            return None
        if source in (None, ""):
            return None
        if isinstance(source, QueryDict):
            for key in keys:
                values = source.getlist(str(key))
                if values not in (None, "", [], ()):
                    return values
        if isinstance(source, Mapping):
            for key in keys:
                if str(key) in source:
                    return source[str(key)]
        return None

    def query_list(
        self,
        *keys: str,
        default: list[Any] | None = None,
        separator: str | None = ",",
        strip: bool = True,
        lower: bool = False,
        drop_empty: bool = True,
        unique: bool = False,
    ) -> list[Any]:
        """从查询参数读取并解析列表值。

        Args:
            *keys: 候选键名，按顺序尝试。
            default: 值缺失或无法解析时返回的默认列表。
            separator: 字符串分隔符。
            strip: 是否去除每项首尾空白。
            lower: 是否将字符串项转为小写。
            drop_empty: 是否丢弃空项。
            unique: 是否去重。

        Returns:
            解析后的列表。
        """
        value = self._multi_value(self.query, *keys)
        if isinstance(value, Mapping):
            return list(default or [])
        return parse_list(
            value,
            default=default,
            separator=separator,
            strip=strip,
            lower=lower,
            drop_empty=drop_empty,
            unique=unique,
        )

    def body_list(
        self,
        *keys: str,
        default: list[Any] | None = None,
        separator: str | None = ",",
        strip: bool = True,
        lower: bool = False,
        drop_empty: bool = True,
        unique: bool = False,
    ) -> list[Any]:
        """从请求体读取并解析列表值（允许源本身即列表）。

        Args:
            *keys: 候选键名，按顺序尝试。
            default: 值缺失或无法解析时返回的默认列表。
            separator: 字符串分隔符。
            strip: 是否去除每项首尾空白。
            lower: 是否将字符串项转为小写。
            drop_empty: 是否丢弃空项。
            unique: 是否去重。

        Returns:
            解析后的列表。
        """
        value = self._multi_value(self.body, *keys, allow_direct_source=True)
        if isinstance(value, Mapping):
            return list(default or [])
        return parse_list(
            value,
            default=default,
            separator=separator,
            strip=strip,
            lower=lower,
            drop_empty=drop_empty,
            unique=unique,
        )

    def value_list(
        self,
        *keys: str,
        default: list[Any] | None = None,
        separator: str | None = ",",
        strip: bool = True,
        lower: bool = False,
        drop_empty: bool = True,
        unique: bool = False,
    ) -> list[Any]:
        """从 ``data`` 读取并解析列表值（允许源本身即列表）。

        Args:
            *keys: 候选键名，按顺序尝试。
            default: 值缺失或无法解析时返回的默认列表。
            separator: 字符串分隔符。
            strip: 是否去除每项首尾空白。
            lower: 是否将字符串项转为小写。
            drop_empty: 是否丢弃空项。
            unique: 是否去重。

        Returns:
            解析后的列表。
        """
        value = self._multi_value(self.data, *keys, allow_direct_source=True)
        if isinstance(value, Mapping):
            return list(default or [])
        return parse_list(
            value,
            default=default,
            separator=separator,
            strip=strip,
            lower=lower,
            drop_empty=drop_empty,
            unique=unique,
        )

    def query_choice(self, *keys: str, choices, default=None, strip: bool = True, lower: bool = True):
        """从查询参数读取候选值并归一化为规范值（委托 ``parse_choice``）。"""
        return parse_choice(self.query_any(*keys, default=default), choices, default=default, strip=strip, lower=lower)

    def body_choice(self, *keys: str, choices, default=None, strip: bool = True, lower: bool = True):
        """从请求体读取候选值并归一化为规范值（委托 ``parse_choice``）。"""
        return parse_choice(self.body_any(*keys, default=default), choices, default=default, strip=strip, lower=lower)

    def value_choice(self, *keys: str, choices, default=None, strip: bool = True, lower: bool = True):
        """从 ``data`` 读取候选值并归一化为规范值（委托 ``parse_choice``）。"""
        return parse_choice(self.value_any(*keys, default=default), choices, default=default, strip=strip, lower=lower)

    def query_text(self, *keys: str, default: str | None = None, strip: bool = True, lower: bool = False) -> str | None:
        """从查询参数读取文本值（委托 ``parse_text``）。"""
        return parse_text(self.query_any(*keys, default=default), default=default, strip=strip, lower=lower)

    def body_text(self, *keys: str, default: str | None = None, strip: bool = True, lower: bool = False) -> str | None:
        """从请求体读取文本值（委托 ``parse_text``）。"""
        return parse_text(self.body_any(*keys, default=default), default=default, strip=strip, lower=lower)

    def value_text(self, *keys: str, default: str | None = None, strip: bool = True, lower: bool = False) -> str | None:
        """从 ``data`` 读取文本值（委托 ``parse_text``）。"""
        return parse_text(self.value_any(*keys, default=default), default=default, strip=strip, lower=lower)

    def query_int(self, *keys: str, default: int | None = None, minimum: int | None = None, maximum: int | None = None):
        """从查询参数读取整数值（委托 ``parse_int``）。"""
        return parse_int(self.query_any(*keys, default=default), default=default, minimum=minimum, maximum=maximum)

    def body_int(self, *keys: str, default: int | None = None, minimum: int | None = None, maximum: int | None = None):
        """从请求体读取整数值（委托 ``parse_int``）。"""
        return parse_int(self.body_any(*keys, default=default), default=default, minimum=minimum, maximum=maximum)

    def value_int(self, *keys: str, default: int | None = None, minimum: int | None = None, maximum: int | None = None):
        """从 ``data`` 读取整数值（委托 ``parse_int``）。"""
        return parse_int(self.value_any(*keys, default=default), default=default, minimum=minimum, maximum=maximum)

    def query_bool(self, *keys: str, default: bool = False) -> bool:
        """从查询参数读取布尔值（委托 ``parse_bool``）。"""
        return parse_bool(self.query_any(*keys, default=default), default=default)

    def body_bool(self, *keys: str, default: bool = False) -> bool:
        """从请求体读取布尔值（委托 ``parse_bool``）。"""
        return parse_bool(self.body_any(*keys, default=default), default=default)

    def value_bool(self, *keys: str, default: bool = False) -> bool:
        """从 ``data`` 读取布尔值（委托 ``parse_bool``）。"""
        return parse_bool(self.value_any(*keys, default=default), default=default)

    def query_value(self, key: str, default=None):
        """从查询参数读取单个键值。"""
        return self.query_any(key, default=default)

    def body_value(self, key: str, default=None):
        """从请求体读取单个键值。"""
        return self.body_any(key, default=default)

    def value(self, key: str, default=None):
        """从 ``data`` 读取单个键值。"""
        return self.value_any(key, default=default)

    def preferred_language(
        self,
        *,
        default: str = "zh-hans",
        supported: tuple[str, ...] | None = None,
        query_key: str = "lang",
        header_name: str = "Accept-Language",
    ) -> str:
        """解析请求偏好的语言。

        依次尝试查询参数与 ``Accept-Language`` 请求头，
        委托 ``normalize_language`` 归一化。

        Args:
            default: 无法识别时返回的默认语言代码。
            supported: 受支持的语言代码列表。
            query_key: 携带语言的查询参数名。
            header_name: 携带语言的请求头名。

        Returns:
            规范化的语言代码。
        """
        raw = self.query_text(query_key, default="") or self.headers.get(header_name, "")
        return normalize_language(raw, default=default, supported=supported)

    def pagination(
        self,
        *,
        page_keys: tuple[str, ...] = ("page", "currentPage"),
        page_size_keys: tuple[str, ...] = ("pageSize",),
        default_page: int = 1,
        default_page_size: int = 20,
        maximum_page_size: int | None = 100,
    ) -> PaginationSpec:
        """从查询参数解析分页窗口。

        Args:
            page_keys: 页码候选键名。
            page_size_keys: 每页条数候选键名。
            default_page: 默认页码。
            default_page_size: 默认每页条数。
            maximum_page_size: 每页条数上限；超过时截断。

        Returns:
            校验过的 ``PaginationSpec``。
        """
        page = parse_positive_int(self.query_any(*page_keys, default=default_page), default_page)
        page_size = parse_positive_int(self.query_any(*page_size_keys, default=default_page_size), default_page_size, maximum=maximum_page_size)
        return PaginationSpec(page=page, page_size=page_size)

    def __getitem__(self, key: str):
        """按键名访问请求属性或原始字典字段。

        Args:
            key: 属性名（如 ``method`` / ``query`` / ``identity``）。

        Returns:
            对应的属性值；原始请求为 dict 时也支持按键取值。

        Raises:
            KeyError: 键名既不是已知属性也不在原始 dict 中。
        """
        key = str(key)
        if key == "method":
            return self.method
        if key == "headers":
            return self.headers
        if key in {"query", "query_params", "validated_query_params", "GET"}:
            return self.query
        if key in {"body", "validated_data"}:
            return self.body
        if key in {"data", "payload"}:
            return self.data
        if key == "jwt_payload":
            return self.jwt_payload
        if key == "client_ip":
            return self.client_ip
        if key == "identity":
            return self.identity
        if key == "user_id":
            return self.user_id
        if key == "username":
            return self.username
        if key == "is_node":
            return self.is_node
        if key == "node_uuid":
            return self.node_uuid
        if key == "actor_id":
            return self.actor_id
        raw = self.raw
        if isinstance(raw, dict) and key in raw:
            return raw[key]
        raise KeyError(key)

    def get(self, key: str, default=None):
        """按键名取值，任何异常都回退为 ``default``。"""
        try:
            return self[key]
        except Exception:
            return default

    def to_dict(self) -> dict[str, Any]:
        """转换为可序列化字典，便于审计与调试输出。

        Returns:
            包含方法、请求头、查询、请求体、客户端 IP 与身份的字典。
        """
        return {
            "method": self.method,
            "headers": dict(self.headers),
            "query": self.query_dict(),
            "body": self.body_dict(),
            "data": self.data_dict(),
            "client_ip": self.client_ip,
            "identity": self.identity.to_dict(),
        }

def RequestLoadJson(request) -> dict | list:
    """从 Django/DRF 风格请求中返回已校验的 JSON/请求体数据。

    Args:
        request: ``PluginRequest``、DRF ``Request`` 或 Django 请求。

    Returns:
        解析后的请求体；请求体为空时返回空 dict。

    Raises:
        json.JSONDecodeError: 请求体不是合法 JSON 时抛出。
    """
    if isinstance(request, PluginRequest):
        body = request.body
        if body in (None, ""):
            return {}
        return body
    if isinstance(request, DrfRequest):
        if request.data in (None, ""):
            return {}
        return request.data
    body = request.body
    if body in (None, b"", ""):
        return {}
    if isinstance(body, Mapping):
        return dict(body)
    if isinstance(body, str):
        return json.loads(body)
    return json.loads(body.decode("utf-8"))


def RequestLoadQuery(request) -> dict:
    """从 Django/DRF 风格请求中返回已校验的查询参数。

    Args:
        request: ``PluginRequest``、DRF ``Request`` 或 Django 请求。

    Returns:
        查询参数字典。
    """
    if isinstance(request, PluginRequest):
        query = request.query
        return query
    if isinstance(request, DrfRequest):
        return request.query_params
    return request.GET


def getClientIp(request) -> str | None:
    """解析请求的真实客户端 IP。

    依次尝试 ``X-Forwarded-For``、``CF-Connecting-IP`` 请求头
    与 META 对应项，最后回退 ``REMOTE_ADDR``。

    Args:
        request: Django/DRF 风格请求或 ``PluginRequest``。

    Returns:
        客户端 IP 字符串；无法解析时返回 ``None``。
    """
    if isinstance(request, PluginRequest):
        return request.client_ip

    headers = _request_headers(request)
    forwarded = _header_value(headers, "X-Forwarded-For", "x-forwarded-for")
    if forwarded:
        return str(forwarded).split(",", 1)[0].strip()
    connecting = _header_value(headers, "CF-Connecting-IP", "cf-connecting-ip")
    if connecting:
        return connecting.strip()

    meta = _request_meta(request)
    forwarded = meta.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return str(forwarded).split(",", 1)[0].strip()
    connecting = meta.get("HTTP_CF_CONNECTING_IP")
    if connecting:
        return str(connecting).strip()
    return meta.get("REMOTE_ADDR")


def load_request(request) -> PluginRequest:
    """把任意请求对象加载为 ``PluginRequest`` 包装器。

    Args:
        request: Django/DRF 请求或已是 ``PluginRequest`` 的对象。

    Returns:
        归一化后的 ``PluginRequest``。
    """
    return PluginRequest.from_any(request)


load_json = RequestLoadJson
load_query = RequestLoadQuery


__all__ = [
    "PluginRequest",
    "PluginRequestIdentity",
    "PaginationSpec",
    "RequestLoadJson",
    "RequestLoadQuery",
    "getClientIp",
    "load_json",
    "load_query",
    "load_request",
]
