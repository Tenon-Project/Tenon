"""HTTP request helpers for Tenon plugins."""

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
    text = str(value or "").strip()
    return text or None


def _request_method(request: Any) -> str:
    return str(request.method or "").upper()


def _request_meta(request: Any) -> dict[str, Any]:
    try:
        raw_meta = request.META
    except AttributeError:
        raw_meta = {}
    return _coerce_dict(raw_meta)


def _request_headers(request: Any) -> dict[str, str]:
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
    """Normalized request actor identity."""

    user_id: int | str | None = None
    username: str | None = None
    is_node: bool = False
    node_uuid: str = ""

    @classmethod
    def from_any(cls, payload: Any) -> "PluginRequestIdentity":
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
        if self.is_node and self.node_uuid:
            return f"node:{self.node_uuid}"
        return self.user_id

    def to_dict(self) -> dict[str, Any]:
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
    """Normalized request wrapper exposed to plugin handlers.

    ``data`` follows the common plugin convention:
    ``GET``/``HEAD``/``OPTIONS`` return query parameters, while other
    methods return the parsed request body.
    """

    raw: Any = field(repr=False, compare=False)
    method: str = ""
    jwt_payload: Any = field(default=None, repr=False, compare=False)
    client_ip: str | None = None
    headers: dict[str, str] = field(default_factory=dict, compare=False)
    identity: PluginRequestIdentity = field(default_factory=PluginRequestIdentity)

    @classmethod
    def from_any(cls, request: Any) -> "PluginRequest":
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
        return RequestLoadQuery(self.raw)

    @cached_property
    def body(self):
        return RequestLoadJson(self.raw)

    @property
    def data(self):
        if self.method in _SAFE_METHODS:
            return self.query
        return self.body

    @property
    def payload(self):
        return self.data

    @property
    def query_params(self):
        return self.query

    @property
    def validated_query_params(self):
        return self.query

    @property
    def validated_data(self):
        return self.body

    @property
    def GET(self):
        return self.query

    @property
    def user_id(self):
        return self.identity.user_id

    @property
    def username(self):
        return self.identity.username

    @property
    def is_node(self):
        return self.identity.is_node

    @property
    def node_uuid(self):
        return self.identity.node_uuid

    @property
    def actor_id(self):
        return self.identity.actor_id

    def query_dict(self, default: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            return _coerce_dict(self.query)
        except Exception:
            return {} if default is None else default

    def body_dict(self, default: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            return _coerce_dict(self.body)
        except Exception:
            return {} if default is None else default

    def data_dict(self, default: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            return _coerce_dict(self.data)
        except Exception:
            return {} if default is None else default

    def query_any(self, *keys: str, default=None):
        query = self.query_dict()
        return first_value(*(query.get(str(key)) for key in keys), default=default)

    def body_any(self, *keys: str, default=None):
        body = self.body_dict()
        return first_value(*(body.get(str(key)) for key in keys), default=default)

    def value_any(self, *keys: str, default=None):
        data = self.data_dict()
        return first_value(*(data.get(str(key)) for key in keys), default=default)

    def _multi_value(self, source: Any, *keys: str, allow_direct_source: bool = False):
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
        return parse_choice(self.query_any(*keys, default=default), choices, default=default, strip=strip, lower=lower)

    def body_choice(self, *keys: str, choices, default=None, strip: bool = True, lower: bool = True):
        return parse_choice(self.body_any(*keys, default=default), choices, default=default, strip=strip, lower=lower)

    def value_choice(self, *keys: str, choices, default=None, strip: bool = True, lower: bool = True):
        return parse_choice(self.value_any(*keys, default=default), choices, default=default, strip=strip, lower=lower)

    def query_text(self, *keys: str, default: str | None = None, strip: bool = True, lower: bool = False) -> str | None:
        return parse_text(self.query_any(*keys, default=default), default=default, strip=strip, lower=lower)

    def body_text(self, *keys: str, default: str | None = None, strip: bool = True, lower: bool = False) -> str | None:
        return parse_text(self.body_any(*keys, default=default), default=default, strip=strip, lower=lower)

    def value_text(self, *keys: str, default: str | None = None, strip: bool = True, lower: bool = False) -> str | None:
        return parse_text(self.value_any(*keys, default=default), default=default, strip=strip, lower=lower)

    def query_int(self, *keys: str, default: int | None = None, minimum: int | None = None, maximum: int | None = None):
        return parse_int(self.query_any(*keys, default=default), default=default, minimum=minimum, maximum=maximum)

    def body_int(self, *keys: str, default: int | None = None, minimum: int | None = None, maximum: int | None = None):
        return parse_int(self.body_any(*keys, default=default), default=default, minimum=minimum, maximum=maximum)

    def value_int(self, *keys: str, default: int | None = None, minimum: int | None = None, maximum: int | None = None):
        return parse_int(self.value_any(*keys, default=default), default=default, minimum=minimum, maximum=maximum)

    def query_bool(self, *keys: str, default: bool = False) -> bool:
        return parse_bool(self.query_any(*keys, default=default), default=default)

    def body_bool(self, *keys: str, default: bool = False) -> bool:
        return parse_bool(self.body_any(*keys, default=default), default=default)

    def value_bool(self, *keys: str, default: bool = False) -> bool:
        return parse_bool(self.value_any(*keys, default=default), default=default)

    def query_value(self, key: str, default=None):
        return self.query_any(key, default=default)

    def body_value(self, key: str, default=None):
        return self.body_any(key, default=default)

    def value(self, key: str, default=None):
        return self.value_any(key, default=default)

    def preferred_language(
        self,
        *,
        default: str = "zh-hans",
        supported: tuple[str, ...] | None = None,
        query_key: str = "lang",
        header_name: str = "Accept-Language",
    ) -> str:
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
        page = parse_positive_int(self.query_any(*page_keys, default=default_page), default_page)
        page_size = parse_positive_int(self.query_any(*page_size_keys, default=default_page_size), default_page_size, maximum=maximum_page_size)
        return PaginationSpec(page=page, page_size=page_size)

    def __getitem__(self, key: str):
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
        try:
            return self[key]
        except Exception:
            return default

    def to_dict(self) -> dict[str, Any]:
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
    """Return validated JSON/body data from a Django/DRF-like request."""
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
    """Return validated query parameters from a Django/DRF-like request."""
    if isinstance(request, PluginRequest):
        query = request.query
        return query
    if isinstance(request, DrfRequest):
        return request.query_params
    return request.GET


def getClientIp(request) -> str | None:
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
