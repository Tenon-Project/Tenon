"""宿主中立的 S3 清单只读 Port 适配层。

负责凭据解析、SigV4 签名、有界 XML 分页与聚合统计；
刻意不向插件代码返回对象 Key、上传标识、端点 URL 或任何凭据材料。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Mapping, Protocol
from urllib.parse import quote, unquote, urlsplit
from xml.etree import ElementTree

from src.apps.plugin.ports.s3_inventory import (
    S3InventoryReadRequest,
    S3InventorySnapshot,
)
from src.apps.plugin.ports.secrets import SecretLookupRequest


_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_ACCESS_KEY_RE = re.compile(r"^[A-Za-z0-9._/-]{3,128}$")
_SAFE_ERROR_CODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,63}$")
_MAX_XML_BYTES = 2 * 1024 * 1024
_MAX_XML_NODES = 100_000
_MAX_SECRET_BYTES = 4096
_MAX_PAGE_SIZE = 1000


class S3InventoryError(RuntimeError):
    """读取 S3 清单的基础异常，消息不含敏感值、可安全写入日志。"""


class S3InventoryProtocolError(S3InventoryError):
    """当 S3 响应违反清单读取协议约束时抛出。"""
    pass


class S3InventoryLimitError(S3InventoryError):
    """超出请求预算或条目上限时抛出。"""
    pass


class S3InventoryUnavailable(S3InventoryError):
    """当 S3 端点不可用或请求失败时抛出。"""
    pass


class _NoSuchUpload(S3InventoryUnavailable):
    """分片上传在清单过程中消失时抛出，用于触发重试。"""
    pass


@dataclass(frozen=True, slots=True)
class _S3Credentials:
    """用于 S3 清单读取的凭据三元组（access key、secret key、会话令牌）。"""

    access_key: str = field(repr=False)
    secret_key: str = field(repr=False)
    session_token: str = field(default="", repr=False)


@dataclass(frozen=True, slots=True)
class _HttpResponse:
    """传输层返回的 HTTP 响应快照。"""

    status_code: int
    headers: Mapping[str, str]
    content: bytes = field(repr=False)


class _S3Transport(Protocol):
    """用于 S3 只读传输层的最小协议接口。"""

    def request(self, method: str, url: str, *, headers: Mapping[str, str]) -> _HttpResponse:
        """发起一次 S3 HTTP 请求并返回响应快照（实现方注入）。"""
        ...


def _parse_secret_ref(secret_ref: str) -> tuple[str, str, str]:
    """解析 plugin-secret 形式的 Secret 引用，返回 (owner, namespace, key)。

    Raises:
        ValueError: 引用格式不合法时抛出。
    """
    parsed = urlsplit(str(secret_ref or ""))
    parts = tuple(unquote(part) for part in parsed.path.split("/") if part)
    if (
        parsed.scheme != "plugin-secret"
        or not parsed.netloc
        or len(parts) != 2
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("s3_secret_ref_invalid")
    return parsed.netloc, parts[0], parts[1]


def _credential_component(value: object, field_name: str, *, access_key: bool = False) -> str:
    """校验并返回单个凭据组件的合法文本。

    Raises:
        ValueError: 组件为空、含控制字符、超长或 access key 格式非法时抛出。
    """
    if type(value) is not str or not value or value != value.strip():
        raise ValueError(f"s3_{field_name}_invalid")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"s3_{field_name}_invalid") from exc
    if len(encoded) > _MAX_SECRET_BYTES or any(
        ord(char) < 32 or ord(char) == 127 for char in value
    ):
        raise ValueError(f"s3_{field_name}_invalid")
    if access_key and not _ACCESS_KEY_RE.fullmatch(value):
        raise ValueError("s3_access_key_invalid")
    return value


def _parse_credentials(raw_value: object) -> _S3Credentials:
    """把 Secret 值解析为凭据对象，字段缺失或多余时拒绝。

    Raises:
        ValueError: JSON 非法、字段集合不符或组件校验失败时抛出。
    """
    if type(raw_value) is not str:
        raise ValueError("s3_credentials_invalid")
    try:
        payload = json.loads(raw_value)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("s3_credentials_invalid") from exc
    if type(payload) is not dict:
        raise ValueError("s3_credentials_invalid")
    allowed = {"access_key", "secret_key", "session_token"}
    if set(payload) - allowed or not {"access_key", "secret_key"} <= set(payload):
        raise ValueError("s3_credentials_invalid")
    session_token = payload.get("session_token", "")
    if session_token != "":
        session_token = _credential_component(session_token, "session_token")
    return _S3Credentials(
        access_key=_credential_component(payload["access_key"], "access_key", access_key=True),
        secret_key=_credential_component(payload["secret_key"], "secret_key"),
        session_token=session_token,
    )


def _endpoint_url(value: object) -> str:
    """校验并归一化 S3 端点 URL。

    Raises:
        ValueError: scheme、主机、内嵌凭据或路径不合法时抛出。
    """
    normalized = str(value or "").strip().rstrip("/")
    parsed = urlsplit(normalized)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("s3_endpoint_invalid")
    return normalized


def _aws_quote(value: object) -> str:
    """按 AWS SigV4 规则对 URL 组件做百分号编码。"""
    return quote(str(value), safe="-_.~", encoding="utf-8", errors="strict")


def _canonical_query(params: tuple[tuple[str, str], ...]) -> str:
    """把查询参数编码为 SigV4 规范查询串（按键值编码后排序）。"""
    encoded = sorted((_aws_quote(name), _aws_quote(value)) for name, value in params)
    return "&".join(f"{name}={value}" for name, value in encoded)


def _sign(key: bytes, value: str) -> bytes:
    """用指定密钥对字符串做 HMAC-SHA256 签名。"""
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret_key: str, date_stamp: str, region: str) -> bytes:
    """派生 SigV4 签名密钥（日期、区域、服务逐级派生）。"""
    date_key = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    region_key = _sign(date_key, region)
    service_key = _sign(region_key, "s3")
    return _sign(service_key, "aws4_request")


def _local_name(tag: str) -> str:
    """去掉 XML 标签的命名空间前缀，返回本地名。"""
    return str(tag).rsplit("}", 1)[-1]


def _parse_xml(content: bytes, expected_root: str) -> ElementTree.Element:
    """解析并校验清单 XML 响应的体积、声明、根节点与节点数上限。

    Raises:
        S3InventoryProtocolError: XML 非法、含 DOCTYPE/ENTITY 声明或超出上限时抛出。
    """
    if type(content) is not bytes or len(content) > _MAX_XML_BYTES:
        raise S3InventoryProtocolError("s3_xml_size_invalid")
    lowered = content.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise S3InventoryProtocolError("s3_xml_declaration_rejected")
    try:
        root = ElementTree.fromstring(content)
    except ElementTree.ParseError as exc:
        raise S3InventoryProtocolError("s3_xml_invalid") from exc
    if _local_name(root.tag) != expected_root:
        raise S3InventoryProtocolError("s3_xml_root_invalid")
    if sum(1 for _node in root.iter()) > _MAX_XML_NODES:
        raise S3InventoryProtocolError("s3_xml_node_limit")
    return root


def _children(root: ElementTree.Element, name: str) -> tuple[ElementTree.Element, ...]:
    """返回根节点下指定本地名的全部直接子元素。"""
    return tuple(child for child in root if _local_name(child.tag) == name)


def _child_text(
    root: ElementTree.Element,
    name: str,
    *,
    required: bool = False,
    strip: bool = False,
) -> str:
    """读取唯一子元素的文本内容，可要求字段存在且非空。

    Raises:
        S3InventoryProtocolError: 字段重复、缺失或必填字段为空时抛出。
    """
    matches = _children(root, name)
    if len(matches) > 1:
        raise S3InventoryProtocolError("s3_xml_duplicate_field")
    if not matches:
        if required:
            raise S3InventoryProtocolError("s3_xml_missing_field")
        return ""
    value = matches[0].text or ""
    value = value.strip() if strip else value
    if required and not value:
        raise S3InventoryProtocolError("s3_xml_missing_field")
    return value


def _xml_boolean(root: ElementTree.Element, name: str) -> bool:
    """读取布尔型子元素，仅接受 true/false。

    Raises:
        S3InventoryProtocolError: 字段缺失或取值非法时抛出。
    """
    value = _child_text(root, name, required=True, strip=True).lower()
    if value == "true":
        return True
    if value == "false":
        return False
    raise S3InventoryProtocolError("s3_xml_boolean_invalid")


def _xml_integer(root: ElementTree.Element, name: str) -> int:
    """读取非负整型子元素并限制在 64 位有符号整数范围内。

    Raises:
        S3InventoryProtocolError: 字段缺失、非数字或超出范围时抛出。
    """
    value = _child_text(root, name, required=True, strip=True)
    if not value.isascii() or not value.isdigit():
        raise S3InventoryProtocolError("s3_xml_integer_invalid")
    parsed = int(value)
    if parsed > 2**63 - 1:
        raise S3InventoryProtocolError("s3_xml_integer_invalid")
    return parsed


def _assert_key_in_prefix(key: str, prefix: str) -> None:
    """校验对象 Key 非空、不超长且位于指定前缀内。

    Raises:
        S3InventoryProtocolError: Key 越界或超长时抛出。
    """
    if not key or len(key.encode("utf-8")) > 1024 or not key.startswith(prefix):
        raise S3InventoryProtocolError("s3_key_scope_invalid")


def _bounded_identifier(value: str, *, maximum_bytes: int, error: str) -> str:
    """校验标识符非空、不超长且不含控制字符。

    Raises:
        S3InventoryProtocolError: 校验失败时抛出，错误码由 error 指定。
    """
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise S3InventoryProtocolError(error) from exc
    if (
        not value
        or len(encoded) > maximum_bytes
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise S3InventoryProtocolError(error)
    return value


def _header_value(headers: Mapping[str, str], name: str) -> str:
    """在响应头中按大小写不敏感方式读取指定头的值，缺失时返回空串。"""
    expected = name.casefold()
    for raw_name, raw_value in headers.items():
        if str(raw_name).casefold() == expected:
            return str(raw_value)
    return ""


@dataclass(slots=True)
class _RequestBudget:
    """单次清单读取的请求数与条目数预算。"""

    max_requests: int
    max_items: int
    request_count: int = 0
    item_count: int = 0

    def consume_request(self) -> None:
        """消耗一次请求配额，超限时抛出上限异常。"""
        if self.request_count >= self.max_requests:
            raise S3InventoryLimitError("s3_request_limit_exceeded")
        self.request_count += 1

    def consume_items(self, count: int) -> None:
        """消耗条目配额，数量非法或超限时抛出上限异常。"""
        if type(count) is not int or count < 0 or self.item_count + count > self.max_items:
            raise S3InventoryLimitError("s3_item_limit_exceeded")
        self.item_count += count

    def page_size(self) -> int:
        """计算当前剩余预算下允许的分页大小。"""
        remaining = self.max_items - self.item_count
        return max(1, min(_MAX_PAGE_SIZE, remaining))


@dataclass(slots=True)
class _InventoryTotals:
    """清单读取过程中的聚合统计计数器与去重集合。"""

    object_count: int = 0
    current_object_bytes: int = 0
    version_count: int = 0
    version_bytes: int = 0
    delete_marker_count: int = 0
    multipart_upload_count: int = 0
    multipart_part_count: int = 0
    multipart_bytes: int = 0
    latest_keys: set[str] = field(default_factory=set, repr=False)
    version_identities: set[tuple[str, str]] = field(default_factory=set, repr=False)
    upload_identities: set[tuple[str, str]] = field(default_factory=set, repr=False)


class NoRedirectS3Transport:
    """绑定网络出口策略、拒绝一切重定向的只读传输层。"""

    def __init__(self, *, egress_definition, setting_reader=None, session=None):
        """根据出口策略解析端点并构建只读会话。

        Raises:
            PermissionError: 出口策略未允许 GET 方法时抛出。
        """
        from src.apps.plugin.core.network_policy import (
            policy_from_egress,
            url_from_egress,
        )

        self.endpoint_url = _endpoint_url(
            url_from_egress(egress_definition, setting_reader)
        )
        self._policy = policy_from_egress(egress_definition)
        if "GET" not in self._policy.methods:
            raise PermissionError("s3_egress_get_required")
        if session is None:
            import requests

            session = requests.Session()
            session.trust_env = False
        self._session = session

    def request(self, method: str, url: str, *, headers: Mapping[str, str]) -> _HttpResponse:
        """执行只读 GET 请求，拒绝重定向、压缩编码与超限响应。

        Raises:
            PermissionError: 方法非 GET 或 URL 违反出口策略时抛出。
            S3InventoryUnavailable: 网络失败或收到重定向时抛出。
            S3InventoryProtocolError: 响应编码、长度或体积非法时抛出。
        """
        import requests

        from src.apps.plugin.core.network_policy import validate_url

        method = str(method or "").upper()
        if method != "GET":
            raise PermissionError("s3_read_only_transport")
        validate_url(method, url, self._policy)
        request_headers = dict(headers)
        request_headers.setdefault("Accept", "application/xml")
        request_headers.setdefault("Accept-Encoding", "identity")
        try:
            response = self._session.request(
                method,
                url,
                headers=request_headers,
                timeout=self._policy.timeout_seconds,
                allow_redirects=False,
                stream=True,
            )
        except requests.RequestException:
            raise S3InventoryUnavailable("s3_transport_failed") from None
        try:
            status_code = int(response.status_code)
            if 300 <= status_code < 400:
                raise S3InventoryUnavailable("s3_redirect_rejected")
            response_headers = {
                str(name): str(value) for name, value in dict(response.headers).items()
            }
            content_encoding = _header_value(response_headers, "Content-Encoding").lower()
            if content_encoding not in {"", "identity"}:
                raise S3InventoryProtocolError("s3_content_encoding_rejected")
            maximum = min(int(self._policy.max_response_bytes), _MAX_XML_BYTES)
            content_length = _header_value(response_headers, "Content-Length")
            if content_length:
                if not content_length.isascii() or not content_length.isdigit():
                    raise S3InventoryProtocolError("s3_content_length_invalid")
                if int(content_length) > maximum:
                    raise S3InventoryProtocolError("s3_response_too_large")
            chunks: list[bytes] = []
            size = 0
            for chunk in response.iter_content(chunk_size=64 * 1024):
                if not chunk:
                    continue
                size += len(chunk)
                if size > maximum:
                    raise S3InventoryProtocolError("s3_response_too_large")
                chunks.append(bytes(chunk))
            return _HttpResponse(
                status_code=status_code,
                headers=response_headers,
                content=b"".join(chunks),
            )
        finally:
            response.close()


class S3SigV4Client:
    """面向四个清单只读 API 的最小 path-style S3 客户端。"""

    def __init__(
        self,
        *,
        endpoint_url: str,
        region: str,
        credentials: _S3Credentials,
        transport: _S3Transport,
        now: Callable[[], datetime] | None = None,
    ):
        """构建 SigV4 客户端并校验端点配置。"""
        self._endpoint_url = _endpoint_url(endpoint_url)
        self._region = str(region)
        self._credentials = credentials
        self._transport = transport
        self._now = now or (lambda: datetime.now(timezone.utc))

    def _request(
        self,
        bucket: str,
        params: tuple[tuple[str, str], ...],
        budget: _RequestBudget,
    ) -> bytes:
        """构造并发送一次带 SigV4 签名的 GET 请求，返回响应体。

        Raises:
            S3InventoryLimitError: 请求预算耗尽时抛出。
            S3InventoryUnavailable: 收到重定向或非 200 响应时抛出。
            S3InventoryProtocolError: 时钟或响应游标非法时抛出。
        """
        budget.consume_request()
        parsed_endpoint = urlsplit(self._endpoint_url)
        canonical_uri = "/" + _aws_quote(bucket)
        query = _canonical_query(params)
        url = f"{self._endpoint_url}{canonical_uri}"
        if query:
            url = f"{url}?{query}"

        current = self._now()
        if not isinstance(current, datetime):
            raise S3InventoryProtocolError("s3_clock_invalid")
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        current = current.astimezone(timezone.utc)
        amz_date = current.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = current.strftime("%Y%m%d")
        host = parsed_endpoint.hostname or ""
        if parsed_endpoint.port is not None:
            default_port = 443 if parsed_endpoint.scheme == "https" else 80
            if parsed_endpoint.port != default_port:
                host = f"{host}:{parsed_endpoint.port}"
        signed_headers = ["host", "x-amz-content-sha256", "x-amz-date"]
        canonical_header_values = {
            "host": host,
            "x-amz-content-sha256": _EMPTY_SHA256,
            "x-amz-date": amz_date,
        }
        if self._credentials.session_token:
            signed_headers.append("x-amz-security-token")
            canonical_header_values["x-amz-security-token"] = self._credentials.session_token
        signed_headers.sort()
        canonical_headers = "".join(
            f"{name}:{canonical_header_values[name]}\n" for name in signed_headers
        )
        signed_headers_text = ";".join(signed_headers)
        canonical_request = "\n".join((
            "GET",
            canonical_uri,
            query,
            canonical_headers,
            signed_headers_text,
            _EMPTY_SHA256,
        ))
        scope = f"{date_stamp}/{self._region}/s3/aws4_request"
        string_to_sign = "\n".join((
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ))
        signature = hmac.new(
            _signing_key(self._credentials.secret_key, date_stamp, self._region),
            string_to_sign.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        headers = {
            "Host": host,
            "x-amz-content-sha256": _EMPTY_SHA256,
            "x-amz-date": amz_date,
            "Authorization": (
                "AWS4-HMAC-SHA256 "
                f"Credential={self._credentials.access_key}/{scope},"
                f"SignedHeaders={signed_headers_text},Signature={signature}"
            ),
        }
        if self._credentials.session_token:
            headers["x-amz-security-token"] = self._credentials.session_token
        response = self._transport.request("GET", url, headers=headers)
        status_code = int(response.status_code)
        if 300 <= status_code < 400:
            raise S3InventoryUnavailable("s3_redirect_rejected")
        if status_code != 200:
            code = _safe_s3_error_code(response.content)
            if status_code == 404 and code == "NoSuchUpload":
                raise _NoSuchUpload("s3_upload_disappeared")
            suffix = f"_{code}" if code else ""
            raise S3InventoryUnavailable(f"s3_request_failed_{status_code}{suffix}")
        return response.content

    def get_bucket_versioning(self, bucket: str, budget: _RequestBudget) -> str:
        """读取桶的版本控制状态并归一化为 enabled/suspended/disabled。"""
        content = self._request(bucket, (("versioning", ""),), budget)
        root = _parse_xml(content, "VersioningConfiguration")
        status = _child_text(root, "Status", strip=True)
        if not status:
            return "disabled"
        normalized = status.lower()
        if normalized not in {"enabled", "suspended"}:
            raise S3InventoryProtocolError("s3_versioning_status_invalid")
        return normalized

    def list_object_versions(
        self,
        bucket: str,
        prefix: str,
        budget: _RequestBudget,
        totals: _InventoryTotals,
    ) -> None:
        """分页拉取对象版本清单并累计聚合统计，校验游标推进与版本去重。"""
        marker = ("", "")
        seen_markers: set[tuple[str, str]] = set()
        while True:
            page_size = budget.page_size()
            params = [
                ("versions", ""),
                ("prefix", prefix),
                ("max-keys", str(page_size)),
            ]
            if marker[0]:
                params.append(("key-marker", marker[0]))
            if marker[1]:
                params.append(("version-id-marker", marker[1]))
            root = _parse_xml(
                self._request(bucket, tuple(params), budget),
                "ListVersionsResult",
            )
            response_marker = (
                _child_text(root, "KeyMarker"),
                _child_text(root, "VersionIdMarker"),
            )
            if response_marker != marker:
                raise S3InventoryProtocolError("s3_response_cursor_mismatch")
            entries = _children(root, "Version")
            delete_markers = _children(root, "DeleteMarker")
            if len(entries) + len(delete_markers) > page_size:
                raise S3InventoryProtocolError("s3_page_size_invalid")
            budget.consume_items(len(entries) + len(delete_markers))
            for entry in entries:
                key = _child_text(entry, "Key", required=True)
                _assert_key_in_prefix(key, prefix)
                version_id = _bounded_identifier(
                    _child_text(entry, "VersionId", required=True),
                    maximum_bytes=2048,
                    error="s3_version_id_invalid",
                )
                identity = (key, version_id)
                if identity in totals.version_identities:
                    raise S3InventoryProtocolError("s3_duplicate_version")
                totals.version_identities.add(identity)
                size = _xml_integer(entry, "Size")
                is_latest = _xml_boolean(entry, "IsLatest")
                totals.version_count += 1
                totals.version_bytes += size
                if is_latest:
                    if key in totals.latest_keys:
                        raise S3InventoryProtocolError("s3_duplicate_latest")
                    totals.latest_keys.add(key)
                    totals.object_count += 1
                    totals.current_object_bytes += size
            for entry in delete_markers:
                key = _child_text(entry, "Key", required=True)
                _assert_key_in_prefix(key, prefix)
                version_id = _bounded_identifier(
                    _child_text(entry, "VersionId", required=True),
                    maximum_bytes=2048,
                    error="s3_version_id_invalid",
                )
                identity = (key, version_id)
                if identity in totals.version_identities:
                    raise S3InventoryProtocolError("s3_duplicate_version")
                totals.version_identities.add(identity)
                is_latest = _xml_boolean(entry, "IsLatest")
                if is_latest:
                    if key in totals.latest_keys:
                        raise S3InventoryProtocolError("s3_duplicate_latest")
                    totals.latest_keys.add(key)
                totals.delete_marker_count += 1
            truncated = _xml_boolean(root, "IsTruncated")
            next_marker = (
                _child_text(root, "NextKeyMarker"),
                _child_text(root, "NextVersionIdMarker"),
            )
            if not truncated:
                if next_marker != ("", ""):
                    raise S3InventoryProtocolError("s3_terminal_cursor_invalid")
                return
            if not next_marker[0] or next_marker == marker or next_marker in seen_markers:
                raise S3InventoryProtocolError("s3_cursor_invalid")
            _assert_key_in_prefix(next_marker[0], prefix)
            if next_marker[1]:
                _bounded_identifier(
                    next_marker[1],
                    maximum_bytes=2048,
                    error="s3_cursor_invalid",
                )
            seen_markers.add(next_marker)
            marker = next_marker

    def list_multipart_uploads(
        self,
        bucket: str,
        prefix: str,
        budget: _RequestBudget,
        totals: _InventoryTotals,
    ) -> None:
        """分页拉取未完成的分片上传清单并累计聚合统计。"""
        marker = ("", "")
        seen_markers: set[tuple[str, str]] = set()
        while True:
            page_size = budget.page_size()
            params = [
                ("uploads", ""),
                ("prefix", prefix),
                ("max-uploads", str(page_size)),
            ]
            if marker[0]:
                params.append(("key-marker", marker[0]))
                params.append(("upload-id-marker", marker[1]))
            root = _parse_xml(
                self._request(bucket, tuple(params), budget),
                "ListMultipartUploadsResult",
            )
            response_marker = (
                _child_text(root, "KeyMarker"),
                _child_text(root, "UploadIdMarker"),
            )
            if response_marker != marker:
                raise S3InventoryProtocolError("s3_response_cursor_mismatch")
            uploads = _children(root, "Upload")
            if len(uploads) > page_size:
                raise S3InventoryProtocolError("s3_page_size_invalid")
            budget.consume_items(len(uploads))
            for upload in uploads:
                key = _child_text(upload, "Key", required=True)
                upload_id = _bounded_identifier(
                    _child_text(upload, "UploadId", required=True),
                    maximum_bytes=2048,
                    error="s3_upload_id_invalid",
                )
                _assert_key_in_prefix(key, prefix)
                identity = (key, upload_id)
                if identity in totals.upload_identities:
                    raise S3InventoryProtocolError("s3_duplicate_upload")
                totals.upload_identities.add(identity)
                totals.multipart_upload_count += 1
                self.list_parts(bucket, key, upload_id, budget, totals)
            truncated = _xml_boolean(root, "IsTruncated")
            next_marker = (
                _child_text(root, "NextKeyMarker"),
                _child_text(root, "NextUploadIdMarker"),
            )
            if not truncated:
                if next_marker != ("", ""):
                    raise S3InventoryProtocolError("s3_terminal_cursor_invalid")
                return
            if (
                not next_marker[0]
                or not next_marker[1]
                or next_marker == marker
                or next_marker in seen_markers
            ):
                raise S3InventoryProtocolError("s3_cursor_invalid")
            _assert_key_in_prefix(next_marker[0], prefix)
            _bounded_identifier(
                next_marker[1],
                maximum_bytes=2048,
                error="s3_cursor_invalid",
            )
            seen_markers.add(next_marker)
            marker = next_marker

    def list_parts(
        self,
        bucket: str,
        key: str,
        upload_id: str,
        budget: _RequestBudget,
        totals: _InventoryTotals,
    ) -> None:
        """分页拉取指定分片上传的分片清单，校验分片序号严格递增并累计统计。"""
        marker = 0
        seen_markers: set[int] = set()
        while True:
            page_size = budget.page_size()
            params = [
                ("uploadId", upload_id),
                ("max-parts", str(page_size)),
            ]
            if marker:
                params.append(("part-number-marker", str(marker)))
            root = _parse_xml(
                self._request(bucket, tuple(params), budget),
                "ListPartsResult",
            )
            if _child_text(root, "Key", required=True) != key:
                raise S3InventoryProtocolError("s3_parts_identity_invalid")
            if _child_text(root, "UploadId", required=True) != upload_id:
                raise S3InventoryProtocolError("s3_parts_identity_invalid")
            response_marker = _child_text(root, "PartNumberMarker", strip=True)
            if marker and response_marker != str(marker):
                raise S3InventoryProtocolError("s3_response_cursor_mismatch")
            parts = _children(root, "Part")
            if len(parts) > page_size:
                raise S3InventoryProtocolError("s3_page_size_invalid")
            budget.consume_items(len(parts))
            last_part_number = marker
            for part in parts:
                part_number = _xml_integer(part, "PartNumber")
                if part_number <= last_part_number or part_number > 10_000:
                    raise S3InventoryProtocolError("s3_part_order_invalid")
                last_part_number = part_number
                size = _xml_integer(part, "Size")
                totals.multipart_part_count += 1
                totals.multipart_bytes += size
            truncated = _xml_boolean(root, "IsTruncated")
            next_text = _child_text(root, "NextPartNumberMarker", strip=True)
            if not truncated:
                if next_text:
                    raise S3InventoryProtocolError("s3_terminal_cursor_invalid")
                return
            if not next_text.isascii() or not next_text.isdigit():
                raise S3InventoryProtocolError("s3_cursor_invalid")
            next_marker = int(next_text)
            if (
                next_marker <= marker
                or next_marker in seen_markers
                or not parts
                or next_marker != last_part_number
            ):
                raise S3InventoryProtocolError("s3_cursor_invalid")
            seen_markers.add(next_marker)
            marker = next_marker


def _safe_s3_error_code(content: bytes) -> str:
    """从错误响应体中尽力提取合法的服务端错误码，失败时返回空串。"""
    try:
        root = _parse_xml(content, "Error")
        code = _child_text(root, "Code", strip=True)
    except S3InventoryError:
        return ""
    return code if _SAFE_ERROR_CODE_RE.fullmatch(code) else ""


class S3InventoryPortAdapter:
    """解析宿主持有的 Secret 凭据并返回一份完整的聚合快照。"""

    def __init__(
        self,
        *,
        egress_definition=None,
        setting_reader=None,
        endpoint_url: str = "",
        secret_port=None,
        transport: _S3Transport | None = None,
        now: Callable[[], datetime] | None = None,
    ):
        """组装 Secret Port、出口策略与传输层，并校验端点来源。

        Raises:
            ValueError: 缺少出口定义或自定义传输层缺少端点时抛出。
        """
        if secret_port is None:
            from src.apps.plugin.core.port_adapters import SecretPortAdapter

            secret_port = SecretPortAdapter()
        self._secret_port = secret_port
        self._now = now
        egress_name = ""
        if egress_definition is not None:
            if isinstance(egress_definition, Mapping):
                egress_name = str(egress_definition.get("name") or "").strip()
            else:
                egress_name = str(egress_definition.name or "").strip()
        self._egress_name = egress_name
        if transport is None:
            if egress_definition is None:
                raise ValueError("s3_egress_definition_required")
            transport = NoRedirectS3Transport(
                egress_definition=egress_definition,
                setting_reader=setting_reader,
            )
            resolved_endpoint = transport.endpoint_url
        else:
            if not endpoint_url:
                raise ValueError("s3_endpoint_required_for_custom_transport")
            resolved_endpoint = _endpoint_url(endpoint_url)
        self._endpoint_url = resolved_endpoint
        self._transport = transport

    def read(self, request: S3InventoryReadRequest) -> S3InventorySnapshot:
        """校验请求归属后解析凭据，执行清单 API 并返回聚合快照。

        分片上传中途消失时自动重试一轮，仍失败则判定清单不稳定。

        Raises:
            PermissionError: 出口不匹配或 Secret 归属不符时抛出。
            S3InventoryUnavailable: 清单读取不稳定或请求失败时抛出。
        """
        if not isinstance(request, S3InventoryReadRequest):
            request = S3InventoryReadRequest(**dict(request or {}))
        if self._egress_name and request.egress != self._egress_name:
            raise PermissionError("s3_egress_mismatch")
        owner, namespace, key = _parse_secret_ref(request.secret_ref)
        if owner != request.plugin_id:
            raise PermissionError("s3_secret_owner_mismatch")
        resolved = self._secret_port.resolve(SecretLookupRequest(
            plugin_id=request.plugin_id,
            namespace=namespace,
            key=key,
        ))
        if str(resolved.plugin_id) != request.plugin_id:
            raise PermissionError("s3_secret_owner_mismatch")
        credentials = _parse_credentials(resolved.value)
        client = S3SigV4Client(
            endpoint_url=self._endpoint_url,
            region=request.region,
            credentials=credentials,
            transport=self._transport,
            now=self._now,
        )
        budget = _RequestBudget(
            max_requests=request.max_pages,
            max_items=request.max_items,
        )
        for attempt in range(2):
            totals = _InventoryTotals()
            try:
                versioning_status = client.get_bucket_versioning(request.bucket, budget)
                client.list_object_versions(
                    request.bucket,
                    request.prefix,
                    budget,
                    totals,
                )
                client.list_multipart_uploads(
                    request.bucket,
                    request.prefix,
                    budget,
                    totals,
                )
            except _NoSuchUpload:
                if attempt == 0:
                    continue
                raise S3InventoryUnavailable("s3_inventory_unstable") from None
            return S3InventorySnapshot(
                versioning_status=versioning_status,
                object_count=totals.object_count,
                current_object_bytes=totals.current_object_bytes,
                version_count=totals.version_count,
                version_bytes=totals.version_bytes,
                delete_marker_count=totals.delete_marker_count,
                multipart_upload_count=totals.multipart_upload_count,
                multipart_part_count=totals.multipart_part_count,
                multipart_bytes=totals.multipart_bytes,
                accounted_bytes=totals.version_bytes + totals.multipart_bytes,
                request_count=budget.request_count,
            )
        raise S3InventoryUnavailable("s3_inventory_unstable")


__all__ = [
    "NoRedirectS3Transport",
    "S3InventoryError",
    "S3InventoryLimitError",
    "S3InventoryPortAdapter",
    "S3InventoryProtocolError",
    "S3InventoryUnavailable",
    "S3SigV4Client",
]
