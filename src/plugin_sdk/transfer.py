"""沙箱插件的公共传输契约。

插件沙箱禁止 ``threading`` / ``subprocess`` / ``socket``，插件因此无法自行
实现并行下载、断点续传与重试。该契约把这些能力收敛到宿主：插件只描述
「要下载哪些地址、写到哪个对象键」，由宿主在自有传输线程池内完成分块并行、
断点跳过、失败重试与完整性校验。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit

_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,160}$")
_AUTH_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._~-]{0,31}$")

MAX_TRANSFER_SOURCES = 512
MAX_TRANSFER_CONCURRENCY = 16
MAX_TRANSFER_SEGMENT_BYTES = 64 * 1024 * 1024
MIN_TRANSFER_SEGMENT_BYTES = 1024 * 1024
MAX_TRANSFER_RETRIES = 10
MAX_TRANSFER_DEADLINE_SECONDS = 3600
DEFAULT_TRANSFER_SEGMENT_BYTES = 16 * 1024 * 1024


def _required_name(value: object, field_name: str) -> str:
    """校验必需命名标识。

    Args:
        value: 原始值。
        field_name: 用于错误信息的字段名。

    Returns:
        规范化后的名称。
    """
    normalized = str(value or "").strip()
    if not _NAME_RE.fullmatch(normalized):
        raise ValueError(f"{field_name} 格式非法")
    return normalized


def _safe_url(value: object) -> str:
    """校验下载地址不含内嵌凭据与片段。

    Args:
        value: 原始地址。

    Returns:
        规范化后的地址。
    """
    normalized = str(value or "").strip()
    parsed = urlsplit(normalized)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError("url 必须是无内嵌凭据的 HTTP/HTTPS 地址")
    return normalized


def _object_key(value: object) -> str:
    """校验插件命名空间内的目标对象键。

    Args:
        value: 原始对象键。

    Returns:
        规范化后的对象键；绝对路径与上跳段一律拒绝。
    """
    normalized = str(value or "").strip()
    if (
        not normalized
        or len(normalized) > 500
        or normalized.startswith("/")
        or "\\" in normalized
        or any(part in {"", ".", ".."} for part in normalized.split("/"))
    ):
        raise ValueError("destination_key 必须是非空相对对象键")
    return normalized


@dataclass(slots=True)
class TransferSource:
    """单个待下载文件。

    Attributes:
        url: 远端下载地址。
        destination_key: 目标对象键，相对插件存储命名空间。
        size_bytes: 远端声明的大小；为 0 时由宿主按响应 Content-Length 推断。
        sha256: 期望的内容摘要；非空时下载完成后强制核对。
        expected_etag: 期望的远端 ETag，用于断点续传一致性校验。
    """

    url: str
    destination_key: str
    size_bytes: int = 0
    sha256: str = ""
    expected_etag: str = ""

    def __post_init__(self) -> None:
        """校验并规范化下载地址、对象键、大小与摘要字段。"""
        self.url = _safe_url(self.url)
        self.destination_key = _object_key(self.destination_key)
        size = int(self.size_bytes or 0)
        if size < 0:
            raise ValueError("size_bytes 不能为负")
        self.size_bytes = size
        digest = str(self.sha256 or "").strip().lower()
        if digest and not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("sha256 必须是 64 位小写十六进制")
        self.sha256 = digest
        self.expected_etag = str(self.expected_etag or "").strip()

    @classmethod
    def parse(cls, payload: object) -> "TransferSource":
        """从映射载荷构造来源。

        Args:
            payload: 插件传入的字典。

        Returns:
            校验后的来源。

        Raises:
            ValueError: 字段集合未知或类型非法。
        """
        allowed = {"url", "destination_key", "size_bytes", "sha256", "expected_etag"}
        if not isinstance(payload, dict) or not set(payload) <= allowed:
            raise ValueError("transfer source 字段非法")
        if "url" not in payload or "destination_key" not in payload:
            raise ValueError("transfer source 缺少 url 或 destination_key")
        return cls(
            url=str(payload["url"]),
            destination_key=str(payload["destination_key"]),
            size_bytes=payload.get("size_bytes") or 0,
            sha256=str(payload.get("sha256") or ""),
            expected_etag=str(payload.get("expected_etag") or ""),
        )


@dataclass(slots=True)
class TransferRequest:
    """批量并行下载请求。

    Attributes:
        plugin_id: 调用插件，由宿主注入，插件不得自报。
        egress: 命名出口名称，必须在插件清单中声明。
        sources: 待下载文件列表。
        secret_ref: 可选的宿主 Secret 引用，用于注入认证头。
        authorization_scheme: 与 ``secret_ref`` 配套的认证方案。
        concurrency: 并发下载的文件数上限。
        segment_bytes: 单文件内部分块并行的粒度。
        max_retries: 单个分块的最大重试次数。
        resume: 是否跳过已存在的目标分块与已完成文件。
        deadline_seconds: 整体传输期限。
    """

    plugin_id: str
    egress: str
    sources: tuple[TransferSource, ...]
    secret_ref: str = ""
    authorization_scheme: str = "Bearer"
    concurrency: int = 4
    segment_bytes: int = DEFAULT_TRANSFER_SEGMENT_BYTES
    max_retries: int = 5
    resume: bool = True
    deadline_seconds: int = 1800
    extra_headers: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        """校验请求字段并规范化并发、分块、重试与认证头配置。"""
        self.plugin_id = _required_name(self.plugin_id, "plugin_id")
        self.egress = _required_name(self.egress, "egress")
        if not self.sources:
            raise ValueError("sources 不能为空")
        if len(self.sources) > MAX_TRANSFER_SOURCES:
            raise ValueError(f"sources 最多 {MAX_TRANSFER_SOURCES} 项")
        concurrency = int(self.concurrency)
        if concurrency < 1 or concurrency > MAX_TRANSFER_CONCURRENCY:
            raise ValueError(f"concurrency 必须在 1..{MAX_TRANSFER_CONCURRENCY}")
        self.concurrency = concurrency
        segment_bytes = int(self.segment_bytes)
        if segment_bytes < MIN_TRANSFER_SEGMENT_BYTES or segment_bytes > MAX_TRANSFER_SEGMENT_BYTES:
            raise ValueError(
                f"segment_bytes 必须在 {MIN_TRANSFER_SEGMENT_BYTES}..{MAX_TRANSFER_SEGMENT_BYTES}"
            )
        self.segment_bytes = segment_bytes
        retries = int(self.max_retries)
        if retries < 0 or retries > MAX_TRANSFER_RETRIES:
            raise ValueError(f"max_retries 必须在 0..{MAX_TRANSFER_RETRIES}")
        self.max_retries = retries
        deadline = int(self.deadline_seconds)
        if deadline < 1 or deadline > MAX_TRANSFER_DEADLINE_SECONDS:
            raise ValueError(f"deadline_seconds 必须在 1..{MAX_TRANSFER_DEADLINE_SECONDS}")
        self.deadline_seconds = deadline
        self.resume = bool(self.resume)
        secret_ref = str(self.secret_ref or "").strip()
        if secret_ref and not secret_ref.startswith("plugin-secret://"):
            raise ValueError("secret_ref 格式非法")
        self.secret_ref = secret_ref
        scheme = str(self.authorization_scheme or "").strip()
        if secret_ref and not _AUTH_SCHEME_RE.fullmatch(scheme):
            raise ValueError("authorization_scheme 格式非法")
        self.authorization_scheme = scheme
        normalized_headers: list[tuple[str, str]] = []
        for raw_name, raw_value in tuple(self.extra_headers or ()):
            name = str(raw_name or "").strip()
            value = str(raw_value or "")
            if (
                not name
                or name.casefold() in {"authorization", "cookie", "proxy-authorization"}
                or "\r" in value
                or "\n" in value
            ):
                raise ValueError("extra_headers 包含不允许的认证或换行内容")
            normalized_headers.append((name, value))
        self.extra_headers = tuple(normalized_headers)

    @classmethod
    def parse(cls, payload: object, *, plugin_id: str) -> "TransferRequest":
        """从映射载荷构造请求，插件身份由宿主注入。

        Args:
            payload: 插件传入的字典。
            plugin_id: 宿主解析出的可信插件身份。

        Returns:
            校验后的请求。

        Raises:
            ValueError: 字段集合未知或类型非法。
        """
        allowed = {
            "egress", "sources", "secret_ref", "authorization_scheme",
            "concurrency", "segment_bytes", "max_retries", "resume",
            "deadline_seconds", "extra_headers",
        }
        if not isinstance(payload, dict):
            raise ValueError("transfer request 必须是对象")
        unknown = set(payload) - allowed
        if unknown:
            raise ValueError(f"transfer request 包含未知字段: {sorted(unknown)}")
        raw_sources = payload.get("sources")
        if not isinstance(raw_sources, (list, tuple)):
            raise ValueError("sources 必须是列表")
        headers = payload.get("extra_headers") or ()
        if not isinstance(headers, (list, tuple)):
            raise ValueError("extra_headers 必须是列表")
        parsed_headers: list[tuple[str, str]] = []
        for item in headers:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise ValueError("extra_headers 每项必须是二元组")
            parsed_headers.append((str(item[0]), str(item[1])))
        return cls(
            plugin_id=plugin_id,
            egress=str(payload.get("egress") or ""),
            sources=tuple(TransferSource.parse(item) for item in raw_sources),
            secret_ref=str(payload.get("secret_ref") or ""),
            authorization_scheme=str(payload.get("authorization_scheme") or "Bearer"),
            concurrency=payload.get("concurrency", 4),
            segment_bytes=payload.get("segment_bytes", DEFAULT_TRANSFER_SEGMENT_BYTES),
            max_retries=payload.get("max_retries", 5),
            resume=payload.get("resume", True),
            deadline_seconds=payload.get("deadline_seconds", 1800),
            extra_headers=tuple(parsed_headers),
        )


@dataclass(frozen=True, slots=True)
class TransferOutcome:
    """单个来源的传输结果。

    Attributes:
        destination_key: 目标对象键。
        state: ``completed`` / ``skipped`` / ``failed``。
        size_bytes: 实际写入字节数。
        sha256: 宿主计算的内容摘要。
        attempts: 实际重试次数。
        error: 失败原因，成功时为空。
    """

    destination_key: str
    state: str
    size_bytes: int = 0
    sha256: str = ""
    attempts: int = 0
    error: str = ""


@dataclass(frozen=True, slots=True)
class TransferResult:
    """批量传输的汇总结果。

    Attributes:
        outcomes: 每个来源的结果，顺序与请求一致。
        bytes_written: 本次实际写入的总字节数。
        failed_count: 失败来源数量。
    """

    outcomes: tuple[TransferOutcome, ...]
    bytes_written: int
    failed_count: int

    def payload(self) -> dict[str, object]:
        """序列化为可跨沙箱边界传输的字典。

        Returns:
            含 outcomes 与统计值的字典。
        """
        return {
            "outcomes": [
                {
                    "destination_key": item.destination_key,
                    "state": item.state,
                    "size_bytes": item.size_bytes,
                    "sha256": item.sha256,
                    "attempts": item.attempts,
                    "error": item.error,
                }
                for item in self.outcomes
            ],
            "bytes_written": self.bytes_written,
            "failed_count": self.failed_count,
        }


class TransferPort(Protocol):
    """宿主并行传输端口。"""

    def download(self, request: TransferRequest) -> TransferResult:
        """执行批量并行下载。

        Args:
            request: 已通过校验的传输请求。

        Returns:
            每个来源的结果与汇总统计。
        """

