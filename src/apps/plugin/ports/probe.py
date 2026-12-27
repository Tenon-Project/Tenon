"""探测端口（ProbePort）：插件可提交的中性外部探测能力。

插件沙箱永久屏蔽 ``socket`` / ``subprocess`` / ``threading``，且没有可解锁的
权限（见 ``apps.plugin.permissions.get_blocked_modules_for_permissions``）。
因此 HTTP / TCP / ICMP / DNS / TLS 这类需要真实网络套接字的探测不能由插件
自己发起，只能由宿主执行后把结果回传。

设计要点（AGENTS.md）：

- 所有跨层 DTO 都是冻结 ``dataclass``，插件无法就地改写宿主返回值。
- 宿主按出口声明校验初始目标的主机和端口，解析地址时不按 IP 归属过滤。
- 探测在宿主侧执行，插件拿到的只有结论（状态码、耗时、错误类别、证书摘要
  和截断后的响应体前缀），拿不到套接字、DNS 记录全集或凭据。
- 每次探测都受超时与并发上限约束，避免插件用大量慢目标拖垮宿主。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol


#: 受支持的探测类型。
VALID_PROBE_KINDS: frozenset[str] = frozenset({"http", "tcp", "ping", "dns", "tls"})

#: 受支持的 DNS 记录类型。
VALID_DNS_RECORD_TYPES: frozenset[str] = frozenset({"A", "AAAA", "CNAME", "MX", "NS", "TXT"})

#: 探测失败的结构化原因，供调用方做告警分类而不必解析人类可读消息。
VALID_PROBE_ERROR_KINDS: frozenset[str] = frozenset({
    "none",
    "target_blocked",
    "dns_failure",
    "connect_failure",
    "timeout",
    "tls_failure",
    "status_mismatch",
    "keyword_mismatch",
    "response_too_large",
    "unsupported",
    "internal_error",
})

MAX_PROBE_TIMEOUT_MS = 30_000
MIN_PROBE_TIMEOUT_MS = 100
MAX_PROBE_REDIRECTS = 3
MAX_PROBE_HEADERS = 20
MAX_PROBE_HEADER_KEY_CHARS = 128
MAX_PROBE_HEADER_VALUE_CHARS = 1024
MAX_PROBE_BODY_PREVIEW_CHARS = 500


@dataclass(frozen=True)
class ProbeCertificate:
    """证书摘要（TLS）；只暴露判定到期所需的公开字段。"""

    subject: str
    issuer: str
    not_before_epoch: int | None
    not_after_epoch: int | None
    days_remaining: int | None
    serial_number: str = ""

    def __post_init__(self) -> None:
        """校验证书摘要字段类型。"""
        for name, value in (
            ("subject", self.subject),
            ("issuer", self.issuer),
            ("serial_number", self.serial_number),
        ):
            if not isinstance(value, str):
                raise ValueError(f"ProbeCertificate.{name} 必须是字符串")
        for name, value in (
            ("not_before_epoch", self.not_before_epoch),
            ("not_after_epoch", self.not_after_epoch),
            ("days_remaining", self.days_remaining),
        ):
            if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
                raise ValueError(f"ProbeCertificate.{name} 必须是整数或 None")


@dataclass(frozen=True)
class ProbeTarget:
    """一次探测的目标。

    ``host`` 可以是域名或 IP 字面量；``scheme`` 只对 ``http`` 有意义。
    ``expected_status`` 为空表示接受任意 2xx。
    """

    kind: Literal["http", "tcp", "ping", "dns", "tls"]
    host: str
    port: int | None = None
    path: str = "/"
    scheme: Literal["http", "https"] = "https"

    def __post_init__(self) -> None:
        """校验探测目标字段合法性。"""
        if not isinstance(self.kind, str) or self.kind not in VALID_PROBE_KINDS:
            raise ValueError(f"ProbeTarget.kind 必须是 {sorted(VALID_PROBE_KINDS)} 之一")
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("ProbeTarget.host 不能为空")
        if len(self.host) > 253:
            raise ValueError("ProbeTarget.host 超过 253 字符")
        if self.port is not None:
            if isinstance(self.port, bool) or not isinstance(self.port, int):
                raise ValueError("ProbeTarget.port 必须是整数或 None")
            if not 1 <= self.port <= 65535:
                raise ValueError("ProbeTarget.port 必须位于 1..65535")
        if not isinstance(self.path, str) or not self.path.startswith("/"):
            raise ValueError("ProbeTarget.path 必须以 / 开头")
        if not isinstance(self.scheme, str) or self.scheme not in {"http", "https"}:
            raise ValueError("ProbeTarget.scheme 必须是 http 或 https")


@dataclass(frozen=True)
class ProbeOptions:
    """探测的可选行为。

    ``custom_headers`` 是键值对元组；宿主会丢弃跨源重定向时的凭据类请求头。
    """

    timeout_ms: int = 10_000
    follow_redirects: bool = True
    verify_tls: bool = True
    expected_status: tuple[int, ...] = ()
    keyword: str = ""
    keyword_invert: bool = False
    custom_headers: tuple[tuple[str, str], ...] = ()
    dns_server: str = ""
    dns_record_type: str = "A"

    def __post_init__(self) -> None:
        """校验探测选项字段合法性。"""
        if isinstance(self.timeout_ms, bool) or not isinstance(self.timeout_ms, int):
            raise ValueError("ProbeOptions.timeout_ms 必须是整数")
        if not MIN_PROBE_TIMEOUT_MS <= self.timeout_ms <= MAX_PROBE_TIMEOUT_MS:
            raise ValueError(
                f"ProbeOptions.timeout_ms 必须位于 "
                f"{MIN_PROBE_TIMEOUT_MS}..{MAX_PROBE_TIMEOUT_MS}"
            )
        for name, value in (
            ("follow_redirects", self.follow_redirects),
            ("verify_tls", self.verify_tls),
            ("keyword_invert", self.keyword_invert),
        ):
            if not isinstance(value, bool):
                raise ValueError(f"ProbeOptions.{name} 必须是布尔值")
        if not isinstance(self.expected_status, tuple):
            raise ValueError("ProbeOptions.expected_status 必须是元组")
        for code in self.expected_status:
            if isinstance(code, bool) or not isinstance(code, int):
                raise ValueError("ProbeOptions.expected_status 元素必须是整数")
            if not 100 <= code <= 599:
                raise ValueError("ProbeOptions.expected_status 元素必须位于 100..599")
        if not isinstance(self.keyword, str):
            raise ValueError("ProbeOptions.keyword 必须是字符串")
        if len(self.keyword) > MAX_PROBE_BODY_PREVIEW_CHARS:
            raise ValueError(
                f"ProbeOptions.keyword 不得超过 {MAX_PROBE_BODY_PREVIEW_CHARS} 字符"
            )
        if not isinstance(self.custom_headers, tuple):
            raise ValueError("ProbeOptions.custom_headers 必须是元组")
        if len(self.custom_headers) > MAX_PROBE_HEADERS:
            raise ValueError(f"ProbeOptions.custom_headers 不得超过 {MAX_PROBE_HEADERS} 项")
        for item in self.custom_headers:
            if (
                not isinstance(item, tuple)
                or len(item) != 2
                or not isinstance(item[0], str)
                or not isinstance(item[1], str)
            ):
                raise ValueError("ProbeOptions.custom_headers 元素必须是 (str, str) 二元组")
            if not item[0].strip():
                raise ValueError("ProbeOptions.custom_headers 键不能为空")
            if len(item[0]) > MAX_PROBE_HEADER_KEY_CHARS:
                raise ValueError("ProbeOptions.custom_headers 键过长")
            if len(item[1]) > MAX_PROBE_HEADER_VALUE_CHARS:
                raise ValueError("ProbeOptions.custom_headers 值过长")
        if not isinstance(self.dns_server, str):
            raise ValueError("ProbeOptions.dns_server 必须是字符串")
        if not isinstance(self.dns_record_type, str):
            raise ValueError("ProbeOptions.dns_record_type 必须是字符串")
        if self.dns_record_type.upper() not in VALID_DNS_RECORD_TYPES:
            raise ValueError(
                f"ProbeOptions.dns_record_type 必须是 {sorted(VALID_DNS_RECORD_TYPES)} 之一"
            )

    @property
    def timeout_seconds(self) -> float:
        """把毫秒超时换算为秒，便于 requests / socket 直接使用。"""
        return self.timeout_ms / 1000.0


@dataclass(frozen=True)
class ProbeResult:
    """一次探测的结论。

    ``ok`` 表示目标在本次探测中被判定为可用；``error_kind`` 给出结构化原因，
    便于调用方做告警分类。``detail`` 是脱敏后的短文本，不包含请求头或凭据。
    """

    ok: bool
    kind: str
    latency_ms: float = 0.0
    status_code: int | None = None
    error_kind: str = "none"
    error_message: str = ""
    body_preview: str = ""
    certificate: ProbeCertificate | None = None
    dns_records: tuple[str, ...] = ()
    final_url: str = ""

    def __post_init__(self) -> None:
        """校验探测结果字段合法性。"""
        if not isinstance(self.ok, bool):
            raise ValueError("ProbeResult.ok 必须是布尔值")
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise ValueError("ProbeResult.kind 不能为空")
        if isinstance(self.latency_ms, bool) or not isinstance(self.latency_ms, (int, float)):
            raise ValueError("ProbeResult.latency_ms 必须是数值")
        if self.latency_ms < 0:
            raise ValueError("ProbeResult.latency_ms 不能为负")
        if self.status_code is not None:
            if isinstance(self.status_code, bool) or not isinstance(self.status_code, int):
                raise ValueError("ProbeResult.status_code 必须是整数或 None")
        if not isinstance(self.error_kind, str) or self.error_kind not in VALID_PROBE_ERROR_KINDS:
            raise ValueError(
                f"ProbeResult.error_kind 必须是 {sorted(VALID_PROBE_ERROR_KINDS)} 之一"
            )
        if not isinstance(self.error_message, str):
            raise ValueError("ProbeResult.error_message 必须是字符串")
        if not isinstance(self.body_preview, str):
            raise ValueError("ProbeResult.body_preview 必须是字符串")
        if len(self.body_preview) > MAX_PROBE_BODY_PREVIEW_CHARS:
            raise ValueError("ProbeResult.body_preview 超过长度上限")
        if self.certificate is not None and not isinstance(self.certificate, ProbeCertificate):
            raise ValueError("ProbeResult.certificate 必须是 ProbeCertificate 或 None")
        if not isinstance(self.dns_records, tuple):
            raise ValueError("ProbeResult.dns_records 必须是元组")
        for item in self.dns_records:
            if not isinstance(item, str):
                raise ValueError("ProbeResult.dns_records 元素必须是字符串")
        if not isinstance(self.final_url, str):
            raise ValueError("ProbeResult.final_url 必须是字符串")


class ProbeAccessDenied(PermissionError):
    """插件未声明探测权限，或目标落在其出口白名单之外。"""


@dataclass(frozen=True)
class ProbeRequest:
    """批量探测请求，``egress`` 指定网络出口名称。"""

    requests: tuple[tuple[ProbeTarget, ProbeOptions], ...] = field(default=())

    def __post_init__(self) -> None:
        """校验批量探测请求元素类型。"""
        if not isinstance(self.requests, tuple):
            raise ValueError("ProbeRequest.requests 必须是元组")
        for item in self.requests:
            if (
                not isinstance(item, tuple)
                or len(item) != 2
                or not isinstance(item[0], ProbeTarget)
                or not isinstance(item[1], ProbeOptions)
            ):
                raise ValueError("ProbeRequest.requests 元素必须是 (ProbeTarget, ProbeOptions)")


class ProbePort(Protocol):
    """宿主执行外部探测的能力接口。"""

    def probe(
        self,
        plugin_id: str,
        target: ProbeTarget,
        options: ProbeOptions | None = None,
        *,
        egress: str = "",
    ) -> ProbeResult:
        """对单个目标执行一次探测。

        Args:
            plugin_id: 调用插件 ID，由宿主注入用于审计与出口解析。
            target: 探测目标。
            options: 探测选项；``None`` 表示使用宿主默认值。
            egress: 插件 manifest 中声明的网络出口名；空表示不走出口白名单。

        Returns:
            探测结论。

        Raises:
            ProbeAccessDenied: 插件缺少 ``plugin.probe.execute`` 权限，
                或目标不在所声明出口的允许范围内。
        """
        ...


__all__ = [
    "ProbePort",
    "ProbeAccessDenied",
    "ProbeRequest",
    "ProbeTarget",
    "ProbeOptions",
    "ProbeResult",
    "ProbeCertificate",
    "VALID_PROBE_KINDS",
    "VALID_DNS_RECORD_TYPES",
    "VALID_PROBE_ERROR_KINDS",
    "MAX_PROBE_TIMEOUT_MS",
    "MIN_PROBE_TIMEOUT_MS",
    "MAX_PROBE_REDIRECTS",
    "MAX_PROBE_HEADERS",
    "MAX_PROBE_BODY_PREVIEW_CHARS",
]
