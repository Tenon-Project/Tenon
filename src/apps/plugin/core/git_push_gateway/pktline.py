"""Git pkt-line 编解码与 receive-pack 命令校验。"""
from __future__ import annotations

import re
from dataclasses import dataclass

from src.apps.plugin.core.git_push_gateway.config import GIT_AGENT

#: pkt-line 长度字段最大 4 位十六进制，单条载荷上限 65516 字节。
MAX_PKT_LINE_LENGTH = 65520
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_REF_RE = re.compile(
    r"^refs/heads/"
    r"(?!.*(?:\.\.|@\{|//|(?:^|/)\.))"
    r"(?!.*\.lock(?:/|$))"
    r"[A-Za-z0-9._/-]{1,180}(?<![/.])$"
)
_ZERO_SHA = "0" * 40


class PktLineError(ValueError):
    """pkt-line 或 receive-pack 命令非法。"""


@dataclass(frozen=True, slots=True)
class ReceiveCommand:
    """一条 receive-pack ref 更新命令。"""

    old_sha: str
    new_sha: str
    ref: str


def pkt_line(payload: bytes) -> bytes:
    """把载荷编码成 Git pkt-line。

    Args:
        payload: 不含长度前缀的原始载荷。

    Returns:
        4 位十六进制长度 + 载荷。

    Raises:
        PktLineError: 载荷超过单条 pkt-line 上限。
    """
    if type(payload) is not bytes:
        raise TypeError("pkt-line 载荷必须是 bytes")
    if len(payload) + 4 > MAX_PKT_LINE_LENGTH:
        raise PktLineError("pkt-line 载荷过长")
    return f"{len(payload) + 4:04x}".encode("ascii") + payload


def advertisement_body() -> bytes:
    """返回空仓库的 receive-pack 能力声明。

    第一段是 Smart HTTP 的 service 行；第二段是 zero-id 的
    ``capabilities^{}`` 声明，携带 ``report-status``、``object-format=sha1``。
    """
    service = pkt_line(b"# service=git-receive-pack\n") + b"0000"
    capabilities = (
        b"report-status"
        b" object-format=sha1"
        b" agent=" + GIT_AGENT.encode("ascii")
    )
    ref_line = _ZERO_SHA.encode("ascii") + b" capabilities^{}\x00" + capabilities + b"\n"
    return service + pkt_line(ref_line) + b"0000"


def success_report(ref: str) -> bytes:
    """构造 push 成功的 receive-pack report-status 响应。"""
    return pkt_line(b"unpack ok\n") + pkt_line(f"ok {ref}\n".encode("ascii")) + b"0000"


def error_report(ref: str, message: str) -> bytes:
    """构造 push 失败的 receive-pack report-status 响应。"""
    safe = str(message or "unpack failed").replace("\n", " ").replace("\r", " ")[:200]
    target = ref if _REF_RE.fullmatch(str(ref or "")) else "unknown"
    return (
        pkt_line(f"unpack {safe}\n".encode("utf-8", errors="replace"))
        + pkt_line(f"ng {target} {safe}\n".encode("utf-8", errors="replace"))
        + b"0000"
    )


async def read_pkt_line(read_exactly) -> bytes | None:
    """从异步读取器读取一条 pkt-line；flush-pkt 返回 ``None``。

    Args:
        read_exactly: ``async def (n: int) -> bytes``，必须返回恰好 n 字节。

    Raises:
        PktLineError: 长度字段非法、delimiter/response-end、载荷截断。
    """
    header = await read_exactly(4)
    if header == b"0000":
        return None
    if header in (b"0001", b"0002"):
        raise PktLineError("不支持 protocol v2 delimiter/response-end")
    try:
        length = int(header, 16)
    except ValueError as exc:
        raise PktLineError("pkt-line 长度字段非法") from exc
    if length < 4 or length > MAX_PKT_LINE_LENGTH:
        raise PktLineError("pkt-line 长度越界")
    payload = await read_exactly(length - 4)
    return payload


def parse_receive_commands(payloads: list[bytes]) -> list[ReceiveCommand]:
    """解析 receive-pack 命令列表并做严格边界校验。

    Args:
        payloads: flush-pkt 之前的 pkt-line 载荷。

    Returns:
        解析后的命令列表（调用方仍应限制为单条）。

    Raises:
        PktLineError: 命令格式、SHA 或 ref 非法。
    """
    if not payloads:
        raise PktLineError("缺少 receive-pack 命令")
    commands: list[ReceiveCommand] = []
    for index, raw in enumerate(payloads):
        line = raw.replace(b"\r\n", b"\n").rstrip(b"\n")
        if index == 0 and b"\x00" in line:
            line = line.split(b"\x00", 1)[0]
        try:
            text = line.decode("ascii")
        except UnicodeDecodeError as exc:
            raise PktLineError("receive-pack 命令不是 ASCII") from exc
        parts = text.split(" ")
        if len(parts) != 3:
            raise PktLineError("receive-pack 命令字段数非法")
        old_sha, new_sha, ref = parts
        if not _SHA1_RE.fullmatch(old_sha) or not _SHA1_RE.fullmatch(new_sha):
            raise PktLineError("receive-pack SHA 必须是 40 位小写 hex")
        if not _REF_RE.fullmatch(ref):
            raise PktLineError("仅支持 refs/heads/*")
        commands.append(ReceiveCommand(old_sha=old_sha, new_sha=new_sha, ref=ref))
    if len(commands) != 1:
        raise PktLineError("单次 push 仅支持一个 ref")
    command = commands[0]
    if command.old_sha != _ZERO_SHA:
        raise PktLineError("只接受新建 ref（old_sha 必须全 0）")
    if command.new_sha == _ZERO_SHA:
        raise PktLineError("不支持删除 ref")
    return commands


__all__ = [
    "MAX_PKT_LINE_LENGTH",
    "PktLineError",
    "ReceiveCommand",
    "advertisement_body",
    "error_report",
    "parse_receive_commands",
    "pkt_line",
    "read_pkt_line",
    "success_report",
]
