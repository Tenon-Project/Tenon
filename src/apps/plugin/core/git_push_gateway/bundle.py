"""Git bundle v2 头部与流式写入抽象。"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_REF_RE = re.compile(
    r"^refs/heads/"
    r"(?!.*(?:\.\.|@\{|//|(?:^|/)\.))"
    r"(?!.*\.lock(?:/|$))"
    r"[A-Za-z0-9._/-]{1,180}(?<![/.])$"
)


@dataclass(frozen=True, slots=True)
class BundleResult:
    """multipart 完成后返回的 bundle 元数据。"""

    size_bytes: int
    sha256: str


class BundleSink(Protocol):
    """数据面写入 bundle 的最小接口（S3 multipart / 测试假实现）。"""

    @property
    def bytes_written(self) -> int:
        """已写入 bundle 的字节数。"""
        ...

    async def start(self, *, ref: str, commit: str) -> None:
        """开始一次写入。"""
        ...

    async def write(self, data: bytes) -> None:
        """追加一段 bundle 字节。"""
        ...

    async def finish(self) -> BundleResult:
        """完成写入并返回大小/摘要。"""
        ...

    async def abort(self) -> None:
        """中止写入并清理已创建的资源。"""
        ...


def bundle_header(ref: str, commit: str) -> bytes:
    """生成标准 Git bundle v2 头部。

    Args:
        ref: 形如 ``refs/heads/main``。
        commit: 40 位小写 SHA-1。

    Returns:
        ``# v2 git bundle\\n<commit> <ref>\\n\\n``。

    Raises:
        ValueError: ref 或 commit 非法。
    """
    if not _REF_RE.fullmatch(str(ref or "")):
        raise ValueError("bundle ref 非法")
    if not _SHA1_RE.fullmatch(str(commit or "")):
        raise ValueError("bundle commit 非法")
    return f"# v2 git bundle\n{commit} {ref}\n\n".encode("ascii")


__all__ = ["BundleResult", "BundleSink", "bundle_header"]
