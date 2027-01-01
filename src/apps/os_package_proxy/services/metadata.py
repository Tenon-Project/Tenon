"""软件包索引的流式 IO、大小边界与共同记录类型。"""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import BinaryIO
import zstandard

from .routing import components

_SHA = re.compile(r"[0-9a-fA-F]{64}")
MAX_EXPANDED = 2 * 1024**3
MAX_LINE = 256 * 1024
MAX_RECORD = 2 * 1024**2


class InvalidMetadata(ValueError):
    """元数据超出契约，整个代次不得发布。"""


def digest(value: str) -> str:
    """只接受完整 SHA256，不接受算法降级。"""
    if not _SHA.fullmatch(value):
        raise InvalidMetadata("索引缺少有效 SHA256")
    return value.lower()


def length(value: str) -> int:
    """解析包或索引大小，不接受浮点、负数或超限值。"""
    if not re.fullmatch(r"[0-9]{1,16}", value):
        raise InvalidMetadata("索引中的文件大小无效")
    return int(value)


class _Limited(io.RawIOBase):
    """解压输出按块设限，读取前不把索引全装入内存。"""

    def __init__(self, stream: BinaryIO, limit: int) -> None:
        self.stream, self.left = stream, limit

    def readable(self) -> bool:
        return True

    def readinto(self, buf: bytearray) -> int:
        block = self.stream.read(min(len(buf), self.left + 1, 65536))
        if len(block) > self.left:
            raise InvalidMetadata("元数据解压后超出上限")
        self.left -= len(block)
        buf[:len(block)] = block
        return len(block)


class _XZReader(io.RawIOBase):
    """限制 XZ 字典内存，拒绝截断和额外未校验的成员。"""

    def __init__(self, raw: BinaryIO):
        self.raw = raw
        self.decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=128*1024**2)

    def readable(self) -> bool:
        return True

    def readinto(self, buf: bytearray) -> int:
        while not self.decoder.eof:
            block = self.raw.read(65536) if self.decoder.needs_input else b""
            if self.decoder.needs_input and not block:
                raise InvalidMetadata("XZ 索引被截断")
            try:
                data = self.decoder.decompress(block, max_length=len(buf))
            except lzma.LZMAError as exc:
                raise InvalidMetadata("XZ 索引无效或超过内存上限") from exc
            if data:
                buf[:len(data)] = data
                return len(data)
        if self.decoder.unused_data or self.raw.read(1):
            raise InvalidMetadata("XZ 索引含额外成员")
        return 0


@contextmanager
def open_index(raw: BinaryIO, path: str, *, limit: int=MAX_EXPANDED) -> Iterator[BinaryIO]:
    """解压索引流，由调用者管理底层对象；按读取量限制输出。"""
    if path.endswith(".xz"):
        stream = io.BufferedReader(_XZReader(raw))
    elif path.endswith(".bz2"):
        stream = bz2.BZ2File(raw)
    elif path.endswith(".gz"):
        stream = gzip.GzipFile(fileobj=raw)
    elif path.endswith((".zst",".zstd")):
        stream = zstandard.ZstdDecompressor(max_window_size=8192).stream_reader(raw, closefd=False)
    else:
        stream = raw
    try:
        with io.BufferedReader(_Limited(stream,limit),buffer_size=65536) as bounded:
            yield bounded
    finally:
        if stream is not raw:
            stream.close()


def records(raw: BinaryIO) -> Iterator[dict[str,str]]:
    """流式解析 Deb822，单行、段落、字段均有界。"""
    values: dict[str,str] = {}
    key = ""
    size = 0
    while chunk := raw.readline(MAX_LINE+1):
        if len(chunk)>MAX_LINE:
            raise InvalidMetadata("索引字段过长")
        line = chunk.decode("utf-8").rstrip("\r\n")
        if not line:
            if values:
                yield values
            values,key,size = {}, "", 0
            continue
        size += len(chunk)
        if size > MAX_RECORD:
            raise InvalidMetadata("索引记录过大")
        if line[0] in (" ","\t") and key:
            values[key] += "\n"+line[1:]
        else:
            key,sep,value=line.partition(":")
            if not sep or not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,64}",key) or key.lower() in values:
                raise InvalidMetadata("索引字段格式无效")
            key=key.lower()
            values[key]=value.strip()
    if values:
        yield values


@dataclass(frozen=True)
class IndexFile:
    """顶层签名清单中的次级文件及其授权摘要。"""

    path: str
    sha256: str
    size: int
    kind: str


@dataclass(frozen=True)
class Package:
    """可寻址的单个软件包及依赖声明。"""

    name: str
    version: str
    arch: str
    path: str
    sha256: str
    size: int
    requires: tuple[str,...]
    provides: tuple[str,...]
    security: bool = False
    rpm_details: dict | None = None

    def __post_init__(self) -> None:
        components(self.path)
        if not self.name or len(self.name)>255 or not self.version or len(self.version)>255 or not self.arch or len(self.arch)>32:
            raise InvalidMetadata("包名称、版本或架构无效")
        digest(self.sha256)
        if self.size<0:
            raise InvalidMetadata("包大小无效")
