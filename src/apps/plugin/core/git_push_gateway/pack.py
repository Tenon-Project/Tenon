"""对 Git PACK 流做轻量完整性校验（不解析对象内容）。"""
from __future__ import annotations

import hashlib
import struct


class PackError(ValueError):
    """当 PACK 头或 trailer 非法时抛出。"""


class PackVerifier:
    """流式校验 ``PACK`` 头与 20 字节 SHA-1 trailer。

    SHA-1 是 Git PACK wire format 的固定 trailer，不承担安全签名职责；
    这里显式使用 ``usedforsecurity=False``，其余摘要（bundle 完整性）统一用
    SHA-256。内存只保留 12 字节 PACK 头、20 字节 trailer 与一个 SHA-1 状态，
    与 pack 大小无关。对象闭包/连通性仍由 Git 客户端保证；这里负责拒绝截断、
    错包和不是 PACK 的数据。
    """

    def __init__(self) -> None:
        """初始化流式校验器状态（头部缓冲、尾部缓冲与摘要）。"""
        self._header = bytearray()
        self._tail = bytearray()
        # Git PACK v2 trailer 固定为 SHA-1，属 wire format，不用于安全签名。
        self._sha = hashlib.sha1(usedforsecurity=False)  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
        self._header_parsed = False
        self._total_bytes = 0
        self.version = 0
        self.object_count = 0

    @property
    def total_bytes(self) -> int:
        """已喂入的 PACK 字节数（含头与 trailer）。"""
        return self._total_bytes

    def feed(self, data: bytes) -> None:
        """喂入一段 PACK 字节。

        Args:
            data: 连续 PACK 流的一段。

        Raises:
            PackError: PACK 头非法。
        """
        if not data:
            return
        self._total_bytes += len(data)
        if not self._header_parsed:
            need = 12 - len(self._header)
            self._header.extend(data[:need])
            data = data[need:]
            if len(self._header) < 12:
                return
            self._parse_header()
            self._hash_payload(bytes(self._header))
            self._header_parsed = True
        if data:
            self._hash_payload(data)

    def _parse_header(self) -> None:
        """解析 12 字节 PACK 头。"""
        if bytes(self._header[:4]) != b"PACK":
            raise PackError("不是 Git PACK 流")
        version, count = struct.unpack(">II", bytes(self._header[4:12]))
        if version not in (2, 3):
            raise PackError(f"不支持的 PACK 版本: {version}")
        if count <= 0:
            raise PackError("PACK 不包含对象")
        self.version = int(version)
        self.object_count = int(count)

    def _hash_payload(self, data: bytes) -> None:
        """把除最后 20 字节外的数据送入 SHA-1，尾部留作 trailer。"""
        self._tail.extend(data)
        if len(self._tail) <= 20:
            return
        cut = len(self._tail) - 20
        self._sha.update(self._tail[:cut])
        del self._tail[:cut]

    def finish(self) -> None:
        """结束校验并比对 trailer。

        Raises:
            PackError: PACK 截断、无 header 或 SHA-1 trailer 不匹配。
        """
        if not self._header_parsed:
            raise PackError("PACK 头不完整")
        if self._total_bytes < 32:
            raise PackError("PACK 数据不完整")
        if len(self._tail) != 20:
            raise PackError("PACK trailer 不完整")
        expected = bytes(self._tail)
        actual = self._sha.digest()
        if actual != expected:
            raise PackError("PACK SHA-1 trailer 不匹配")


__all__ = ["PackError", "PackVerifier"]
