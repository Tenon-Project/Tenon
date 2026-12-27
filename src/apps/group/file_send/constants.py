"""集群文件分发的常量与哈希校验工具。"""
import re


SHA256_HEX_PATTERN = r"^[a-fA-F0-9]{64}$"
SHA256_HEX_RE = re.compile(SHA256_HEX_PATTERN)


def is_valid_sha256_hex(value: str | None) -> bool:
    """判断字符串是否为合法的 SHA-256 十六进制哈希。"""
    return bool(value and SHA256_HEX_RE.fullmatch(value))
