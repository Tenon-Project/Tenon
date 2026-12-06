import re


SHA256_HEX_PATTERN = r"^[a-fA-F0-9]{64}$"
SHA256_HEX_RE = re.compile(SHA256_HEX_PATTERN)


def is_valid_sha256_hex(value: str | None) -> bool:
    return bool(value and SHA256_HEX_RE.fullmatch(value))
