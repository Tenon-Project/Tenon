"""面向短时效 Runtime 能力票据的通用 ML-DSA-87 签名器。"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey


RUNTIME_TICKET_VERSION = "wrt2"
RUNTIME_TICKET_DOMAIN_SEPARATOR = b"tenon.runtime.ticket.v2\x00"
RUNTIME_TICKET_MAX_PAYLOAD_BYTES = 4096


def _b64encode(value: bytes) -> str:
    """URL 安全 base64 编码（去掉尾部 ``=`` 填充）。"""
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _canonical_json(payload: Mapping[str, object]) -> bytes:
    """将载荷序列化为规范化 JSON 字节（键排序、紧凑分隔、禁 NaN）。

    Args:
        payload: 票据声明映射。

    Returns:
        ASCII 编码的规范化 JSON 字节。

    Raises:
        ValueError: 声明不可序列化或超过 4096 字节上限。
    """
    try:
        encoded = json.dumps(
            dict(payload),
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as error:
        raise ValueError("Runtime ticket claims are not canonical JSON") from error
    if len(encoded) > RUNTIME_TICKET_MAX_PAYLOAD_BYTES:
        raise ValueError("Runtime ticket payload is too large")
    return encoded


def ticket_signing_input(key_id: str, encoded_payload: str) -> bytes:
    """构造票据的 ML-DSA 签名输入：域分隔符 + 版本.key_id.载荷编码。

    Args:
        key_id: 密钥标识（非空、≤64 字符、ASCII 字母数字与 ``_-``）。
        encoded_payload: base64 编码后的载荷。

    Returns:
        参与签名的字节串。

    Raises:
        ValueError: key_id 或载荷编码非法。
    """
    if (
        not isinstance(key_id, str)
        or not key_id
        or len(key_id) > 64
        or any(
            not (character.isascii() and (character.isalnum() or character in "_-"))
            for character in key_id
        )
    ):
        raise ValueError("Runtime ticket key id is invalid")
    if not isinstance(encoded_payload, str) or not encoded_payload:
        raise ValueError("Runtime ticket payload encoding is invalid")
    return RUNTIME_TICKET_DOMAIN_SEPARATOR + (
        f"{RUNTIME_TICKET_VERSION}.{key_id}.{encoded_payload}"
    ).encode("ascii")


class GatewayTicketIssuer:
    """对已完成校验的 Runtime 声明映射进行签名，不感知业务领域。"""

    def __init__(self, key_id: str, private_key: MLDSA87PrivateKey) -> None:
        """初始化票据签发器并校验密钥类型与 key_id 合法性。

        Args:
            key_id: 密钥标识。
            private_key: ML-DSA-87 私钥。

        Raises:
            TypeError: 私钥类型不是 MLDSA87PrivateKey。
            ValueError: key_id 非法。
        """
        if not isinstance(private_key, MLDSA87PrivateKey):
            raise TypeError("private_key must be an MLDSA87PrivateKey")
        ticket_signing_input(key_id, "e30")
        self._key_id = key_id
        self._private_key = private_key

    def issue(self, claims: Mapping[str, object]) -> str:
        """对声明映射签发 ML-DSA-87 票据字符串。

        Args:
            claims: 已完成校验的声明映射。

        Returns:
            ``版本.key_id.载荷编码.签名`` 形态的票据字符串。

        Raises:
            ValueError: 声明不是 Mapping 或规范化 JSON 超限。
        """
        if not isinstance(claims, Mapping):
            raise ValueError("Runtime ticket claims must be an object")
        encoded_payload = _b64encode(_canonical_json(claims))
        signature = self._private_key.sign(
            ticket_signing_input(self._key_id, encoded_payload)
        )
        return (
            f"{RUNTIME_TICKET_VERSION}.{self._key_id}."
            f"{encoded_payload}.{_b64encode(signature)}"
        )


__all__ = [
    "GatewayTicketIssuer",
    "RUNTIME_TICKET_DOMAIN_SEPARATOR",
    "RUNTIME_TICKET_MAX_PAYLOAD_BYTES",
    "RUNTIME_TICKET_VERSION",
    "ticket_signing_input",
]
