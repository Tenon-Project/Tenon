"""Generic Ed25519 signer for short-lived Runtime capability tokens."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


RUNTIME_TICKET_VERSION = "wrt1"
RUNTIME_TICKET_DOMAIN_SEPARATOR = b"tenon.runtime.ticket.v1\x00"
RUNTIME_TICKET_MAX_PAYLOAD_BYTES = 4096


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _canonical_json(payload: Mapping[str, object]) -> bytes:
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
    """Sign an already validated Runtime claim mapping without domain knowledge."""

    def __init__(self, key_id: str, private_key: Ed25519PrivateKey) -> None:
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("private_key must be an Ed25519PrivateKey")
        ticket_signing_input(key_id, "e30")
        self._key_id = key_id
        self._private_key = private_key

    def issue(self, claims: Mapping[str, object]) -> str:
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
