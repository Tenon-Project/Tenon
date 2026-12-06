from __future__ import annotations

import base64
import struct

import pytest

from backend.settings_validation import validate_public_endpoint_settings


def _key_data() -> str:
    algorithm = b"ssh-ed25519"
    return base64.b64encode(
        struct.pack(">I", len(algorithm))
        + algorithm
        + struct.pack(">I", 32)
        + bytes(range(32))
    ).decode("ascii")


def _request(**changes):
    values = {
        "public_url": "https://panel.example.test/",
        "public_url_style": "base_path",
        "public_base_path": "/plugins/training",
        "ssh_domain": "panel.example.test",
        "ssh_port": 443,
        "ssh_known_hosts": (
            f"[panel.example.test]:443 ssh-ed25519 {_key_data()}\n"
        ),
    }
    values.update(changes)
    return {
        "values": values,
        "changed_keys": sorted(changes or {"ssh_port": 443}),
        "actor_user_id": 7,
    }


def test_public_endpoint_settings_accept_only_standard_shared_ssh_port() -> None:
    assert validate_public_endpoint_settings(_request()) == {"valid": True}
    with pytest.raises(ValueError, match="443"):
        validate_public_endpoint_settings(_request(ssh_port=2222))


def test_public_endpoint_settings_uses_deployment_path_when_base_path_is_blank(
    monkeypatch,
) -> None:
    monkeypatch.setenv("GITEA_PUBLIC_BASE_PATH", "/plugins/training")

    assert validate_public_endpoint_settings(
        _request(public_base_path="")
    ) == {"valid": True}


def test_public_endpoint_settings_reject_known_host_identity_drift() -> None:
    with pytest.raises(ValueError, match="主机公钥"):
        validate_public_endpoint_settings(_request(
            ssh_known_hosts=(
                f"[other.example.test]:443 ssh-ed25519 {_key_data()}\n"
            )
        ))


@pytest.mark.parametrize(
    "public_url",
    (
        "http://panel.example.test/",
        "https://panel.example.test:8443/",
        "https://user@panel.example.test/",
    ),
)
def test_public_endpoint_settings_reject_unsafe_public_url(public_url: str) -> None:
    with pytest.raises(ValueError):
        validate_public_endpoint_settings(_request(public_url=public_url))
