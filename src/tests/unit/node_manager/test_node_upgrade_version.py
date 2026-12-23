from __future__ import annotations

import pytest

from src.apps.node_manager.services.node_installer.artifacts import is_upgrade_available


@pytest.mark.parametrize(
    ("current_version", "latest_version", "expected"),
    [
        ("", "1.2.3", True),
        (None, "1.2.3", True),
        ("unknown", "1.2.3", True),
        ("UNKNOWN", "1.2.3", True),
        ("vunknown", "1.2.3", True),
        ("VUNKNOWN", "v1.2.3", True),
        ("unknown", "unknown", False),
        ("vunknown", "vunknown", False),
        ("unknown", "", False),
        ("1.2.3", "", False),
        ("1.2.3", "unknown", False),
        ("1.2.3", "1.2.3", False),
        ("v1.2.3", "1.2.3", False),
        ("1.2.3", "1.2.4", True),
        ("1.2.4", "1.2.3", False),
    ],
)
def test_is_upgrade_available_handles_unknown_and_empty_versions(
    current_version: str | None,
    latest_version: str | None,
    expected: bool,
) -> None:
    assert is_upgrade_available(current_version, latest_version) is expected
