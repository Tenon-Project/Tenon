"""Select wheel platforms compatible with the preheat target, not the worker."""

import re

from src.apps.plugin.core.packages_capability import _pip_platform_tag


def preheat_platform_tags(platform: str, architecture: str, glibc_version: str | None) -> tuple[str, ...]:
    """Keep the legacy floor unless a Linux target declares its glibc version."""
    legacy = _pip_platform_tag(platform, architecture)
    if glibc_version is None:
        return (legacy,)
    if platform != "linux" or legacy not in {"manylinux2014_x86_64", "manylinux2014_aarch64"}:
        raise ValueError("glibc_version 仅适用于 Linux x86_64 或 aarch64")
    if not isinstance(glibc_version, str) or not re.fullmatch(r"2\.[0-9]{2}", glibc_version):
        raise ValueError("glibc_version 格式应为 2.35")
    minor = int(glibc_version.split(".")[1])
    if minor < 17:
        raise ValueError("glibc_version 不得低于 2.17")
    arch = legacy.removeprefix("manylinux2014_")
    return (*(f"manylinux_2_{floor}_{arch}" for floor in range(minor, 16, -1)), legacy)
