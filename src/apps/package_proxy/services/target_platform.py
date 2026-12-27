"""按预热目标（而非 worker 本机）选择兼容的 wheel 平台标签。"""

import re

from src.apps.plugin.core.packages_capability import _pip_platform_tag


def preheat_platform_tags(platform: str, architecture: str, glibc_version: str | None) -> tuple[str, ...]:
    """生成预热目标的 wheel 平台标签序列。

    未声明 glibc 版本时仅保留兼容基线；Linux x86_64/aarch64 目标
    声明 glibc 后按声明版本向下展开 manylinux 标签（基线兜底）。

    Args:
        platform: 目标平台（如 linux）。
        architecture: 目标架构（如 x86_64）。
        glibc_version: 目标 glibc 版本（如 2.35；None 表示未声明）。

    Returns:
        平台标签元组（声明版本优先，兼容基线兜底）。

    Raises:
        ValueError: 非 Linux 目标声明 glibc，或版本格式/下限非法。
    """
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
