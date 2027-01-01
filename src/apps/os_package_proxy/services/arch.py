"""APT/RPM 与 Linux 之间显式的架构名称映射。"""
from typing import Literal
import re

RepoFormat = Literal["apt", "yum", "apk"]
_ARCH = {
    "amd64": ("amd64", "x86_64"), "x86_64": ("amd64", "x86_64"),
    "arm64": ("arm64", "aarch64"), "aarch64": ("arm64", "aarch64"),
    "loong64": ("loong64", "loongarch64"), "loongarch64": ("loong64", "loongarch64"),
}


def architecture(value: str, repo_format: RepoFormat) -> str:
    """按仓库格式返回规范架构；未知架构不猜测。"""
    if repo_format=="apk":
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,46}",value):raise ValueError("APK 架构无效")
        return {"amd64":"x86_64","arm64":"aarch64","loong64":"loongarch64"}.get(value,value)
    if repo_format not in ("apt", "yum") or value not in _ARCH:
        raise ValueError("不支持的软件仓库格式或架构")
    return _ARCH[value][0 if repo_format == "apt" else 1]
