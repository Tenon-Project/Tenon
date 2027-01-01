"""按已登记平台资料选择源组；无匹配和冲突均不退回公网。"""
from __future__ import annotations

import re
from dataclasses import dataclass
from src.apps.os_package_proxy.models import RepoGroup, RepoGroupRule
from .arch import RepoFormat, architecture


@dataclass(frozen=True)
class SystemProfile:
    """已采集的节点平台属性。"""

    linux_id: str
    version_id: str
    version_codename: str
    architecture: str
    package_manager: str
    openwrt_target: str=""
    openwrt_arch: str=""
    kernel_vermagic: str=""


class NoMatch(ValueError):
    """未配置该节点可用的软件源。"""


class AmbiguousMatch(ValueError):
    """存在多个同优先级的不同源组。"""


def matches(rule: RepoGroupRule, node: SystemProfile, fmt: RepoFormat) -> bool:
    """版本仅允许精确值或单个尾缀星号，不解释正则。"""
    if rule.package_manager and rule.package_manager != node.package_manager:
        return False
    if rule.linux_id and rule.linux_id != node.linux_id:
        return False
    if rule.architecture and architecture(rule.architecture, fmt) != architecture(node.architecture, fmt):
        return False
    pattern = rule.version_pattern
    if not pattern:
        return True
    if not re.fullmatch(r"[A-Za-z0-9_.-]+\*?", pattern):
        raise ValueError("版本匹配规则无效")
    values = (node.version_id, node.version_codename)
    return any(v.startswith(pattern[:-1]) for v in values) if pattern.endswith("*") else pattern in values


def select_group(node: SystemProfile) -> RepoGroup:
    """按启用规则选择源组，同优先级冲突显式报错。"""
    if node.package_manager not in ("apt", "apt-get", "dnf", "dnf5", "yum", "apk"):
        raise NoMatch("未支持的包管理器")
    fmt: RepoFormat = "apt" if node.package_manager in ("apt", "apt-get") else "apk" if node.package_manager=="apk" else "yum"
    architecture(node.architecture, fmt)
    family = "debian" if fmt == "apt" else node.linux_id.lower() if fmt=="apk" else "rhel"
    if family not in ("debian","rhel","alpine","openwrt"):raise NoMatch("无法识别的 APK 系统")
    rules = RepoGroupRule.objects.filter(enabled=True, group__enabled=True, group__os_family=family)
    chosen: RepoGroupRule | None = None
    for rule in rules.select_related("group").order_by("priority", "pk").iterator(chunk_size=128):
        if chosen and chosen.priority < rule.priority:
            break
        if matches(rule, node, fmt):
            if chosen and chosen.group_id != rule.group_id:
                raise AmbiguousMatch("同优先级规则命中不同仓库组")
            chosen = rule
    if chosen:
        return chosen.group
    default = RepoGroup.objects.filter(os_family=family, enabled=True, is_default_for_family=True).first()
    if default is None:
        raise NoMatch("未匹配到软件源")
    return default
