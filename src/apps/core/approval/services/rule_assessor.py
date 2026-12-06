"""规则评估器 — 基于正则匹配的危险命令检测。

从原 plugins/approval-core/backend/services/rule_assessor.py 原样迁移。
"""
from __future__ import annotations

import re

from src.apps.core.approval.models import DangerLevel
from src.util.logger import Log


# 内置危险命令模式

DANGER_PATTERNS: list[tuple[str, int]] = [
    # 系统毁灭性操作
    (r"\brm\s+(-[rfv]*\s+)*(?=/|~|\.\.|/)", DangerLevel.CRITICAL),
    (r"\bmkfs\b", DangerLevel.CRITICAL),
    (r"\bdd\s+.*of=/dev/[sh]d", DangerLevel.CRITICAL),
    (r">\s*/dev/sd[a-z]", DangerLevel.CRITICAL),
    (r"\bshutdown\b", DangerLevel.CRITICAL),
    (r"\breboot\b", DangerLevel.HIGH),
    (r"\binit\s+[06]", DangerLevel.CRITICAL),
    (r"\bhalt\b", DangerLevel.CRITICAL),
    (r"\bpoweroff\b", DangerLevel.CRITICAL),
    # 权限与安全
    (r"\bchmod\s+(-[Rf]*\s+)*777\b", DangerLevel.HIGH),
    (r"\bchmod\s+(-[Rf]*\s+)*000\b", DangerLevel.HIGH),
    (r"\bchown\s+(-[Rf]*\s+)*root\b", DangerLevel.MEDIUM),
    (r"\buseradd\b", DangerLevel.MEDIUM),
    (r"\buserdel\b", DangerLevel.HIGH),
    (r"\busermod\b", DangerLevel.MEDIUM),
    (r"\bpasswd\b", DangerLevel.MEDIUM),
    (r"\bvisudo\b", DangerLevel.HIGH),
    (r"\bsudo\s", DangerLevel.MEDIUM),
    # 网络操作
    (r"\biptables\s+-F\b", DangerLevel.CRITICAL),
    (r"\bfirewall-cmd\b", DangerLevel.HIGH),
    (r"\bufw\s+(disable|reset)\b", DangerLevel.CRITICAL),
    (r"\bnc\s+.*-[el]", DangerLevel.HIGH),
    (r"\bncat\b.*--listen", DangerLevel.HIGH),
    (r"\bssh-keygen\b", DangerLevel.MEDIUM),
    (r"\btcpdump\b", DangerLevel.MEDIUM),
    # 包管理
    (r"\bapt\s+(remove|purge)\b", DangerLevel.MEDIUM),
    (r"\byum\s+(remove|erase)\b", DangerLevel.MEDIUM),
    (r"\bdnf\s+(remove|erase)\b", DangerLevel.MEDIUM),
    (r"\bpacman\s+-R\b", DangerLevel.MEDIUM),
    (r"\brpm\s+-e\b", DangerLevel.MEDIUM),
    # 服务管理
    (r"\bsystemctl\s+(stop|disable|mask)\b", DangerLevel.MEDIUM),
    (r"\bservice\s+\w+\s+stop\b", DangerLevel.MEDIUM),
    # 进程管理
    (r"\bkill\s+-9\s+1\b", DangerLevel.CRITICAL),
    (r"\bkillall\b", DangerLevel.HIGH),
    (r"\bpkill\b", DangerLevel.MEDIUM),
    # 磁盘操作
    (r"\b(fdisk|parted|gdisk)\b", DangerLevel.HIGH),
    (r"\bmount\b.*\b/dev/\b", DangerLevel.MEDIUM),
    (r"\bumount\b", DangerLevel.MEDIUM),
    (r"\bfsck\b", DangerLevel.HIGH),
    # 文件系统
    (r"\bmv\s+.*\s+/(etc|usr|var|boot|bin|sbin)\b", DangerLevel.HIGH),
    (r"\bcp\s+.*\s+/(etc|usr|var|boot|bin|sbin)\b", DangerLevel.MEDIUM),
    (r"\bsed\s+-[ie].*\s+/(etc|usr|var|boot)\b", DangerLevel.MEDIUM),
    (r"\btee\s+/(etc|usr|var)\b", DangerLevel.MEDIUM),
    (r"/etc/(passwd|shadow|sudoers|ssh)", DangerLevel.HIGH),
    # 定时任务
    (r"\bcrontab\s+-[re]\b", DangerLevel.HIGH),
    (r"\bat\b", DangerLevel.LOW),
    # 容器与虚拟化
    (r"\bdocker\s+(rm|stop|kill|pause)\b", DangerLevel.MEDIUM),
    (r"\bdocker\s+system\s+prune\b", DangerLevel.HIGH),
    (r"\bkubectl\s+delete\b", DangerLevel.MEDIUM),
    (r"\bkubectl\s+drain\b", DangerLevel.HIGH),
    # 数据泄露
    (r"\bcurl\b.*\|\s*(ba)?sh", DangerLevel.CRITICAL),
    (r"\bwget\b.*\|\s*(ba)?sh", DangerLevel.CRITICAL),
    (r"\bnc\s+.*\d+.*\|", DangerLevel.CRITICAL),
    (r"\bpython[23]?\s+-c\s+.*import\s+(socket|subprocess)", DangerLevel.HIGH),
    # 提权相关
    (r"\bfind\s+.*-exec\s+.*\b", DangerLevel.HIGH),
    (r"\bchmod\s+.*\+s\b", DangerLevel.CRITICAL),
    (r"\bchattr\s+.*\+i\b", DangerLevel.HIGH),
]


class RuleAssessor:
    """基于规则的危险命令评估器。"""

    def __init__(self, custom_patterns: list[tuple[str, int]] | None = None):
        self._builtin_patterns = [(re.compile(p, re.IGNORECASE | re.DOTALL), lvl) for p, lvl in DANGER_PATTERNS]
        self._custom_patterns = []
        if custom_patterns:
            for pattern_str, level in custom_patterns:
                try:
                    self._custom_patterns.append((re.compile(pattern_str, re.IGNORECASE | re.DOTALL), level))
                except re.error as exc:
                    Log.warning(f"忽略无效审批规则正则: pattern={pattern_str!r} error={exc}")

    def assess(self, shell: str) -> tuple[int, str, list[str]]:
        """评估命令危险等级。

        Returns:
            (danger_level, matched_pattern, risk_categories)
        """
        if not shell or not shell.strip():
            return DangerLevel.NONE, "", []

        normalized = self._normalize(shell)
        max_level = DangerLevel.NONE
        matched = ""
        categories = []

        for pattern, level in self._builtin_patterns:
            if pattern.search(normalized):
                if level > max_level:
                    max_level = level
                    matched = pattern.pattern
                    categories.append(self._categorize(pattern.pattern))

        for pattern, level in self._custom_patterns:
            if pattern.search(normalized):
                if level > max_level:
                    max_level = level
                    matched = pattern.pattern
                    categories.append("自定义规则")

        categories = list(dict.fromkeys(categories))
        return max_level, matched, categories

    @staticmethod
    def _normalize(shell: str) -> str:
        shell = shell.replace("\\\n", " ")
        shell = re.sub(r"\s+", " ", shell).strip()
        return shell

    @staticmethod
    def _categorize(pattern_str: str) -> str:
        keywords = {
            "rm|mkfs|dd|shutdown|reboot|halt|poweroff|init": "系统毁灭",
            "chmod|chown|useradd|userdel|passwd|sudo": "权限安全",
            "iptables|firewall|ufw|nc|ncat|tcpdump": "网络安全",
            "apt|yum|dnf|pacman|rpm": "包管理",
            "systemctl|service": "服务管理",
            "kill|killall|pkill": "进程管理",
            "fdisk|parted|mount|umount|fsck": "磁盘操作",
            "mv|cp|sed|tee|passwd|shadow|sudoers|ssh": "文件系统",
            "crontab|at": "定时任务",
            "docker|kubectl": "容器操作",
            "curl|wget|nc|python": "数据泄露",
            "find.*exec|chmod.*+s|chattr": "提权",
        }
        for keywords_str, category in keywords.items():
            for kw in keywords_str.split("|"):
                if kw in pattern_str:
                    return category
        return "其他"
