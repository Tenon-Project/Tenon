"""「shell 命令」风险评估器。

原 ``core/approval`` 的规则评估器迁入 Guard，配置沿用终端审计的危险命令
开关；模式语义按方案映射为 off / warn / block / ai。
"""
from __future__ import annotations

import re
from collections.abc import Mapping

from src.apps.core.guard.config import get_shell_mode
from src.apps.core.guard.contracts import DangerSpan, GuardKindSpec, Risk, RiskFinding
from src.apps.setting.services.settings_reader import get_settings_values
from src.util.logger import Log

# (正则, 风险, 分类)
DANGER_PATTERNS: tuple[tuple[str, Risk, str], ...] = (
    (r"\brm\s+(-[rfv]*\s+)*(?=/|~|\.\.|/)", Risk.CRITICAL, "系统毁灭"),
    (r"\bmkfs\b", Risk.CRITICAL, "系统毁灭"),
    (r"\bdd\s+.*of=/dev/[sh]d", Risk.CRITICAL, "系统毁灭"),
    (r">\s*/dev/sd[a-z]", Risk.CRITICAL, "系统毁灭"),
    (r"\bshutdown\b", Risk.CRITICAL, "系统毁灭"),
    (r"\breboot\b", Risk.HIGH, "系统毁灭"),
    (r"\binit\s+[06]", Risk.CRITICAL, "系统毁灭"),
    (r"\bhalt\b", Risk.CRITICAL, "系统毁灭"),
    (r"\bpoweroff\b", Risk.CRITICAL, "系统毁灭"),
    (r"\bchmod\s+(-[Rf]*\s+)*777\b", Risk.HIGH, "权限安全"),
    (r"\bchmod\s+(-[Rf]*\s+)*000\b", Risk.HIGH, "权限安全"),
    (r"\bchown\s+(-[Rf]*\s+)*root\b", Risk.MEDIUM, "权限安全"),
    (r"\buseradd\b", Risk.MEDIUM, "权限安全"),
    (r"\buserdel\b", Risk.HIGH, "权限安全"),
    (r"\busermod\b", Risk.MEDIUM, "权限安全"),
    (r"\bpasswd\b", Risk.MEDIUM, "权限安全"),
    (r"\bvisudo\b", Risk.HIGH, "权限安全"),
    (r"\bsudo\s", Risk.MEDIUM, "权限安全"),
    (r"\biptables\s+-F\b", Risk.CRITICAL, "网络安全"),
    (r"\bfirewall-cmd\b", Risk.HIGH, "网络安全"),
    (r"\bufw\s+(disable|reset)\b", Risk.CRITICAL, "网络安全"),
    (r"\bnc\s+.*-[el]", Risk.HIGH, "网络安全"),
    (r"\bncat\b.*--listen", Risk.HIGH, "网络安全"),
    (r"\bssh-keygen\b", Risk.MEDIUM, "网络安全"),
    (r"\btcpdump\b", Risk.MEDIUM, "网络安全"),
    (r"\bapt\s+(remove|purge)\b", Risk.MEDIUM, "包管理"),
    (r"\byum\s+(remove|erase)\b", Risk.MEDIUM, "包管理"),
    (r"\bdnf\s+(remove|erase)\b", Risk.MEDIUM, "包管理"),
    (r"\bpacman\s+-R\b", Risk.MEDIUM, "包管理"),
    (r"\brpm\s+-e\b", Risk.MEDIUM, "包管理"),
    (r"\bsystemctl\s+(stop|disable|mask)\b", Risk.MEDIUM, "服务管理"),
    (r"\bservice\s+\w+\s+stop\b", Risk.MEDIUM, "服务管理"),
    (r"\bkill\s+-9\s+1\b", Risk.CRITICAL, "进程管理"),
    (r"\bkillall\b", Risk.HIGH, "进程管理"),
    (r"\bpkill\b", Risk.MEDIUM, "进程管理"),
    (r"\b(fdisk|parted|gdisk)\b", Risk.HIGH, "磁盘操作"),
    (r"\bmount\b.*\b/dev/\b", Risk.MEDIUM, "磁盘操作"),
    (r"\bumount\b", Risk.MEDIUM, "磁盘操作"),
    (r"\bfsck\b", Risk.HIGH, "磁盘操作"),
    (r"\bmv\s+.*\s+/(etc|usr|var|boot|bin|sbin)\b", Risk.HIGH, "文件系统"),
    (r"\bcp\s+.*\s+/(etc|usr|var|boot|bin|sbin)\b", Risk.MEDIUM, "文件系统"),
    (r"\bsed\s+-[ie].*\s+/(etc|usr|var|boot)\b", Risk.MEDIUM, "文件系统"),
    (r"\btee\s+/(etc|usr|var)\b", Risk.MEDIUM, "文件系统"),
    (r"/etc/(passwd|shadow|sudoers|ssh)", Risk.HIGH, "文件系统"),
    (r"\bcrontab\s+-[re]\b", Risk.HIGH, "定时任务"),
    (r"\bat\b", Risk.LOW, "定时任务"),
    (r"\bdocker\s+(rm|stop|kill|pause)\b", Risk.MEDIUM, "容器操作"),
    (r"\bdocker\s+system\s+prune\b", Risk.HIGH, "容器操作"),
    (r"\bkubectl\s+delete\b", Risk.MEDIUM, "容器操作"),
    (r"\bkubectl\s+drain\b", Risk.HIGH, "容器操作"),
    (r"\bcurl\b.*\|\s*(ba)?sh", Risk.CRITICAL, "数据泄露"),
    (r"\bwget\b.*\|\s*(ba)?sh", Risk.CRITICAL, "数据泄露"),
    (r"\bnc\s+.*\d+.*\|", Risk.CRITICAL, "数据泄露"),
    (r"\bpython[23]?\s+-c\s+.*import\s+(socket|subprocess)", Risk.HIGH, "数据泄露"),
    (r"\bfind\s+.*-exec\s+.*\b", Risk.HIGH, "提权"),
    (r"\bchmod\s+.*\+s\b", Risk.CRITICAL, "提权"),
    (r"\bchattr\s+.*\+i\b", Risk.HIGH, "提权"),
)

_COMPILED = tuple(
    (re.compile(pattern, re.IGNORECASE | re.DOTALL), risk, category)
    for pattern, risk, category in DANGER_PATTERNS
)

_MODES = frozenset({"off", "warn", "block", "ai"})


def shell_from_payload(payload: Mapping[str, object]) -> str:
    """从常见 payload 字段提取命令文本。"""
    for field in ("shell", "command", "cmd"):
        value = payload.get(field)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def assess_shell(kind: GuardKindSpec, payload: Mapping[str, object]) -> RiskFinding | None:
    """评估命令风险；无命中或评估器关闭时返回 None。"""
    shell = shell_from_payload(payload)
    if not shell:
        return None
    mode = get_shell_mode()
    if mode not in _MODES or mode == "off":
        return None

    highest = Risk.NONE
    matched_text = ""
    categories: list[str] = []
    normalized = _normalize(shell)
    for pattern, risk, category in _COMPILED:
        if pattern.search(normalized):
            categories.append(category)
            if risk > highest:
                highest = risk
                matched_text = pattern.pattern
    custom = _custom_patterns()
    for pattern, risk in custom:
        if pattern.search(normalized):
            categories.append("自定义规则")
            if risk > highest:
                highest = risk
                matched_text = pattern.pattern

    ai_explanation = ""
    if mode == "ai":
        ai_risk, ai_categories, ai_explanation = _assess_ai(shell)
        if ai_risk > highest:
            highest = ai_risk
            matched_text = "LLM 语义评估"
        categories.extend(ai_categories)

    if highest == Risk.NONE:
        return None
    if mode == "warn" and highest > Risk.LOW:
        highest = Risk.LOW
    if matched_text == "LLM 语义评估":
        explanation = ai_explanation or "LLM 判定命令存在风险"
    else:
        explanation = f"命令命中危险规则：{matched_text}"
        if ai_explanation:
            explanation = f"{explanation}；LLM：{ai_explanation}"
    return RiskFinding(
        assessor_id="shell.command",
        risk=highest,
        explanation=explanation,
        categories=tuple(dict.fromkeys(categories)),
        metadata={"matched_pattern": matched_text, "mode": mode},
    )


def _assess_ai(shell: str) -> tuple[Risk, list[str], str]:
    """调用 LLM 语义评估并把分数映射为风险等级。"""
    from src.apps.core.guard.shell.ai_assessor import AIAssessor

    try:
        assessor = AIAssessor.from_guard_settings()
        if assessor is None:
            return Risk.NONE, [], ""
        result = assessor.assess(shell)
    except Exception as exc:
        Log.warning(f"AI 命令风险评估失败，按规则结果处理: {exc}")
        return Risk.NONE, [], ""
    if result.error:
        Log.warning(f"AI 命令风险评估失败，按规则结果处理: {result.error}")
        return Risk.NONE, [], ""
    score = float(result.risk_score)
    high_cutoff = max(0.6, float(assessor.threshold))
    if score >= 0.85:
        risk = Risk.CRITICAL
    elif score >= high_cutoff:
        risk = Risk.HIGH
    elif score >= 0.4:
        risk = Risk.MEDIUM
    elif score > 0.0:
        risk = Risk.LOW
    else:
        risk = Risk.NONE
    return risk, list(result.risk_categories), str(result.explanation)[:500]


def find_danger_spans(shell: str) -> tuple[DangerSpan, ...]:
    """扫描命令文本中的危险片段并返回字符范围。"""
    if not shell:
        return ()
    candidates: list[tuple[int, int, Risk, str]] = []
    for pattern, risk, category in _COMPILED:
        for match in pattern.finditer(shell):
            if match.end() > match.start():
                candidates.append((match.start(), match.end(), risk, category))
    for pattern, risk in _custom_patterns():
        for match in pattern.finditer(shell):
            if match.end() > match.start():
                candidates.append((match.start(), match.end(), risk, "自定义规则"))
    best_by_range: dict[tuple[int, int], tuple[Risk, str]] = {}
    for start, end, risk, category in candidates:
        key = (start, end)
        existing = best_by_range.get(key)
        if existing is None or risk > existing[0]:
            best_by_range[key] = (risk, category)
    return tuple(
        DangerSpan(start=start, end=end, reason=category)
        for (start, end), (_risk, category) in sorted(best_by_range.items())
    )


def _normalize(shell: str) -> str:
    """归一化换行与空白，降低规则绕过面。"""
    return re.sub(r"\s+", " ", shell.replace("\\\n", " ")).strip()


def _custom_patterns() -> tuple[tuple[re.Pattern[str], Risk], ...]:
    """读取终端审计自定义列表并编译。"""
    try:
        values = get_settings_values(
            (
                "terminal_audit.disable_command_list",
                "terminal_audit.danger_command_list",
                "terminal_audit.warn_command_list",
            )
        )
    except Exception as exc:
        Log.warning(f"读取终端审计命令列表失败: {exc}")
        return ()
    result: list[tuple[re.Pattern[str], Risk]] = []
    for key, risk in (
        ("terminal_audit.disable_command_list", Risk.CRITICAL),
        ("terminal_audit.danger_command_list", Risk.HIGH),
        ("terminal_audit.warn_command_list", Risk.LOW),
    ):
        text = str(values.get(key) or "")
        for line in text.splitlines():
            pattern = line.strip()
            if not pattern:
                continue
            try:
                result.append((re.compile(pattern, re.IGNORECASE | re.DOTALL), risk))
            except re.error as exc:
                Log.warning(f"忽略无效命令规则 {key}: {exc}")
    return tuple(result)
