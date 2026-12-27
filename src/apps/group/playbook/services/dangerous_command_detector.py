"""危险命令检测器 —— 使用正则黑名单识别破坏性 Shell 命令。

设计原则：
- 不区分大小写（命令本身大小写敏感，但用户脚本可能混合大小写）
- 多行脚本逐行检测
- 注释行（以 # 开头）和 echo 字符串中的命令名不应误报
- 模式严格匹配“命令位置”而非任意子串
- 返回所有匹配项，调用方按需汇总
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class MatchResult:
    """单个危险命令匹配结果。

    Attributes:
        pattern_id: 模式标识符（如 'rm_rf_root'）
        pattern_name: 模式可读名称（中文）
        matched_line: 命中的命令行原文
        matched_text: 命中的具体子串
    """
    pattern_id: str
    pattern_name: str
    matched_line: str
    matched_text: str


# 每个模式描述一类危险命令；正则应匹配“命令位置”（命令前缀或在 sudo/分号后）。
#
# 关键设计：
# - `_CMD_PREFIX` 匹配命令位置：行首、sudo 后、分号/&&/|| 后
# - 不匹配 echo/printf 字符串内容（要求命令前不能跟引号）
# - 不匹配注释行（注释行在分行时整行剔除）

# 命令位置前缀：行首或常见命令分隔符之后；后面不能直接跟引号或字母数字
_CMD_PREFIX = r"(?:^|(?<=[;&|])|(?<=\bsudo\s)|(?<=\bsudo\s\s))\s*"


def _build_patterns() -> list[tuple[str, str, re.Pattern[str]]]:
    """构建危险命令正则模式列表。

    Returns:
        由 (pattern_id, pattern_name, compiled_regex) 组成的列表。
    """
    patterns: list[tuple[str, str, re.Pattern[str]]] = []

    # rm -rf / —— 递归强制根删除
    # 匹配：rm 后跟一个或多个标志（包含 r 和可选 f），路径恰为 /
    # 安全：rm -rf /tmp/x 不匹配（路径必须是 / 后跟空格或行尾）
    patterns.append((
        "rm_rf_root",
        "递归删除根目录",
        re.compile(
            _CMD_PREFIX + r"rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*\s+|-r\s+)(?:-[a-zA-Z]+\s+)*/(?:\s|$)",
            re.IGNORECASE | re.MULTILINE,
        ),
    ))

    # mkfs —— 文件系统格式化
    # 匹配：mkfs 或 mkfs.* 作为命令
    patterns.append((
        "mkfs",
        "文件系统格式化",
        re.compile(
            _CMD_PREFIX + r"mkfs(?:\.[a-zA-Z0-9]+)?\b",
            re.IGNORECASE | re.MULTILINE,
        ),
    ))

    # dd of=/dev/sd* —— 原始磁盘写入
    # 匹配：dd 命令带有 of= 参数指向块设备
    patterns.append((
        "dd_raw_disk",
        "原始磁盘写入",
        re.compile(
            _CMD_PREFIX + r"dd\b[^\n;&|]*\bof=/dev/(?:sd[a-z]\d*|nvme\d+n\d+(?:p\d+)?|hd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|mmcblk\d+(?:p\d+)?)\b",
            re.IGNORECASE | re.MULTILINE,
        ),
    ))

    # fork 炸弹
    # 经典：:(){ :|:& };:
    # 通用形态：name(){ name|name& };name —— 函数体调用自身管道并入后台
    patterns.append((
        "fork_bomb",
        "Fork 炸弹",
        re.compile(
            r"([a-zA-Z_:][a-zA-Z0-9_:]*)\s*\(\s*\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1",
            re.MULTILINE,
        ),
    ))

    # shutdown/reboot/halt/poweroff —— 关机/重启
    # 仅匹配作为命令出现的情形；不匹配：systemctl reboot、echo 字符串、注释（已剔除）
    # 安全包装器：systemctl <verb>、service <verb>，前缀里包含已知的 wrapper 时跳过
    patterns.append((
        "shutdown_reboot",
        "关机/重启",
        re.compile(
            _CMD_PREFIX + r"(shutdown|reboot|halt|poweroff)\b",
            re.IGNORECASE | re.MULTILINE,
        ),
    ))

    # chmod 777 / 与 chown -R ... /
    # chmod [+/-R...] 777 / —— 根目录可写
    # chown -R ... / —— 根目录递归改属主
    patterns.append((
        "chmod_chown_root",
        "根目录权限/属主修改",
        re.compile(
            _CMD_PREFIX + r"(?:"
            r"chmod\s+(?:-[a-zA-Z]+\s+)*777\s+/(?:\s|$)"
            r"|"
            r"chown\s+(?:-[a-zA-Z]*R[a-zA-Z]*\s+|-R\s+)(?:-[a-zA-Z]+\s+)*[^\s/]+\s+/(?:\s|$)"
            r")",
            re.IGNORECASE | re.MULTILINE,
        ),
    ))

    return patterns


_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = _build_patterns()


def _strip_comment(line: str) -> str:
    """剥离整行注释。

    注释规则：行首是 # 的行整行剔除（返回空串）。
    其他情形保持原样以避免误剥离 URL（http://...）等。

    Args:
        line: 单行脚本文本。

    Returns:
        若为注释行则返回空串，否则返回原行。
    """
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return ""
    return line


# 已知的安全包装器 —— 以这些命令作为前缀的关机/重启不应触发
_SAFE_WRAPPERS = re.compile(
    r"\b(systemctl|service|timedatectl|loginctl|init)\s+",
    re.IGNORECASE,
)


def _line_in_safe_wrapper(line: str, match_start: int) -> bool:
    """检查匹配位置是否处于安全包装器（如 systemctl reboot）的命令链中。

    Args:
        line: 命令行文本。
        match_start: 匹配子串在行内的起始索引。

    Returns:
        命中安全包装器前缀时返回 True，否则返回 False。
    """
    prefix = line[:match_start]
    return bool(_SAFE_WRAPPERS.search(prefix))


def detect(script: str) -> list[MatchResult]:
    """检测脚本中的危险命令。

    Args:
        script: Shell 脚本文本（可包含多行）

    Returns:
        命中的 MatchResult 列表；无命中返回空列表
    """
    if not script:
        return []

    results: list[MatchResult] = []

    # 逐行处理：剔除注释行，在保留的行上跑模式
    lines = script.splitlines()
    for line in lines:
        cleaned = _strip_comment(line)
        if not cleaned.strip():
            continue
        for pattern_id, pattern_name, regex in _PATTERNS:
            for match in regex.finditer(cleaned):
                # shutdown/reboot 类需排除已知安全包装器
                if pattern_id == "shutdown_reboot" and _line_in_safe_wrapper(cleaned, match.start()):
                    continue
                results.append(
                    MatchResult(
                        pattern_id=pattern_id,
                        pattern_name=pattern_name,
                        matched_line=line.strip(),
                        matched_text=match.group(0).strip(),
                    )
                )

    return results
