"""命令参数校验规则：空值与危险注入模式检查。"""

from __future__ import annotations

from src.apps.core.validation.errors import ValidationIssue


DANGEROUS_COMMAND_TOKENS = (";", "&&", "||", "|", "$(", "`", "\n", "\r")


def validate_command_argument(value: str, field: str = "command") -> list[ValidationIssue]:
    """校验命令参数：拒绝空命令与包含命令拼接/注入模式的输入，返回问题列表。"""
    if not isinstance(value, str) or not value.strip():
        return [ValidationIssue(code="INVALID_COMMAND", message="命令不能为空", field=field)]
    for token in DANGEROUS_COMMAND_TOKENS:
        if token in value:
            return [ValidationIssue(code="COMMAND_INJECTION", message="命令包含危险模式", field=field)]
    return []

