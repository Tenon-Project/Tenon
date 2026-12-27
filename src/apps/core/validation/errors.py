"""校验错误类型：结构化问题列表与聚合异常。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ValidationIssue:
    """单条校验问题：错误码、消息与可选字段名。"""

    code: str
    message: str
    field: str = ""


class ValidationFailed(ValueError):
    """校验失败异常：聚合全部校验问题。"""

    def __init__(self, issues: list[ValidationIssue]):
        """用问题列表初始化异常并拼接消息文本。"""
        self.issues = issues
        super().__init__("; ".join(issue.message for issue in issues))

