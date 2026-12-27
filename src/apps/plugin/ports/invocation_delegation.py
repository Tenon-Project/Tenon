"""宿主管理的后台最终用户调用委托契约。"""
from __future__ import annotations

from dataclasses import dataclass


def _identifier(value: object, field_name: str, maximum: int = 128) -> str:
    """校验标识符为非空、无空白与控制字符的有界字符串。

    Raises:
        ValueError: 类型、长度、空白或不安全字符不合规。
    """
    if type(value) is not str or not value or value != value.strip() or len(value) > maximum:
        raise ValueError(f"{field_name} 无效")
    if any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError(f"{field_name} 包含不安全字符")
    return value


@dataclass(frozen=True, slots=True)
class _InvocationDelegationIssueRequestBase:
    """调用委托签发请求的字段基类（不含校验逻辑）。"""

    issuer_plugin_id: str
    caller_plugin_id: str
    target_plugin_id: str
    api_name: str
    final_user_id: int
    project_ids: tuple[str, ...]
    purpose: str
    expires_at: int


@dataclass(frozen=True, slots=True, init=False)
class InvocationDelegationIssueRequest(_InvocationDelegationIssueRequestBase):
    """后台最终用户调用委托的签发请求：声明签发方、调用方、目标与最终用户。"""

    def __init__(
        self,
        issuer_plugin_id: str,
        caller_plugin_id: str,
        target_plugin_id: str,
        api_name: str,
        final_user_id: int,
        project_ids: tuple[str, ...],
        purpose: str,
        expires_at: int,
    ) -> None:
        """校验全部字段后构造签发请求。

        Raises:
            ValueError: 标识符、最终用户、项目列表或过期时间不合规。
            TypeError: project_ids 不是有界 tuple。
        """
        validated_issuer = _identifier(issuer_plugin_id, "issuer_plugin_id")
        validated_caller = _identifier(caller_plugin_id, "caller_plugin_id")
        validated_target = _identifier(target_plugin_id, "target_plugin_id")
        validated_api_name = _identifier(api_name, "api_name")
        if type(final_user_id) is not int or final_user_id <= 0:
            raise ValueError("final_user_id 必须是精确正整数")
        if type(project_ids) is not tuple or len(project_ids) > 64:
            raise TypeError("project_ids 必须是有界 tuple")
        normalized_project_ids = tuple(_identifier(value, "project_ids[]") for value in project_ids)
        if len(normalized_project_ids) != len(set(normalized_project_ids)):
            raise ValueError("project_ids 不得重复")
        normalized_purpose = str(purpose or "").strip()
        if not normalized_purpose or len(normalized_purpose) > 200:
            raise ValueError("purpose 无效")
        if type(expires_at) is not int or expires_at <= 0:
            raise ValueError("expires_at 必须是正整数时间戳")
        _InvocationDelegationIssueRequestBase.__init__(
            self,
            issuer_plugin_id=validated_issuer,
            caller_plugin_id=validated_caller,
            target_plugin_id=validated_target,
            api_name=validated_api_name,
            final_user_id=final_user_id,
            project_ids=normalized_project_ids,
            purpose=normalized_purpose,
            expires_at=expires_at,
        )


@dataclass(frozen=True, slots=True)
class InvocationDelegationLease:
    """已签发的调用委托租约：含引用字符串与过期时间。"""

    reference: str
    expires_at: int

    def __post_init__(self) -> None:
        """校验引用为有界字符串、过期时间为正整数。"""
        if type(self.reference) is not str or not self.reference or len(self.reference) > 4096:
            raise ValueError("delegation reference 无效")
        if type(self.expires_at) is not int or self.expires_at <= 0:
            raise ValueError("expires_at 无效")


__all__ = ("InvocationDelegationIssueRequest", "InvocationDelegationLease")
