"""AuthPort — 认证/令牌签发接口"""
from __future__ import annotations

from typing import Protocol


class AuthPort(Protocol):
    """认证/令牌签发接口"""

    def issue_user_token(self, user_id: int, extra_claims: dict = None) -> str:
        """为指定用户签发 JWT 访问令牌"""
        ...
