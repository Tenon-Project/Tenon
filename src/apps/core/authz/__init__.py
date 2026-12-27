"""授权包：对外复用导出授权服务与授权拒绝异常。"""
from src.apps.core.authz.service import AuthorizationDenied, AuthorizationService

__all__ = ["AuthorizationDenied", "AuthorizationService"]

