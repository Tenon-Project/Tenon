"""DRF 权限基类：把请求上下文接入统一鉴权服务做权限判定。"""

from __future__ import annotations

from rest_framework.permissions import BasePermission

from src.apps.core.authz.service import default_authorization_service
from src.apps.core.contracts.auth import PermissionContextInput
from src.apps.core.contracts.modules import PermissionRequirement


class CorePermission(BasePermission):
    """基于声明式权限需求的 DRF 权限基类，子类覆写 requirement 与上下文。"""

    requirement = PermissionRequirement.public("default")

    def get_permission_context(self, request, view, obj=None) -> PermissionContextInput:
        """构造对象级权限判定上下文，默认不带上下文。"""
        return None

    def has_permission(self, request, view) -> bool:
        """视图级权限判定：请求缺少上下文或权限不足时拒绝。"""
        try:
            context = request.context
        except AttributeError:
            context = None
        if context is None:
            return False
        perm_ctx = self.get_permission_context(request, view)
        return default_authorization_service.check(context, self.requirement, perm_context=perm_ctx).allowed

    def has_object_permission(self, request, view, obj) -> bool:
        """对象级权限判定：请求缺少上下文或权限不足时拒绝。"""
        try:
            context = request.context
        except AttributeError:
            context = None
        if context is None:
            return False
        perm_ctx = self.get_permission_context(request, view, obj=obj)
        return default_authorization_service.check(context, self.requirement, perm_context=perm_ctx).allowed
