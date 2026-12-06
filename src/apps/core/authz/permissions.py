from __future__ import annotations

from rest_framework.permissions import BasePermission

from src.apps.core.authz.service import default_authorization_service
from src.apps.core.contracts.auth import PermissionContextInput
from src.apps.core.contracts.modules import PermissionRequirement


class CorePermission(BasePermission):
    requirement = PermissionRequirement.public("default")

    def get_permission_context(self, request, view, obj=None) -> PermissionContextInput:
        return None

    def has_permission(self, request, view) -> bool:
        try:
            context = request.context
        except AttributeError:
            context = None
        if context is None:
            return False
        perm_ctx = self.get_permission_context(request, view)
        return default_authorization_service.check(context, self.requirement, perm_context=perm_ctx).allowed

    def has_object_permission(self, request, view, obj) -> bool:
        try:
            context = request.context
        except AttributeError:
            context = None
        if context is None:
            return False
        perm_ctx = self.get_permission_context(request, view, obj=obj)
        return default_authorization_service.check(context, self.requirement, perm_context=perm_ctx).allowed
