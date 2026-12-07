"""节点 mTLS Bootstrap Token 与 PKI 管理 API 视图逻辑。"""
from __future__ import annotations

from django.http import HttpRequest

from src.apps.core.authz.resource import default_resource_authz_service
from src.apps.node_manager.pki.enrollment import (
    NodePkiEnrollmentError,
    issue_bootstrap_token,
)
from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid, node_uuid_exists
from src.apps.user_manager.models import User
from src.util.messages import (
    MSG_NODE_NOT_FOUND,
    MSG_NODE_PERMISSION_DENIED,
    MSG_NOT_LOGGED_IN,
)
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success, i18n_text


def create_bootstrap_token(request: HttpRequest, *, node_uuid: str):
    """为指定节点签发一次性 mTLS Bootstrap Token（需 node.credential.reset 权限）。"""
    if getattr(request, "is_node", False):
        return api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="节点令牌无权访问此接口"),
            code="PERMISSION_DENIED",
            http_status=403,
        )

    user_id = get_user_id_from_request(request)
    if not user_id:
        return api_fail(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户未登录"),
            code="TOKEN_MISSING",
            http_status=401,
        )
    user = User.objects.filter(id=user_id, disable=False).first()
    if user is None:
        return api_fail(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户无效或已禁用"),
            code="NOT_AUTHENTICATED",
            http_status=401,
        )

    if not node_uuid_exists(node_uuid):
        return api_fail(
            message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"),
            code="NODE_NOT_FOUND",
            http_status=404,
        )
    node = get_node_by_uuid(node_uuid)
    if not default_resource_authz_service.can_node(user, node.uuid, "node.credential.reset"):
        return api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限操作该节点"),
            code="PERMISSION_DENIED",
            http_status=403,
        )

    data = getattr(request, "validated_data", None) or {}
    ttl_seconds = data.get("ttl_seconds", 900)
    try:
        result = issue_bootstrap_token(
            str(node.uuid),
            created_by=user,
            ttl_seconds=ttl_seconds,
        )
    except NodePkiEnrollmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)

    return api_success(data=result)


__all__ = ["create_bootstrap_token"]
