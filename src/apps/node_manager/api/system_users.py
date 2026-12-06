"""受管系统用户的 REST 视图。

只做 serializer / permission / service / response；状态机、幂等与派发
全部在 ``services/system_users.py``。
"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.node_manager.models import Node
from src.apps.node_manager.services.system_users import (
    ManageRequest,
    SystemUserError,
    SystemUserService,
)
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success

#: 读写权限码。写操作统一用 manage，不按子操作再细分。
PERM_SYSTEM_USER_VIEW = "node.system_user.view"
PERM_SYSTEM_USER_MANAGE = "node.system_user.manage"


def _actor(request: HttpRequest) -> object:
    """解析当前请求的操作者。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise SystemUserError("permission_denied", "账户未登录", 403)
    return user


def _node(user: object, node_uuid: str, permission_code: str) -> Node:
    """读取节点并校验当前用户对该节点的权限。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise SystemUserError("node_not_found", "节点不存在", 404)
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        raise SystemUserError("permission_denied", "没有该节点的系统用户权限", 403)
    return node


def _fail(exc: SystemUserError) -> HttpResponse:
    """把服务层错误转换为统一响应。"""
    return api_fail(code=exc.code, message=exc.message, http_status=exc.http_status)


def list_users(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """查询节点用户并返回操作句柄，前端按 operation_id 取结果。"""
    try:
        user = _actor(request)
        _node(user, node_uuid, PERM_SYSTEM_USER_VIEW)
        data = request.validated_data
        operation = SystemUserService.submit_query(
            node_uuid,
            filters={
                "source": data["source"],
                "tags": list(data["tags"]),
                "statuses": list(data["statuses"]),
                "include_usage": data["include_usage"],
                "page": data["page"],
                "page_size": data["page_size"],
            },
            idempotency_key=data["idempotency_key"],
            actor=user,
        )
        return api_success(
            data=SystemUserService.operation_to_dict(operation),
            http_status=202,
        )
    except SystemUserError as exc:
        return _fail(exc)


def create_user(request: HttpRequest) -> HttpResponse:
    """创建受管用户。"""
    try:
        user = _actor(request)
        data = request.validated_data
        _node(user, data["node_uuid"], PERM_SYSTEM_USER_MANAGE)
        spec = {
            "username": data["username"],
            "shell": data["shell"],
            "extra_groups": list(data["extra_groups"]),
            "tags": list(data["tags"]),
            "create_home": data["create_home"],
            "note": data["note"],
        }
        operation = SystemUserService.submit_manage(
            ManageRequest(
                node_uuid=str(data["node_uuid"]),
                operation="create",
                spec=spec,
                target=data["username"],
                idempotency_key=data["idempotency_key"],
            ),
            actor=user,
        )
        return api_success(
            data=SystemUserService.operation_to_dict(operation),
            http_status=202,
        )
    except SystemUserError as exc:
        return _fail(exc)


def update_user(request: HttpRequest) -> HttpResponse:
    """修改受管用户（shell / 附加组 / 锁定 / 备注）。"""
    try:
        user = _actor(request)
        data = request.validated_data
        _node(user, data["node_uuid"], PERM_SYSTEM_USER_MANAGE)
        # username 必须进 spec：节点侧 UserUpdateSpec 以 spec 内的 username
        # 定位目标（payload 里不携带 target 外层），漏掉会被 DTO 校验拒绝。
        spec: dict[str, object] = {"username": data["username"]}
        for key in ("shell", "extra_groups", "locked", "note"):
            if key in data:
                spec[key] = list(data[key]) if key == "extra_groups" else data[key]
        operation = SystemUserService.submit_manage(
            ManageRequest(
                node_uuid=str(data["node_uuid"]),
                operation="update",
                spec=spec,
                target=data["username"],
                idempotency_key=data["idempotency_key"],
            ),
            actor=user,
        )
        return api_success(
            data=SystemUserService.operation_to_dict(operation),
            http_status=202,
        )
    except SystemUserError as exc:
        return _fail(exc)


def delete_user(request: HttpRequest) -> HttpResponse:
    """删除受管用户。"""
    try:
        user = _actor(request)
        data = request.validated_data
        _node(user, data["node_uuid"], PERM_SYSTEM_USER_MANAGE)
        operation = SystemUserService.submit_manage(
            ManageRequest(
                node_uuid=str(data["node_uuid"]),
                operation="delete",
                spec={
                    "username": data["username"],
                    "remove_home": data["remove_home"],
                },
                target=data["username"],
                idempotency_key=data["idempotency_key"],
            ),
            actor=user,
        )
        return api_success(
            data=SystemUserService.operation_to_dict(operation),
            http_status=202,
        )
    except SystemUserError as exc:
        return _fail(exc)


def cleanup_users(request: HttpRequest) -> HttpResponse:
    """批量清理受管用户。"""
    try:
        user = _actor(request)
        data = request.validated_data
        _node(user, data["node_uuid"], PERM_SYSTEM_USER_MANAGE)
        operation = SystemUserService.submit_manage(
            ManageRequest(
                node_uuid=str(data["node_uuid"]),
                operation="cleanup",
                spec={
                    "usernames": list(data["usernames"]),
                    "force": data["force"],
                },
                # 模型 target 上限 64：多目标时用计数摘要，避免静默截断失真。
                target=(
                    data["usernames"][0] if len(data["usernames"]) == 1
                    else f"{len(data['usernames'])} users"
                ),
                idempotency_key=data["idempotency_key"],
            ),
            actor=user,
        )
        return api_success(
            data=SystemUserService.operation_to_dict(operation),
            http_status=202,
        )
    except SystemUserError as exc:
        return _fail(exc)


def get_operation(request: HttpRequest, *, node_uuid: str, operation_id: str) -> HttpResponse:
    """读取单个操作的状态与结果。"""
    try:
        user = _actor(request)
        _node(user, node_uuid, PERM_SYSTEM_USER_VIEW)
        operation = SystemUserService.get_operation(node_uuid, operation_id)
        return api_success(data=SystemUserService.operation_to_dict(operation))
    except SystemUserError as exc:
        return _fail(exc)


def list_operations(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """列出该节点最近的系统用户操作。"""
    try:
        user = _actor(request)
        _node(user, node_uuid, PERM_SYSTEM_USER_VIEW)
        operations = SystemUserService.list_operations(node_uuid)
        return api_success(data={
            "operations": [
                SystemUserService.operation_to_dict(item) for item in operations
            ],
        })
    except SystemUserError as exc:
        return _fail(exc)
