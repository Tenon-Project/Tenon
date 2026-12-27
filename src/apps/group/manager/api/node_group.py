from django.db import transaction
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.group.manager.models import Node_Group, Group_User_Permission
from src.apps.group.manager.utils.groupUtil import create_node_group_user_permission_rules, node_group_id_exists, \
    get_node_group_by_id, get_group_nodes
from src.apps.node_manager.utils.nodeUtil import (
    get_node_by_uuid,
    is_node_available_for_user,
    node_uuid_exists,
    node_remove_group,
    node_set_group,
)
from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.group.manager.services.group_schedule_grants import sync_group_schedule_grants
from src.util.permissions import (
    PERM_CLUSTER_ACCESS_MANAGE,
    PERM_CLUSTER_GROUP_READ,
    PERM_EDIT_NODE_GROUP,
    PERM_NODE_ACCESS_MANAGE,
)
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import uid_exists, get_user_by_id
from src.apps.auth.utils.otpUtils import verify_otp_for_request
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_GROUP_ALREADY_EXISTS, MSG_GROUP_CREATED, MSG_GROUP_DELETED, MSG_GROUP_NODES_REQUIRED, MSG_GROUP_NOT_FOUND, MSG_GROUP_OWNER_NOT_FOUND, MSG_GROUP_UPDATED, MSG_OTP_VERIFY_FAILED, MSG_PARAMS_INCOMPLETE
from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request
from src.util.Request import RequestLoadQuery
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, get_page_content, get_max_page, parse_positive_int
from django.http.request import HttpRequest


@api_permission([PERM_CLUSTER_GROUP_READ, PERM_EDIT_NODE_GROUP])
def get_workspace_overview(req: HttpRequest):
    """返回当前用户可见集群的健康、资源和待关注项。

    Args:
        req: HTTP 请求对象。

    Returns:
        包含集群工作区总览数据的 API 响应。
    """
    from src.apps.group.manager.services.workspace_overview import ClusterWorkspaceOverviewService

    actor = get_user_by_id(get_user_id_from_request(req))
    data = ClusterWorkspaceOverviewService.read(actor)
    default_audit_publisher.write_access_log(
        get_user_id_from_request(req),
        req,
        "集群工作区",
        "获取集群资源与健康总览",
    )
    return api_success(data=data)


def _requested_rule_user_ids(rules: list[dict]) -> set[int]:
    """提取值班规则中引用的全部用户 ID 集合。

    Args:
        rules: 规则字典列表。

    Returns:
        去重后的用户 ID 集合。
    """
    return {
        int(user_id)
        for rule in rules
        for user_id in (rule.get("users") or [])
    }


def _missing_node_uuids(node_uuids: list[str]) -> list[str]:
    """找出请求节点列表中在数据库里不存在的 UUID。

    Args:
        node_uuids: 待校验的节点 UUID 列表。

    Returns:
        不存在的节点 UUID 列表。
    """
    existing = {
        str(node_uuid)
        for node_uuid in get_group_nodes_for_uuid_validation(node_uuids)
    }
    return [node_uuid for node_uuid in node_uuids if node_uuid not in existing]


def get_group_nodes_for_uuid_validation(node_uuids: list[str]):
    """查询给定 UUID 中实际存在的节点 UUID 列表。

    Args:
        node_uuids: 待校验的节点 UUID 列表。

    Returns:
        已存在节点 UUID 的扁平 ``ValuesListQuerySet``。
    """
    from src.apps.node_manager.models import Node

    return Node.objects.filter(uuid__in=node_uuids).values_list("uuid", flat=True)


def _publish_group_event(event_type: str, group_id, payload: dict) -> None:
    """发布节点组领域事件，失败时仅记录告警日志。

    Args:
        event_type: 事件类型标识。
        group_id: 节点组 ID。
        payload: 事件负载字典。
    """
    try:
        import uuid as _uuid
        from datetime import datetime as _dt
        from src.apps.core.events.bus import default_event_bus
        from src.apps.core.contracts.events import DomainEvent

        default_event_bus.publish(DomainEvent(
            event_id=str(_uuid.uuid4()),
            event_type=event_type,
            occurred_at=_dt.now(),
            actor=None,
            payload=payload,
            aggregate_type="NodeGroup",
            aggregate_id=str(group_id),
        ))
    except Exception as exc:
        Log.warning(f"发布节点组事件失败 type={event_type} group={group_id}: {exc}")


@api_permission([PERM_CLUSTER_GROUP_READ, PERM_EDIT_NODE_GROUP])
def get_group_list(req: HttpRequest):
    """分页获取当前用户可见的节点组列表。

    Args:
        req: HTTP 请求对象。

    Returns:
        包含分页信息与节点组摘要列表的 API 响应。
    """
    items: list = []
    params = RequestLoadQuery(req)
    page = parse_positive_int(params.get("page"), 1)
    pageSize = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    search = params.get("search", "")
    actor = get_user_by_id(get_user_id_from_request(req))
    from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
    visible_group_ids = GroupAccessRepository.visible_group_ids_for_user(actor)
    qs = Node_Group.objects.filter(
        id__in=visible_group_ids,
        name__icontains=search if search else "",
    ).order_by("id")
    pageQuery = get_page_content(qs, page, pageSize)
    if pageQuery:
        # 一次查出本页所有 leader，避免逐行回查
        leader_ids = [item.get("leader_id") for item in pageQuery if item.get("leader_id")]
        leader_map = {}
        if leader_ids:
            leader_map = {u.id: u for u in User.objects.filter(id__in=leader_ids)}
        for item in pageQuery:
            leader = leader_map.get(item.get("leader_id"))
            items.append({
                "group_id": item.get("id"),
                "group_name": item.get("name"),
                "group_leader": leader.userName if leader else "",
                "group_desc": item.get("description"),
            })
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "集群管理",
                     f"获取集群列表(搜索条件: {search if search else '无'} 页码: {page} 页大小: {pageSize})")
    return api_success(data={
        "maxPage": get_max_page(qs.all().count(), pageSize),
        "currentPage": page,
        "list": items
    })


@api_permission(PERM_EDIT_NODE_GROUP)
def create_group(req: HttpRequest):
    """创建节点组并同步成员节点与排班授权。

    Args:
        req: HTTP 请求对象，需包含 ``validated_data``。

    Returns:
        创建结果对应的 API 响应。
    """
    req_json = req.validated_data
    group_name: str = req_json.get('group_name', '')
    group_desc: str = req_json.get('group_desc', '')
    group_leader: int = req_json.get('group_leader')
    group_nodes: list = req_json.get('group_nodes', [])
    rules: list = req_json.get('rules', [])
    if not (group_name and group_leader):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if Node_Group.objects.filter(name=group_name).exists():
        return api_fail(
            message=i18n_text(MSG_GROUP_ALREADY_EXISTS, fallback="集群已存在"),
            code="GROUP_NAME_CONFLICT",
            http_status=409,
        )
    if not uid_exists(group_leader):
        return api_fail(
            message=i18n_text(MSG_GROUP_OWNER_NOT_FOUND, fallback="负责人不存在"),
            code="GROUP_LEADER_NOT_FOUND",
            http_status=400,
        )
    missing_nodes = _missing_node_uuids(group_nodes)
    if missing_nodes:
        return api_fail(
            message=f"节点不存在: {', '.join(missing_nodes)}",
            code="GROUP_NODE_NOT_FOUND",
            http_status=400,
        )
    requested_user_ids = _requested_rule_user_ids(rules)
    missing_user_ids = sorted(requested_user_ids - set(User.objects.filter(id__in=requested_user_ids).values_list("id", flat=True)))
    if missing_user_ids:
        return api_fail(
            message=f"值班用户不存在: {missing_user_ids}",
            code="GROUP_RULE_USER_NOT_FOUND",
            http_status=400,
        )
    actor = get_user_by_id(get_user_id_from_request(req))
    from src.apps.core.authz.resource import default_resource_authz_service, invalidate_resource_authz_cache
    from src.apps.core.authz.service import default_authorization_service as authz
    if not authz.is_superuser(actor):
        if int(group_leader) != int(actor.id):
            return api_fail(message="当前无权限指定其他用户为集群负责人", http_status=403)
        for node_uuid in group_nodes:
            if not node_uuid_exists(node_uuid):
                continue
            # 修复 R02：加入自有集群会获得成员节点管理归属，必须要求对节点具备 node.access.manage
            if not default_resource_authz_service.can_node(actor, node_uuid, "node.access.manage"):
                return api_fail(message="当前无权限将该节点加入集群（需要节点访问控制管理权限）", http_status=403)
    from src.apps.group.events import ClusterEventTypes
    with transaction.atomic():
        group = Node_Group.objects.create(
            name=group_name,
            description=group_desc,
            leader=get_user_by_id(group_leader)
        )
        for node_uuid in group_nodes:
            node_set_group(node_uuid, group.id)
        for rule in create_node_group_user_permission_rules(rules):
            group.user_permission.add(rule)
        # 规则即集群排班授权：创建集群时同步落地，不依赖下一次启动迁移
        sync_group_schedule_grants(
            group.id,
            rules,
            actor_id=get_user_id_from_request(req),
        )
        invalidate_resource_authz_cache()
        default_audit_publisher.write_audit(get_user_id_from_request(req), "创建集群", "集群管理", f"集群：{group.name}(gid: {group.id})")
        transaction.on_commit(lambda: _publish_group_event(
            ClusterEventTypes.GROUP_CREATED,
            group.id,
            {
                'group_id': group.id,
                'name': group.name,
                'leader': group_leader,
                'nodes': list(group_nodes),
            },
        ))
    return api_success(message=i18n_text(MSG_GROUP_CREATED, fallback="创建集群成功"))


def del_group(req: HttpRequest, group_id=None):
    """删除节点组并清理成员关系、规则与授权。

    由 ``ResourceAuthzService`` 统一裁决 ``cluster.group.edit``（修复 R12）。

    Args:
        req: HTTP 请求对象。
        group_id: 可选的路径参数节点组 ID。

    Returns:
        删除结果对应的 API 响应。
    """
    req_json = req.validated_data
    group_id = group_id or req_json.get('group_id')
    code = req_json.get('code') or req.query_params.get('code')
    if not group_id or code is None:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not verify_otp_for_request(req, code):
        return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败，请检查您的手机令牌"))
    if not node_group_id_exists(group_id):
        return api_fail(message=i18n_text(MSG_GROUP_NOT_FOUND, fallback="集群不存在"))
    group = get_node_group_by_id(group_id)
    actor = get_user_by_id(get_user_id_from_request(req))
    from src.apps.core.authz.resource import default_resource_authz_service, invalidate_resource_authz_cache
    if not default_resource_authz_service.can_group(actor, group.id, PERM_EDIT_NODE_GROUP):
        return api_fail(
            message="当前无权限删除该节点组",
            code="GROUP_ACCESS_DENIED",
            http_status=403,
        )
    group_name = group.name
    with transaction.atomic():
        for node in get_group_nodes(group):
            node_membership_repo.remove_node_from_group(node, group)
        # 清理历史 Node.group 引用，避免 DO_NOTHING 外键阻止删除旧数据所在的组。
        from src.apps.node_manager.models import Node
        Node.objects.filter(group=group).update(group=None)
        for rule in group.user_permission.all():
            group.user_permission.remove(rule)
            rule.delete()
        from src.apps.permission_manager.models import ResourceGrant
        ResourceGrant.objects.filter(scope_type="node_group", scope_id=str(group.id)).delete()
        group.delete()
        invalidate_resource_authz_cache()
        default_audit_publisher.write_audit(get_user_id_from_request(req), "删除集群", "集群管理", f"gid: {group_id}")
        from src.apps.group.events import ClusterEventTypes
        transaction.on_commit(lambda: _publish_group_event(
            ClusterEventTypes.GROUP_DELETED,
            group_id,
            {
                'group_id': group_id,
                'name': group_name,
            },
        ))
    return api_success(message=i18n_text(MSG_GROUP_DELETED, fallback="删除集群成功"))


@api_permission([PERM_CLUSTER_GROUP_READ, PERM_EDIT_NODE_GROUP])
def get_group_by_id(req: HttpRequest, group_id=None):
    """获取节点组详情、可见节点与值班规则。

    Args:
        req: HTTP 请求对象。
        group_id: 节点组 ID。

    Returns:
        包含节点组详情的 API 响应。
    """

    def _get_week_list(item: Group_User_Permission):
        """根据星期布尔字段返回对应的星期显示列表。

        Args:
            item: 节点组用户权限规则实例。

        Returns:
            含 ``title`` 与 ``value`` 的星期字典列表。
        """
        week_list = []
        if item.monday:
            week_list.append({"title": "星期一", "value": "monday"})
        if item.tuesday:
            week_list.append({"title": "星期二", "value": "tuesday"})
        if item.wednesday:
            week_list.append({"title": "星期三", "value": "wednesday"})
        if item.thursday:
            week_list.append({"title": "星期四", "value": "thursday"})
        if item.friday:
            week_list.append({"title": "星期五", "value": "friday"})
        if item.saturday:
            week_list.append({"title": "星期六", "value": "saturday"})
        if item.sunday:
            week_list.append({"title": "星期日", "value": "sunday"})
        return week_list

    if not group_id:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not node_group_id_exists(group_id):
        return api_fail(message=i18n_text(MSG_GROUP_NOT_FOUND, fallback="节点组不存在"))
    group = get_node_group_by_id(group_id)
    actor = get_user_by_id(get_user_id_from_request(req))
    from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
    if not GroupAccessRepository.can_access_group(actor, group):
        return api_fail(
            message="当前无权限访问该节点组",
            code="GROUP_ACCESS_DENIED",
            http_status=403,
        )
    # 预取 user_permission 及其 user_list，避免逐个权限再查一次
    from django.db.models import Prefetch
    permissions = list(
        group.user_permission.prefetch_related(
            Prefetch('user_list', queryset=User.objects.all())
        ).all()
    )
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "集群管理", f"获取集群信息：{group.name}(gid: {group.id})")
    from src.apps.core.authz.resource import default_resource_authz_service
    raw_group_nodes = list(get_group_nodes(group))
    visible_node_ids = set(
        default_resource_authz_service.filter_nodes(actor, "node.view").values_list("uuid", flat=True)
    )
    group_nodes = [n for n in raw_group_nodes if n.uuid in visible_node_ids]
    from src.apps.node_manager.models import Node_BaseInfo
    online_node_ids = set(
        Node_BaseInfo.objects.filter(node__in=group_nodes, online=True)
        .values_list("node_id", flat=True)
    )
    effective_group_perms = default_resource_authz_service.effective_group_permissions(actor, group.id)
    r = {
        "group_id": group.id,
        "group_name": group.name,
        "group_leader": {
            "id": group.leader.id,
            "userName": group.leader.userName
        } if group.leader else None,
        "group_desc": group.description,
        "node_list": [{
            'uuid': item.uuid,
            'name': item.name,
            'online': item.pk in online_node_ids,
        } for item in group_nodes],
        "effectivePermissions": list(effective_group_perms.allowed_codes),
        "rules": [{
            'week': _get_week_list(item),
            'start_time': item.start_time.strftime("%H:%M"),
            'end_time': item.end_time.strftime("%H:%M"),
            'users': [{
                "id": user.id,
                "userName": user.userName
            } for user in item.user_list.all()]
        } for item in permissions]
    }
    return api_success(data=r)


def edit_node_group(req: HttpRequest, group_id=None):
    """编辑节点组信息、成员节点及排班规则。

    由 ``ResourceAuthzService`` 统一裁决 ``cluster.group.edit``（修复 R02 与 R12）。

    Args:
        req: HTTP 请求对象。
        group_id: 可选的路径参数节点组 ID。

    Returns:
        更新结果对应的 API 响应。
    """
    req_json = req.validated_data
    group_id = group_id or req_json.get('group_id')
    group_name: str = req_json['group_name']
    group_desc: str = req_json['group_desc']
    group_leader: int = req_json['group_leader']
    group_nodes: list = req_json['group_nodes']
    rules: list = req_json['rules']
    if not (group_id and group_name and group_leader):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not node_group_id_exists(group_id):
        return api_fail(
            message=i18n_text(MSG_GROUP_NOT_FOUND, fallback="集群不存在"),
            code="GROUP_NOT_FOUND",
            http_status=404,
        )
    actor = get_user_by_id(get_user_id_from_request(req))
    from src.apps.core.authz.resource import default_resource_authz_service, invalidate_resource_authz_cache
    if not default_resource_authz_service.can_group(actor, group_id, PERM_EDIT_NODE_GROUP):
        return api_fail(
            message="当前无权限编辑该节点组",
            code="GROUP_ACCESS_DENIED",
            http_status=403,
        )
    if not uid_exists(group_leader):
        return api_fail(
            message=i18n_text(MSG_GROUP_OWNER_NOT_FOUND, fallback="负责人不存在"),
            code="GROUP_LEADER_NOT_FOUND",
            http_status=400,
        )
    if Node_Group.objects.filter(name=group_name).exclude(id=group_id).exists():
        return api_fail(
            message=i18n_text(MSG_GROUP_ALREADY_EXISTS, fallback="集群已存在"),
            code="GROUP_NAME_CONFLICT",
            http_status=409,
        )
    missing_nodes = _missing_node_uuids(group_nodes)
    if missing_nodes:
        return api_fail(
            message=f"节点不存在: {', '.join(missing_nodes)}",
            code="GROUP_NODE_NOT_FOUND",
            http_status=400,
        )
    requested_user_ids = _requested_rule_user_ids(rules)
    missing_user_ids = sorted(requested_user_ids - set(User.objects.filter(id__in=requested_user_ids).values_list("id", flat=True)))
    if missing_user_ids:
        return api_fail(
            message=f"值班用户不存在: {missing_user_ids}",
            code="GROUP_RULE_USER_NOT_FOUND",
            http_status=400,
        )
    with transaction.atomic():
        group = Node_Group.objects.select_for_update().get(id=group_id)
        existing_node_ids = {str(n.uuid) for n in get_group_nodes(group)}
        requested_node_ids = {str(u) for u in group_nodes}
        added_node_ids = requested_node_ids - existing_node_ids
        leader_changed = int(group_leader) != int(group.leader_id or 0)
        # 修复 R02：变更负责人或向集群添加新节点都会让目标用户获得成员节点管理归属，
        # 必须同时校验集群与相关节点的访问控制管理权限，且不区分新负责人是否为操作者本人。
        if leader_changed and not default_resource_authz_service.can_group(
            actor, group_id, PERM_CLUSTER_ACCESS_MANAGE
        ):
            return api_fail(
                message="当前无权限变更集群负责人（需要集群访问控制管理权限）",
                code="GROUP_ACCESS_DENIED",
                http_status=403,
            )
        privilege_target_node_ids = set(added_node_ids)
        if leader_changed:
            privilege_target_node_ids |= existing_node_ids
        for node_uuid in sorted(privilege_target_node_ids):
            if not default_resource_authz_service.can_node(actor, node_uuid, PERM_NODE_ACCESS_MANAGE):
                return api_fail(
                    message="当前无权限调整该节点的集群管理归属（需要节点访问控制管理权限）",
                    code="NODE_ACCESS_DENIED",
                    http_status=403,
                )
        for node in get_group_nodes(group):
            node_membership_repo.remove_node_from_group(node, group)
        for node_uuid in group_nodes:
            node_set_group(node_uuid, group.id)
        group.name = group_name
        group.description = group_desc
        group.leader = get_user_by_id(group_leader)
        group.user_permission.all().delete()
        permission_rules = create_node_group_user_permission_rules(rules)
        for rule in permission_rules:
            group.user_permission.add(rule)
        # 规则编辑同步到集群排班授权：删除的规则必须真实撤销对应授权
        sync_group_schedule_grants(
            group_id,
            rules,
            actor_id=get_user_id_from_request(req),
        )
        group.save()
        invalidate_resource_authz_cache()
        from src.apps.group.events import ClusterEventTypes
        transaction.on_commit(lambda: _publish_group_event(
            ClusterEventTypes.GROUP_UPDATED,
            group_id,
            {
                'group_id': group_id,
                'changes': {
                    'name': group_name,
                    'description': group_desc,
                    'leader': group_leader,
                    'nodes': list(group_nodes),
                }
            },
        ))
        transaction.on_commit(lambda: default_audit_publisher.write_audit(
            get_user_id_from_request(req),
            "更新集群",
            "集群管理",
            f"集群：{group_name}(gid: {group_id})",
        ))
    return api_success(message=i18n_text(MSG_GROUP_UPDATED, fallback="更新集群成功"))


# 向后兼容别名（旧名称 camelCase，保留以避免外部引用断裂）
editNodeGroup = edit_node_group
