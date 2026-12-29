"""集群定时任务 API：任务创建/更新/删除、列表与详情、执行控制、
结果查询及周期配置管理，权限与可见性由访问服务统一裁决。
"""
import os.path
from pathlib import Path
from typing import Callable
from uuid import UUID
from asgiref.sync import async_to_sync, sync_to_async
from django.apps import apps
from django.conf import settings
from django.db import transaction
from django.db.models import QuerySet
from django.http import HttpRequest
from django.utils import timezone
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.group.group_task.models import GroupTask, Group_Task_Audit
from src.apps.group.group_task.services.access_service import (
    get_visible_task,
    visible_task_queryset,
)
from src.apps.group.group_task.services.run_protection import get_list_meta
from src.apps.group.group_task.utils import group_task_util
from src.apps.group.group_task.utils.group_task_util import filter_page_result
from src.apps.node_manager.models import Node
from src.apps.group.manager.models import Node_Group
from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
from src.apps.group.manager.services.group_resolver import group_resolver
from src.apps.group.manager.utils.groupUtil import get_node_group_by_id
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import PERM_CLUSTER_TASK
from src.apps.setting.entity.Config import config
from src.apps.core.authz.service import default_authorization_service as authz
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_FILE_READ_FAILED, MSG_FILE_TOO_LARGE, MSG_GROUP_PERMISSION_DENIED, MSG_PARAMS_INCOMPLETE, MSG_REQUEST_INVALID, MSG_TASK_COMMAND_DISABLED, MSG_TASK_COMMAND_REQUIRED, MSG_TASK_COMMAND_WARNED, MSG_TASK_CYCLE_INVALID, MSG_TASK_DELETED, MSG_TASK_EXEC_COUNT_COMPLETED, MSG_TASK_EXEC_COUNT_INVALID, MSG_TASK_EXEC_INTERVAL_REQUIRED, MSG_TASK_EXEC_PATH_INVALID, MSG_TASK_EXEC_TIME_PAST, MSG_TASK_EXEC_TIME_REQUIRED, MSG_TASK_NAME_EXISTS, MSG_TASK_NOT_FOUND, MSG_TASK_RESULT_NOT_FOUND, MSG_TASK_SELECT_REQUIRED
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util import pageUtils, file_util
from src.util.file_util import SizeType
from src.util.Request import RequestLoadQuery
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, parse_positive_int, parse_optional_int
from src.util.requestUtils import get_user_id_from_request
from src.util.datetime_utils import ensure_aware_datetime
config: Callable[[], config] = apps.get_app_config('setting').get_config

DEFAULT_GROUP_TASK_RESULT_INLINE_MAX_MB = 3


def _safe_task_result_path(save_dir: str, task_uuid: str, node_uuid: str, result_uuid: str) -> str | None:
    """校验任务结果文件路径安全性，防止路径穿越攻击。"""
    base = Path(os.getcwd(), save_dir).resolve()
    target = base.joinpath(str(task_uuid), str(node_uuid), str(result_uuid)).resolve()
    if target != base and base in target.parents:
        return str(target)
    return None


def _group_task_result_inline_max_mb() -> float:
    """获取任务结果内联读取的最大文件大小限制（MB）。"""
    raw_value = settings.GROUP_TASK_RESULT_INLINE_MAX_MB
    try:
        value = float(raw_value)
    except (TypeError, ValueError):
        return float(DEFAULT_GROUP_TASK_RESULT_INLINE_MAX_MB)
    return value if value > 0 else float(DEFAULT_GROUP_TASK_RESULT_INLINE_MAX_MB)


def _task_not_found_response():
    """返回任务不存在的 404 响应。"""
    return api_fail(
        message=i18n_text(MSG_TASK_NOT_FOUND, fallback="任务不存在"),
        code="TASK_NOT_FOUND",
        http_status=404,
    )


@api_permission(PERM_CLUSTER_TASK)
def create_group_task(req: HttpRequest, task_uuid=None):
    """
    创建或更新集群任务；更新时以详情路由中的 UUID 为权威定位。
    """
    data = req.validated_data
    if req.method == 'PUT':
        try:
            UUID(str(task_uuid))
        except (TypeError, ValueError, AttributeError):
            return api_error(
                message="任务 UUID 格式错误",
                code="INVALID_TASK_UUID",
                http_status=400,
            )
        body_uuid = data.get('uuid')
        if body_uuid and str(body_uuid) != str(task_uuid):
            return api_error(
                message="请求体 UUID 与路由任务 UUID 不一致",
                code="TASK_UUID_MISMATCH",
                http_status=400,
            )
    taskName: str = data['taskName'] if data.get('taskName') is not None else ''
    group: int = data['group'] if data.get('group') is not None else 0
    execCount: int | None = data['execCount'] if data.get('execCount') is not None else None
    execType: str = data['execType'] if data.get('execType') is not None else ''
    command: str = data['command'] if data.get('command') is not None else ''
    execPath: str = data['execPath'] if data.get('execPath') is not None else ''
    enable: bool = data['enable'] if data.get('enable') is not None else False
    if req.method != 'PUT' and GroupTask.objects.filter(name=taskName).exists():
        return api_fail(message=i18n_text(MSG_TASK_NAME_EXISTS, fallback="任务名称已存在"))
    if (not taskName or
            not group or
            not execType or
            not command):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="请将参数填写完整"))
    user = get_user_by_id(get_user_id_from_request(req))
    if req.method == 'PUT':
        try:
            g_task: GroupTask = GroupTask.objects.select_related('node_group').get(uuid=task_uuid or '')
        except GroupTask.DoesNotExist:
            return api_fail(
                message=i18n_text(MSG_TASK_NOT_FOUND, fallback="任务不存在"),
                code="TASK_NOT_FOUND",
                http_status=404,
            )
        if not authz.is_superuser(user):
            from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
            if not GroupAccessRepository.can_access_group(user, g_task.node_group):
                return api_fail(
                    message=i18n_text(MSG_GROUP_PERMISSION_DENIED, fallback="当前无权限操作该节点组"),
                    code="GROUP_ACCESS_DENIED",
                    http_status=403,
                )
    else:
        g_task = GroupTask()
    # 校验用户对目标节点组的访问权限（IDOR 防护）
    try:
        target_group = Node_Group.objects.get(id=group)
        group_resolver.from_group(target_group, user=user)
    except Node_Group.DoesNotExist:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="节点组不存在"))
    except PermissionError:
        return api_fail(
            message=i18n_text(MSG_GROUP_PERMISSION_DENIED, fallback="当前无权限操作该节点组"),
            code="GROUP_ACCESS_DENIED",
            http_status=403,
        )
    command_list = config().terminal_audit.disable_command_list
    if not authz.is_superuser(user) and not group_task_util.command_legal(command=command,
                                                                    command_list=command_list.split('\n')):
        return api_fail(message=i18n_text(MSG_TASK_COMMAND_DISABLED, fallback="禁用命令不可执行"))
    if execPath and not os.path.isabs(execPath):
        return api_fail(message=i18n_text(MSG_TASK_EXEC_PATH_INVALID, fallback="执行路径格式错误"))
    g_task.name = taskName
    g_task.node_group_id = group
    g_task.exec_type = execType
    g_task.command = command
    g_task.enable = enable
    owner_id = data.get('ownerId')
    if owner_id is not None:
        owner = get_user_by_id(owner_id)
        if owner is None or owner.disable:
            return api_fail(
                message=i18n_text("api.clusterTask.ownerInvalid", fallback="指定的任务负责人不存在或已被禁用"),
                code="TASK_OWNER_INVALID",
                http_status=400,
            )
        g_task.owner = owner
    elif req.method != 'PUT' and g_task.owner_id is None:
        # 定时任务需要离线确认时由负责人处理；创建者默认成为负责人。
        g_task.owner = user
    if req.method == 'PUT':
        # 每次更新都推进计划版本：在途的旧计划确认随后被失效检查收敛。
        g_task.schedule_version = int(g_task.schedule_version or 1) + 1
    if enable and req.method == 'PUT':
        g_task.suspend_reason = ""
    if g_task.owner_id:
        from src.apps.group.group_task.services import schedule_guard

        if not schedule_guard.owner_is_valid(g_task):
            return api_fail(
                message=i18n_text(
                    "api.clusterTask.ownerNoAccess",
                    fallback="任务负责人已失效或无权访问该节点组，请重新指定负责人",
                ),
                code="TASK_OWNER_INVALID",
                http_status=400,
            )
    # skipIfRunning：未传（None）= 创建默认 True（模型默认值）/更新保留原值；
    # 显式传值则写入（历史缺写侧导致用户无法关闭默认的重叠跳过策略）。
    skip_if_running = data.get('skipIfRunning')
    if skip_if_running is not None:
        g_task.skip_if_running = bool(skip_if_running)
    if execCount:
        if int(execCount) < 1:
            return api_fail(message=i18n_text(MSG_TASK_EXEC_COUNT_INVALID, fallback="执行次数不能小于1"))
        g_task.exec_count = int(execCount)
    if execType == 'date-time':
        date_time_exec_time = data.get('execTime')
        if date_time_exec_time is None:
            return api_fail(message=i18n_text(MSG_TASK_EXEC_TIME_REQUIRED, fallback="请选择执行时间"))
        date_time_exec_time = ensure_aware_datetime(date_time_exec_time)
        if date_time_exec_time < timezone.now():
            return api_fail(message=i18n_text(MSG_TASK_EXEC_TIME_PAST, fallback="执行时间不能小于当前时间"))
        g_task.that_time = date_time_exec_time
    if execType == 'interval':
        execInterval: int | None = data['execInterval'] if data.get('execInterval') is not None else None
        if not execInterval:
            return api_fail(message=i18n_text(MSG_TASK_EXEC_INTERVAL_REQUIRED, fallback="请选择执行间隔"))
        g_task.interval = int(execInterval)
    with transaction.atomic():
        g_task.save()
        # 周期配置是单值快照：每次保存先清掉旧行，避免 PUT 反复累积、
        # 节点与审批快照读到最早一行。
        g_task.group_task_cycles.all().delete()
        if execType == 'cycle':
            execCycle: dict = data['execCycle'] if data.get('execCycle') is not None else {}
            cycle = group_task_util.createCycle(execCycle, g_task)
            if cycle.group_task.name != g_task.name:
                return api_fail(message=i18n_text(MSG_TASK_CYCLE_INVALID, fallback="周期设置错误"))
            cycle.save()
    def _post_save():
        """事务提交后回调：同步任务变更（重载/新增）并写入审计。"""
        if req.method == 'PUT':
            group_task_util.handle_change_task(t='reload', task=g_task, group=g_task.node_group, user=user)
        else:
            group_task_util.handle_change_task(t='add', task=g_task, user=user)
        default_audit_publisher.write_audit(get_user_id_from_request(req), "新增集群任务", "集群任务",
                    f"任务名: {taskName} 执行集群：{get_node_group_by_id(group).name} 执行方式：{execType} 执行目录：{execPath if execPath else 'Default'} shell：***")
    transaction.on_commit(_post_save)
    return api_success(message=i18n_text(
        "api.clusterTask.updated" if req.method == 'PUT' else "api.clusterTask.created",
        fallback="更新集群任务成功" if req.method == 'PUT' else "创建集群任务成功"
    ))
@api_permission(PERM_CLUSTER_TASK)
def get_list(req: HttpRequest):
    """
    获取集群任务列表
    """
    params = RequestLoadQuery(req)
    page = parse_positive_int(params.get('page'), 1)
    page_size = parse_positive_int(params.get('pageSize'), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    search = params.get('search', "")
    enable = parse_optional_int(params.get('enable'))
    exec_type: str | None = params.get('execType', None)
    node_group = parse_optional_int(params.get('node_group'))
    user = get_user_by_id(get_user_id_from_request(req))
    query_results = visible_task_queryset(
        user,
        GroupTask.objects.select_related('owner').filter(name__contains=search),
    )
    query_results = filter_page_result(r_l=query_results,
                                      enable=enable,
                                      exec_type=exec_type,
                                      node_group=node_group)
    total_dataset = int(query_results.count())
    max_page = pageUtils.get_max_page(total_dataset, page_size)
    # 本页模型实例，分页窗口与 get_page_content 同语义（越界页钳到末页；
    # 显式 order_by 保证同一列表页的行稳定）。
    if page <= max_page:
        page_start = page_size * (page - 1)
    else:
        page_start = max(total_dataset - page_size, 0)
    page_tasks = list(query_results.order_by('pk')[page_start:page_start + page_size])
    task_uuids = [str(t.uuid) for t in page_tasks]
    # 一次查出本页涉及的节点组，避免逐行回查
    group_ids = [t.node_group_id for t in page_tasks if t.node_group_id]
    group_map = {g.id: g for g in Node_Group.objects.filter(id__in=group_ids)} if group_ids else {}
    # 周期配置按 getCycle 形状（{time: 'HH:MM', week: [1-7 整数]}）批量预构：
    # 喂给 compute_next_run 的 cycle 口径与节点侧 scheduler 一致。
    from src.apps.group.group_task.models import GroupTask_Cycle
    cycle_rows = {
        str(row.group_task_id): {
            'time': row.time.strftime('%H:%M'),
            'week': [
                idx for idx, flag in enumerate(
                    (row.monday, row.tuesday, row.wednesday, row.thursday,
                     row.friday, row.saturday, row.sunday),
                    start=1,
                )
                if flag
            ],
        }
        for row in GroupTask_Cycle.objects.filter(
            group_task__uuid__in=task_uuids
        ).order_by("id")
    }
    row_meta = get_list_meta(page_tasks, cycle_cache=cycle_rows)
    from src.apps.group.group_task.services import schedule_guard

    pending_guards = schedule_guard.pending_schedule_guards(task_uuids)
    r_list = []
    for task in (page_tasks or []):
        node_group = group_map.get(task.node_group_id)
        r_list.append({
            'uuid': str(task.uuid),
            'name': task.name,
            'node_group_name': node_group.name if node_group else '',
            'exec_type': task.exec_type,
            'exec_count': task.exec_count,
            'interval': task.interval,
            'that_time': task.that_time,
            'enable': task.enable,
            'exec_path': task.exec_path,
            'command': task.command,
            'cycle': (cycle_rows.get(str(task.uuid)) if task.exec_type == 'cycle' else {}),
            'owner_id': task.owner_id,
            'owner_name': task.owner.userName if task.owner else '',
            'suspend_reason': task.suspend_reason,
            'guard': pending_guards.get(str(task.uuid)),
            **row_meta.get(str(task.uuid), {}),
        })
    return api_success(data={
        'list': r_list,
        'maxPage': max_page,
        'total': query_results.count()
    })
@api_permission(PERM_CLUSTER_TASK)
def get_task_name(req: HttpRequest):
    """
    获取所有任务名称
    """
    user = get_user_by_id(get_user_id_from_request(req))
    all_tasks = visible_task_queryset(user)
    return api_success(data=[
        {
            'id': t.uuid,
            'title': t.name,
            'sign': 'task',
            'children': []
        }
        for t in all_tasks])
@api_permission(PERM_CLUSTER_TASK)
def by_task_uuid_get_node(req: HttpRequest):
    """
    根据任务UUID获取节点
    """
    task_uuid = req.query_params.get('uuid', '')
    if not task_uuid:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="缺少参数: uuid"))
    user = get_user_by_id(get_user_id_from_request(req))
    task = get_visible_task(user, task_uuid)
    if not task:
        return _task_not_found_response()
    node_group: Node_Group = task.node_group
    try:
        selection = group_resolver.resolve(node_group, user=user)
    except PermissionError:
        return api_fail(message=i18n_text(MSG_GROUP_PERMISSION_DENIED, fallback="当前无权限查看该集群"))
    nodes = selection.nodes
    return api_success(data=[
        {
            'id': n.uuid,
            'task_uuid': task_uuid,
            'title': n.name,
            'sign': 'node',
            'children': []
        }
        for n in nodes])
@api_permission(PERM_CLUSTER_TASK)
def by_node_uuid_get_result(req: HttpRequest):
    """根据节点 UUID 和任务 UUID 获取任务执行结果列表。"""
    params = RequestLoadQuery(req)
    node_uuid = params.get('uuid', '')
    task_uuid = params.get('task_uuid', '')
    if not node_uuid or not task_uuid:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="缺少参数: uuid 和 task_uuid"))
    user = get_user_by_id(get_user_id_from_request(req))
    task = get_visible_task(user, task_uuid)
    if not task:
        return _task_not_found_response()
    show_count = parse_positive_int(params.get('show_count'), 30, maximum=DEFAULT_MAX_PAGE_SIZE)
    group_task_audit = Group_Task_Audit.objects.filter(
        node__uuid=node_uuid,
        group_task=task,
        end_time__isnull=False
    ).order_by('-start_time')[:show_count]
    return api_success(data=[
        {
            'id': t.uuid,
            'title': t.start_time,
            'value': {
                'uuid': t.uuid,
                'node_uuid': node_uuid,
                'task_uuid': task_uuid
            }
        }
        for t in group_task_audit])
@api_permission(PERM_CLUSTER_TASK)
def get_result_detail(req: HttpRequest):
    """获取任务执行结果详情内容。"""
    uuid = req.query_params.get('uuid', '')
    node_uuid = req.query_params.get('node_uuid', '')
    task_uuid = req.query_params.get('task_uuid', '')
    if not group_task_util.is_uuid(uuid) or \
            not group_task_util.is_uuid(node_uuid) or \
            not group_task_util.is_uuid(task_uuid):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    user = get_user_by_id(get_user_id_from_request(req))
    task = get_visible_task(user, task_uuid)
    if not task:
        return _task_not_found_response()
    audit = Group_Task_Audit.objects.filter(
        uuid=uuid,
        node__uuid=node_uuid,
        group_task=task,
    ).first()
    if not audit:
        return api_fail(message=i18n_text(MSG_TASK_RESULT_NOT_FOUND, fallback="任务结果不存在"))
    save_dir = apps.get_app_config('node_manager').group_task_result_save_dir
    file_path = _safe_task_result_path(save_dir, task_uuid, node_uuid, uuid)
    if not file_path:
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    if file_util.file_to_size(file_path=str(file_path), size_type=SizeType.MB) > _group_task_result_inline_max_mb():
        return api_fail(message=i18n_text(MSG_FILE_TOO_LARGE, fallback="文件过大"))
    c = file_util.file_encode(file_path=str(file_path)) or 'utf-8'
    commandLine = file_util.read_text_file(file_path=str(file_path), encoding=c)
    if commandLine:
        return api_success(data=commandLine)
    return api_fail(message=i18n_text(MSG_FILE_READ_FAILED, fallback="文件读取失败"))
@api_permission(PERM_CLUSTER_TASK)
def change_enable(req: HttpRequest, task_uuid=None):
    """
    更改任务状态（select_for_update + transaction.atomic 防竞态）
    """
    data = req.validated_data
    route_uuid = str(task_uuid or '')
    if not route_uuid:
        return api_fail(message=i18n_text(MSG_TASK_SELECT_REQUIRED, fallback="请选择任务"))
    body_uuid = data.get('uuid')
    if body_uuid and str(body_uuid) != route_uuid:
        return api_error(
            message="请求体 UUID 与路由任务 UUID 不一致",
            code="TASK_UUID_MISMATCH",
            http_status=400,
        )
    user = get_user_by_id(get_user_id_from_request(req))
    actor_id = get_user_id_from_request(req)
    with transaction.atomic():
        g = get_visible_task(user, route_uuid, for_update=True)
        if not g:
            return _task_not_found_response()
        if not g.enable and g.exec_count is not None and int(g.exec_count) <= 0:
            return api_fail(
                message=i18n_text(MSG_TASK_EXEC_COUNT_COMPLETED, fallback="任务次数已执行完成"),
                code="TASK_EXEC_COUNT_COMPLETED",
            )
        if not g.enable:
            from src.apps.group.group_task.services import schedule_guard

            schedule_guard.ensure_owner(g)
            if not schedule_guard.owner_is_valid(g):
                return api_fail(
                    message=i18n_text(
                        "api.clusterTask.ownerNoAccess",
                        fallback="任务负责人已失效或无权访问该节点组，请重新指定负责人",
                    ),
                    code="TASK_OWNER_INVALID",
                    http_status=400,
                )
        g.enable = not g.enable
        g.suspend_reason = ""
        g.schedule_version = int(g.schedule_version or 1) + 1
        g.save(update_fields=['enable', 'suspend_reason', 'schedule_version'])
        new_enable = g.enable
        node_group = g.node_group
        g_uuid = g.uuid
        g_name = g.name

        def _after_commit():
            """事务提交后按新启用状态注册或移除任务调度，并写入审计日志。"""
            if new_enable:
                group_task_util.handle_change_task(
                    t='add',
                    group=node_group,
                    task=g,
                    user=user,
                )
            else:
                group_task_util.handle_change_task(
                    t='remove',
                    group=node_group,
                    task_uuid=g_uuid,
                    task=g,
                    user=user,
                )
            default_audit_publisher.write_audit(
                actor_id,
                f"{'启用' if new_enable else '禁用'}集群任务",
                "集群任务",
                f"task：{g_uuid}",
            )

        transaction.on_commit(_after_commit)
    return api_success(
        message=i18n_text(
            "api.clusterTask.enabled" if new_enable else "api.clusterTask.disabled",
            fallback=f'任务{g_name}已{"启用" if new_enable else "禁用"}',
            name=g_name,
        ),
    )
@api_permission(PERM_CLUSTER_TASK)
def delete_by_uuid(req: HttpRequest, task_uuid=None):
    """
    根据 uuid 删除任务（transaction.atomic 保护多步删除）
    """
    uuids: str = task_uuid or req.query_params.get('uuid', '')
    if not uuids:
        return api_fail(message=i18n_text(MSG_TASK_SELECT_REQUIRED, fallback="请选择任务"))
    user = get_user_by_id(get_user_id_from_request(req))
    actor_id = get_user_id_from_request(req)
    with transaction.atomic():
        group_task = get_visible_task(user, uuids, for_update=True)
        if not group_task:
            return _task_not_found_response()
        node_group = group_task.node_group
        deleted_uuid = group_task.uuid
        group_task.delete()

        def _after_commit():
            """事务提交后移除该任务的调度，并写入删除审计日志。"""
            group_task_util.handle_change_task(
                t='remove',
                group=node_group,
                task_uuid=deleted_uuid,
                user=user,
            )
            default_audit_publisher.write_audit(
                actor_id,
                "删除集群任务",
                "集群任务",
                f"task：{deleted_uuid}",
            )

        transaction.on_commit(_after_commit)
    return api_success(message=i18n_text(MSG_TASK_DELETED, fallback="删除集群任务成功"))
async def by_node_uuid_get_task(node_uuid: str, group: Node_Group = None):
    """
    根据 节点 ID 获取 任务 列表
    执行类型:
        指定时间 -> 'date-time'
        周期 -> 'cycle'
        间隔 -> 'interval'
    """
    group_tasks = []
    group_task: QuerySet[GroupTask] = GroupTask.objects.none()
    if group is None and node_uuid:
        node = await Node.objects.filter(uuid=node_uuid).afirst()
        if not node:
            return group_tasks
        membership_groups = await sync_to_async(node_membership_repo.get_all_groups_for_node)(node)
        from src.apps.group.manager.models import NodeGroupResolution

        resolved_group_ids = await sync_to_async(lambda: list(
            NodeGroupResolution.objects.filter(node=node, source="rule").values_list("group_id", flat=True)
        ))()
        group_ids = {g.id for g in membership_groups}
        group_ids.update(resolved_group_ids)
        if not group_ids:
            return group_tasks
        group_task = GroupTask.objects.filter(node_group_id__in=group_ids).distinct()
    elif group:
        group_task = GroupTask.objects.filter(node_group=group)
    async for task in group_task:
        if group_task_util.task_should_not_push(task):
            continue
        group_tasks.append(await group_task_util.get_the_task_of_node(task=task))
    return group_tasks
@api_permission(PERM_CLUSTER_TASK)
def get_task_detailed(req: HttpRequest, task_uuid=None):
    """
    获取任务详情
    """
    uuid = task_uuid or req.query_params.get('uuid', '')
    user = get_user_by_id(get_user_id_from_request(req))
    task = get_visible_task(user, uuid)
    if not task:
        return _task_not_found_response()
    data = async_to_sync(group_task_util.get_the_task_of_node)(task=task)
    data.update({
        'owner_id': task.owner_id,
        'owner_name': task.owner.userName if task.owner else '',
        'suspend_reason': task.suspend_reason,
    })
    return api_success(data=data)
@api_permission(PERM_CLUSTER_TASK)
def get_task_by_uuid(req: HttpRequest, task_uuid=None):
    """
    根据 uuid 获取任务
    """
    user = get_user_by_id(get_user_id_from_request(req))
    task = get_visible_task(
        user,
        task_uuid or req.query_params.get('uuid', ''),
    )
    if not task:
        return _task_not_found_response()
    exec_cycle = {}
    if task.exec_type == 'cycle':
        exec_cycle = async_to_sync(group_task_util.getCycle)(task.uuid)
    r_data = {
        'taskName': task.name,
        'group': task.node_group.id,
        'execCount': task.exec_count,
        'execType': task.exec_type,
        'execTime': task.that_time,
        'execInterval': task.interval,
        'command': task.command,
        'execPath': task.exec_path,
        'enable': task.enable,
        'execCycle': exec_cycle,
        'ownerId': task.owner_id,
        'suspendReason': task.suspend_reason,
    }
    return api_success(data=r_data)
@api_permission(PERM_CLUSTER_TASK)
def command_legal(req: HttpRequest):
    """
    命令是否合法
    """
    disable_command_list: [list[str]] = config().terminal_audit.disable_command_list.split('\n')
    warn_command_list: [list[str]] = config().terminal_audit.warn_command_list.split('\n')
    try:
        data = req.validated_data
    except Exception:
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="请求数据错误"))
    command = data['command'] if data.get('command') is not None else ''
    user = get_user_by_id(get_user_id_from_request(req))
    if authz.is_superuser(user):
        return api_success(data=True)
    if not command:
        return api_fail(message=i18n_text(MSG_TASK_COMMAND_REQUIRED, fallback="请输入命令"))
    if not group_task_util.command_legal(command, warn_command_list):
        return api_success(data=False, message=i18n_text(MSG_TASK_COMMAND_WARNED, fallback="命令在警告列表中"))
    if not group_task_util.command_legal(command, disable_command_list):
        return api_fail(message=i18n_text(MSG_TASK_COMMAND_DISABLED, fallback="命令已禁用"))
    return api_success(data=True)
