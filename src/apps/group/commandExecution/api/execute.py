import os.path

from pathlib import Path

from django.apps import apps
from django.http import HttpRequest
from django.http import HttpResponse

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.auth.services.two_factor import verify_two_factor_for_request
from src.apps.auth.utils.otpUtils import verify_otp_for_request
from src.apps.core.guard.contracts import (
    GuardRequired,
    PreflightResult,
    ReceiptInvalid,
)
from src.apps.core.guard.presentation import preflight_to_dict
from src.apps.group.commandExecution.models import ClusterExecute, ClusterExecuteResult
from src.apps.group.commandExecution.services.execute_service import ExecuteService
from src.apps.group.group_task.utils.group_task_util import is_uuid
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.apps.workers.task_queue import TaskQueue
from src.util import file_util
from src.util.file_util import SizeType
from src.util.logger import Log
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, get_page_content, get_max_page, parse_positive_int
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_COMMAND_DELETED, MSG_COMMAND_NOT_FOUND, MSG_COMMAND_RESULT_NOT_FOUND, MSG_FILE_NOT_FOUND, MSG_GROUP_PERMISSION_DENIED, MSG_OTP_VERIFY_FAILED, MSG_PARAMS_INCOMPLETE, MSG_REQUEST_INVALID, MSG_TASK_COMMAND_DISABLED
from src.util.result import file as result_file
from src.util.permissions import PERM_COMMAND_READ, PERM_COMMAND_EXECUTE


def _request_user(request: HttpRequest):
    """从请求中获取当前用户对象。"""
    return get_user_by_id(get_user_id_from_request(request))


def _guard_required_response(exc: GuardRequired) -> HttpResponse:
    """把 Guard 预检拦截转换为 428 响应。"""
    result = exc.args[0] if exc.args else None
    data = (
        preflight_to_dict(result)
        if isinstance(result, PreflightResult)
        else None
    )
    return api_fail(
        message="该操作需要确认或审批",
        code="GUARD_REQUIRED",
        http_status=428,
        data=data,
    )


def _can_access_task(request: HttpRequest, task: ClusterExecute | None) -> bool:
    """校验当前用户是否有权访问指定集群命令任务。"""
    if task is None:
        return False
    from src.apps.group.manager.repositories.group_access_repository import (
        GroupAccessRepository,
    )
    user = _request_user(request)
    return bool(user and GroupAccessRepository.can_access_group(user, task.group))


def _visible_command_queryset(request: HttpRequest):
    """获取当前用户可见的集群命令任务查询集。"""
    from src.apps.core.authz.service import default_authorization_service as authz
    from src.apps.group.manager.models import Node_Group
    from src.apps.group.manager.repositories.group_access_repository import (
        GroupAccessRepository,
    )
    user = _request_user(request)
    # 预加载 group，避免列表渲染时逐行回查所属集群
    qs = ClusterExecute.objects.select_related('group', 'user')
    if not user:
        return qs.none()
    if authz.is_superuser(user):
        return qs
    # 只取执行记录实际涉及的组，避免把全部节点组都拉进内存
    relevant_groups = list(
        Node_Group.objects.filter(
            id__in=qs.values_list('group_id', flat=True).distinct()
        )
    )
    group_ids = [
        group.id
        for group in relevant_groups
        if GroupAccessRepository.can_access_group(user, group)
    ]
    return qs.filter(group_id__in=group_ids)


def _safe_result_path(base_dir: str, result_uuid: str) -> str | None:
    """校验结果文件路径安全性，防止路径穿越攻击。"""
    base = Path(os.getcwd(), base_dir).resolve()
    target = base.joinpath(str(result_uuid)).resolve()
    if target != base and base in target.parents:
        return str(target)
    return None


@api_permission(PERM_COMMAND_EXECUTE)
def createTask(request: HttpRequest) -> HttpResponse:
    """创建集群命令执行任务。"""
    req_json = request.validated_data
    uid = get_user_id_from_request(request)
    user = get_user_by_id(uid)
    guard_receipt = str(request.headers.get("X-Guard-Receipt") or "").strip()
    guard_async = str(request.headers.get("X-Guard-Async") or "").strip().lower() in {
        "1", "true", "yes",
    }
    try:
        task = ExecuteService.create_command_task_for_user(
            user=user,
            group_id=req_json.get('node_group'),
            shell=req_json.get('shell', ''),
            base_path=req_json.get('base_path', ''),
            strategy=req_json.get('strategy', {}),
            source="api",
            guard_receipt=guard_receipt,
            guard_async=guard_async,
        )
        task_uuid = str(task.uuid)
        data = {
            "task_uuid": task_uuid,
            "uuid": task_uuid,
            "status": task.phase,
        }
        return api_success(data=data, http_status=202 if task.phase == "paused" else 200)
    except GuardRequired as exc:
        return _guard_required_response(exc)
    except ReceiptInvalid as exc:
        return api_fail(message=str(exc), code=exc.code, http_status=400)
    except ValueError as e:
        return api_fail(message=str(e))
    except PermissionError:
        return api_fail(message="当前无权限操作该节点组", http_status=403)


@api_permission(PERM_COMMAND_READ)
def getResultList(request: HttpRequest) -> HttpResponse:
    """获取集群命令执行任务列表。"""
    items: list = []
    params = request.validated_query_params or request.query_params
    page = parse_positive_int(params.get("page"), 1)
    pageSize = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    qs = _visible_command_queryset(request)
    pageQuery = get_page_content(qs, page, pageSize)
    if pageQuery:
        # 一次查出本页涉及的用户与组，避免逐行回查
        user_ids = list({item.get("user_id") for item in pageQuery if item.get("user_id")})
        group_ids = list({item.get("group_id") for item in pageQuery if item.get("group_id")})
        user_map = {u.id: u for u in User.objects.filter(id__in=user_ids)} if user_ids else {}
        from src.apps.group.manager.models import Node_Group as _NG
        group_map = {g.id: g for g in _NG.objects.filter(id__in=group_ids)} if group_ids else {}
        for item in pageQuery:
            user_obj = user_map.get(item.get("user_id"))
            group_obj = group_map.get(item.get("group_id"))
            items.append({
                'uuid': item.get("uuid"),
                'user': user_obj.userName if user_obj else "",
                'group': group_obj.name if group_obj else "",
                'shell': str(item.get("shell")),
                'timestamp': item.get("timestamp"),
            })
    return api_success(data={
        "maxPage": get_max_page(qs.all().count(), pageSize),
        "currentPage": page,
        "list": items,
    })


@api_permission(PERM_COMMAND_READ)
def getResult(request: HttpRequest, task_uuid: str = None) -> HttpResponse:
    """获取集群命令执行结果内容。"""
    r_uuid = task_uuid or request.query_params.get("uuid")
    if not r_uuid:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="uuid不能为空"))
    if not is_uuid(r_uuid):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    execute_result = ClusterExecuteResult.objects.filter(result_uuid=r_uuid).first()
    if not execute_result:
        return api_fail(message=i18n_text(MSG_COMMAND_RESULT_NOT_FOUND, fallback="结果不存在"))
    if not _can_access_task(request, execute_result.task):
        return api_fail(message=i18n_text(MSG_GROUP_PERMISSION_DENIED, fallback="当前无权限查看该集群"), http_status=403)
    save_dir = apps.get_app_config('node_manager').group_command_result_save_dir
    file_path = _safe_result_path(save_dir, r_uuid)
    if not file_path:
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    if not os.path.isfile(file_path):
        return api_fail(message=i18n_text(MSG_FILE_NOT_FOUND, fallback="结果文件不存在"))
    too_big = file_util.file_to_size(str(file_path), SizeType.MB) > 3
    lines = file_util.read_text_file(file_path=str(file_path),
                                     encoding=file_util.file_encode(str(file_path)),
                                     read_lines=4000, is_asc=False) if too_big else \
        file_util.read_text_file(file_path=str(file_path), encoding=file_util.file_encode(str(file_path)))
    return api_success(data={
        "tooBig": too_big,
        "lines": lines
    })


@api_permission(PERM_COMMAND_READ)
def getNodeResultList(request: HttpRequest, task_uuid: str = None) -> HttpResponse:
    """获取集群命令各节点执行结果列表。"""
    uuid = task_uuid or request.query_params.get("uuid")
    if not uuid:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="uuid不能为空"))
    user = get_user_by_id(get_user_id_from_request(request))
    try:
        result_list = ExecuteService.get_node_result_list(uuid, user)
    except PermissionError:
        return api_fail(message=i18n_text(MSG_GROUP_PERMISSION_DENIED, fallback="当前无权限查看该集群"))
    if result_list is None:
        return api_fail(message=i18n_text(MSG_COMMAND_NOT_FOUND, fallback="指令不存在"))
    return api_success(data=result_list)


@api_permission(PERM_COMMAND_READ)
def getCommandInfo(request: HttpRequest, task_uuid: str = None):
    """获取集群命令任务基础信息。"""
    uuid = task_uuid or request.query_params.get("uuid")
    if not uuid:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="uuid不能为空"))
    if not is_uuid(uuid):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    cluster_execute = ExecuteService.get_command_info(uuid)
    if not cluster_execute:
        return api_fail(message=i18n_text(MSG_COMMAND_NOT_FOUND, fallback="指令不存在"))
    if not _can_access_task(request, cluster_execute):
        return api_fail(message=i18n_text(MSG_GROUP_PERMISSION_DENIED, fallback="当前无权限查看该集群"), http_status=403)
    return api_success(data={
        "group": cluster_execute.group.id,
        "shell": cluster_execute.shell,
        "basePath": cluster_execute.base_path,
        "phase": cluster_execute.phase,
        "total_nodes": cluster_execute.total_nodes,
        "succeeded": cluster_execute.succeeded,
        "failed": cluster_execute.failed,
        "skipped": cluster_execute.skipped,
        "started_at": cluster_execute.started_at,
        "completed_at": cluster_execute.completed_at,
        "abort_reason": cluster_execute.abort_reason,
        "strategy": cluster_execute.strategy,
    })


@api_permission(PERM_COMMAND_EXECUTE)
def deleteByUUID(request: HttpRequest, task_uuid: str = None):
    """删除集群命令执行任务。"""
    uuid = task_uuid or request.query_params.get("uuid")
    # OTP 验证码优先从请求体读取，放查询参数会留在访问日志里
    code = ""
    if isinstance(request.validated_data, dict):
        code = request.validated_data.get("code", "")
    if not code:
        code = request.query_params.get("code", "")
    if not uuid:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="uuid不能为空"))
    if not is_uuid(uuid):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    task = ExecuteService.get_command_info(uuid)
    if not task:
        return api_fail(message=i18n_text(MSG_COMMAND_NOT_FOUND, fallback="指令不存在"))
    if not _can_access_task(request, task):
        return api_fail(message=i18n_text(MSG_GROUP_PERMISSION_DENIED, fallback="当前无权限查看该集群"), http_status=403)
    if not verify_two_factor_for_request(request, code, purpose="operation"):
        return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败，请检查您的手机令牌"))
    ExecuteService.delete_command_task(uuid, get_user_id_from_request(request))
    return api_success(message=i18n_text(MSG_COMMAND_DELETED, fallback="删除指令成功"))


@api_permission(PERM_COMMAND_READ)
def downloadResult(request: HttpRequest, task_uuid: str = None):
    """下载集群命令执行结果文件。"""
    uuid = task_uuid or request.query_params.get("uuid")
    if not is_uuid(uuid):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    execute_result = ClusterExecuteResult.objects.filter(result_uuid=uuid).first()
    if not execute_result:
        return api_fail(message=i18n_text(MSG_COMMAND_RESULT_NOT_FOUND, fallback="结果不存在"))
    if not _can_access_task(request, execute_result.task):
        return api_fail(message=i18n_text(MSG_GROUP_PERMISSION_DENIED, fallback="当前无权限查看该集群"), http_status=403)
    save_dir = apps.get_app_config('node_manager').group_command_result_save_dir
    file_path = _safe_result_path(save_dir, uuid)
    if not file_path:
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    return result_file(str(file_path))


@api_permission(PERM_COMMAND_EXECUTE)
def abortTask(request: HttpRequest, task_uuid: str = None) -> HttpResponse:
    """中止集群命令执行任务。"""
    uuid = task_uuid or request.query_params.get("uuid")
    if not uuid:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="uuid不能为空"))
    if not is_uuid(uuid):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    reason = request.validated_data.get("reason", "用户中止")
    actor_id = get_user_id_from_request(request)
    task = ExecuteService.get_command_info(uuid)
    if not task:
        return api_fail(message=i18n_text(MSG_COMMAND_NOT_FOUND, fallback="指令不存在"))
    if not _can_access_task(request, task):
        return api_fail(message=i18n_text(MSG_GROUP_PERMISSION_DENIED, fallback="当前无权限查看该集群"), http_status=403)
    try:
        task = ExecuteService.abort_command_task(uuid, reason, actor_id)
    except ValueError as e:
        return api_fail(message=str(e))
    if task is None:
        return api_fail(message=i18n_text(MSG_COMMAND_NOT_FOUND, fallback="指令不存在"))
    return api_success(message="已发送中止信号")


@api_permission(PERM_COMMAND_READ)
def getTaskProgress(request: HttpRequest, task_uuid: str = None) -> HttpResponse:
    """获取集群命令任务执行进度。"""
    uuid = task_uuid or request.query_params.get("uuid")
    if not uuid:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="uuid不能为空"))
    if not is_uuid(uuid):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    task = ExecuteService.get_task_progress(uuid)
    if not task:
        return api_fail(message=i18n_text(MSG_COMMAND_NOT_FOUND, fallback="指令不存在"))
    if not _can_access_task(request, task):
        return api_fail(message=i18n_text(MSG_GROUP_PERMISSION_DENIED, fallback="当前无权限查看该集群"), http_status=403)
    return api_success(data={
        "phase": task.phase,
        "total_nodes": task.total_nodes,
        "succeeded": task.succeeded,
        "failed": task.failed,
        "skipped": task.skipped,
        "started_at": task.started_at,
        "completed_at": task.completed_at,
        "abort_reason": task.abort_reason,
        "strategy": task.strategy,
    })
