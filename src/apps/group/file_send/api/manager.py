from django.http import HttpResponse, HttpRequest

from django.db import transaction
from django.db.models import Count, Q
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.group.file_send.constants import is_valid_sha256_hex
from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList
from src.apps.group.file_send.utils.taskUtils import exists_task_by_uuid, get_task_by_uuid, exists_file_by_task, \
    exists_node_in_task, get_task_file_name
from src.apps.group.manager.models import Node_Group
from src.apps.group.manager.utils.groupUtil import node_group_id_exists, get_node_group_by_id, GroupUtil
from src.apps.node_manager.models import Node_BaseInfo
from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import PERM_CLUSTER_FILE_SEND
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.response_serializers import api_success, api_fail, i18n_text
from src.util.messages import MSG_FILE_HASH_INVALID, MSG_FILE_NAME_TOO_LONG, MSG_FILE_NOT_FOUND, MSG_FILE_NOT_FOUND_IN_S3, MSG_FILE_SEND_STARTED, MSG_FILE_SEND_TASK_NOT_FOUND, MSG_GROUP_NOT_FOUND, MSG_ILLEGAL_ACCESS, MSG_S3_DOWNLOAD_AUTH_FAILED, MSG_NODE_NOT_FOUND, MSG_PARAMS_INCOMPLETE
from src.util.logger import Log
from src.util.s3Utils import get_presigned_url, file_exists_in_s3
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, get_max_page, parse_positive_int
from src.util.requestUtils import get_user_id_from_request, get_node_uuid_from_request, is_node_request
DOWNLOAD_URL_EXPIRES = 15 * 60
MAX_FILE_NAME_LENGTH = 255
def _can_access_group(user, group) -> bool:
    """判断用户是否有权访问指定集群（对象级授权校验）。"""
    from src.apps.group.manager.repositories.group_access_repository import (
        GroupAccessRepository,
    )
    return bool(user and GroupAccessRepository.can_access_group(user, group))
def _validate_file_hash(file_hash: str) -> bool:
    """校验文件哈希是否为合法的 SHA-256 十六进制串。"""
    return is_valid_sha256_hex(file_hash)
@api_permission(PERM_CLUSTER_FILE_SEND)
def get_distribution_tasks(request: HttpRequest) -> HttpResponse:
    """
    获取文件分发任务列表
    """
    params = request.validated_query_params or request.query_params
    page_index = parse_positive_int(params.get("page"), 1)
    page_size = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    user = get_user_by_id(get_user_id_from_request(request))
    qs = File_DistributionTask.objects.select_related('group', 'creator').order_by('-creation_time')
    if user:
        qs = qs.filter(group_id__in=[
            group.id
            for group in Node_Group.objects.all()
            if _can_access_group(user, group)
        ])
    else:
        qs = qs.none()
    # 用 annotate 一次性带出各类进度计数，避免逐行查询
    qs = qs.annotate(
        activity_count=Count('progress', filter=Q(progress__status='Activity'), distinct=True),
        success_count=Count('progress', filter=Q(progress__status='Success'), distinct=True),
        failure_count=Count('progress', filter=Q(progress__status='Failure'), distinct=True),
        offline_count=Count('progress', filter=Q(progress__status='Offline'), distinct=True),
    )
    total = qs.count()
    start = (page_index - 1) * page_size
    page_tasks = list(qs[start:start + page_size])
    items: list = []
    for task in page_tasks:
        items.append({
            'uuid': task.uuid,
            'group': {
                'id': task.group.id,
                'name': task.group.name,
            },
            'receive_directory': task.receive_directory,
            'ctime': task.creation_time,
            'creator': {
                'id': task.creator.id,
                'user_name': task.creator.userName
            },
            'progress': {
                'activity': task.activity_count,
                'success': task.success_count,
                'failure': task.failure_count,
                'offline': task.offline_count,
            }
        })
    default_audit_publisher.write_access_log(
        get_user_id_from_request(request),
        request,
        "集群文件分发",
        f"获取文件分发任务列表(页码: {page_index} 页大小: {page_size})"
    )
    return api_success(data={
        "maxPage": get_max_page(total, page_size),
        "currentPage": page_index,
        "list": items
    })
@api_permission(PERM_CLUSTER_FILE_SEND)
def create_distribution_task(request: HttpRequest) -> HttpResponse:
    """
    创建文件分发任务
    """
    req_json = request.validated_data
    user = get_user_by_id(get_user_id_from_request(request))
    group_id: int = req_json['group_id']
    files: list = req_json['files']
    receive_directory: str = req_json['receive_directory']
    if not node_group_id_exists(group_id):
        return api_fail(message=i18n_text(MSG_GROUP_NOT_FOUND, fallback="集群不存在"))
    group = get_node_group_by_id(group_id)
    if not _can_access_group(user, group):
        return api_fail(message=i18n_text(MSG_ILLEGAL_ACCESS, fallback="非法访问"), http_status=403)
    if not isinstance(files, list):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    for file in files:
        file_name = file.get('file_name') if isinstance(file, dict) else None
        file_hash = file.get('hash') if isinstance(file, dict) else None
        if not file_name or not file_hash:
            return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="文件参数不完整"))
        if len(file_name) > MAX_FILE_NAME_LENGTH:
            return api_fail(message=i18n_text(MSG_FILE_NAME_TOO_LONG, fallback="文件名过长"))
        if not _validate_file_hash(file_hash):
            return api_fail(message=i18n_text(MSG_FILE_HASH_INVALID, fallback="文件哈希格式不正确"))
        if not file_exists_in_s3(file_hash):
            return api_fail(message=i18n_text(MSG_FILE_NOT_FOUND_IN_S3, fallback=f"文件 {file_name} 不存在于S3存储中！", fileName=file_name))
    with transaction.atomic():
        task: File_DistributionTask = File_DistributionTask.objects.create(
            group=group,
            receive_directory=receive_directory,
            creator=user
        )
        gutil = GroupUtil(group)
        for node in gutil.get_node_list():
            node_info = Node_BaseInfo.objects.filter(node=node)
            status: str = 'Activity'
            if not node_info.exists():
                status = 'Failure'
            elif not node_info.first().online:
                status = 'Offline'
            task.progress.add(File_DistributionTask.Progress.objects.create(
                node=node,
                status=status
            ))
        for file in files:
            file_name = file.get('file_name')
            file_hash = file.get('hash')
            f = FileDistribution_FileList.objects.filter(file_hash=file_hash)
            fn = FileDistribution_FileList.FileName.objects.create(name=file_name, task=task)
            if f.exists():
                f = f.first()
                f.file_name.add(fn)
            else:
                f = FileDistribution_FileList.objects.create(file_hash=file_hash, uploader=user)
                f.file_name.add(fn)
            f.save()
            task.files.add(f)
    default_audit_publisher.write_audit(
        user,
        '创建任务',
        '集群文件分发',
        f'集群：{group.name} 任务uuid: {task.uuid}',
    )
    try:
        import uuid as _uuid
        from datetime import datetime as _dt
        from src.apps.core.events.bus import default_event_bus
        from src.apps.core.contracts.events import DomainEvent
        from src.apps.group.events import ClusterEventTypes
        default_event_bus.publish(DomainEvent(
            event_id=str(_uuid.uuid4()),
            event_type=ClusterEventTypes.FILE_DISTRIBUTION_CREATED,
            occurred_at=_dt.now(),
            actor=None,
            payload={
                'task_uuid': str(task.uuid),
                'group_id': group_id,
                'files': files,
                'receive_directory': receive_directory,
            },
            aggregate_type="FileDistribution",
            aggregate_id=str(task.uuid),
        ))
    except Exception as exc:
        Log.warning(f"发布文件分发创建事件失败: {exc}")
    gutil.send_event_to_all_nodes('download_files', {
        'task': str(task.uuid),
        'files': [{
            'hash': file.get('hash'),
            'file_name': file.get('file_name'),
        } for file in files],
        'save_path': receive_directory,
    })
    return api_success(message=i18n_text(MSG_FILE_SEND_STARTED, fallback="开始文件分发"))
@api_permission(PERM_CLUSTER_FILE_SEND)
def get_distribution_task_info(request: HttpRequest, task_id: str = None) -> HttpResponse:
    """
    获取文件分发任务信息
    """
    task_id = task_id or request.query_params.get('uuid')
    if not task_id:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not exists_task_by_uuid(task_id):
        return api_fail(message=i18n_text(MSG_FILE_SEND_TASK_NOT_FOUND, fallback="分发任务不存在"))
    task = get_task_by_uuid(task_id)
    user = get_user_by_id(get_user_id_from_request(request))
    if not _can_access_group(user, task.group):
        return api_fail(
            message=i18n_text(MSG_ILLEGAL_ACCESS, fallback="无权访问该集群"),
            code="PERMISSION_DENIED",
            http_status=403,
        )
    return api_success(data={
        "uuid": task.uuid,
        "group": {
            "id": task.group.id,
            "name": task.group.name,
        },
        "file_list": [{
            "file_name": get_task_file_name(task, file.file_hash) or file.file_hash,
            "hash": file.file_hash
        } for file in task.files.all()],
        "ctime": task.creation_time,
        "creator": {
            'id': task.creator.id,
            'user_name': task.creator.userName
        },
        "progress": {
            progress.node.name: {
                'status': progress.status,
                'success_files': [
                    get_task_file_name(task, file.file_hash) or file.file_hash
                    for file in progress.success_files.all()
                ],
                'failure_files': [
                    get_task_file_name(task, file.file_hash) or file.file_hash
                    for file in progress.failure_files.all()
                ],
            } for progress in task.progress.all()
        }
    })
def download_file(request: HttpRequest) -> HttpResponse:
    """节点换取文件下载预签名 URL 的授权接口（仅节点可调用）。"""
    task_id = request.query_params.get('task')
    file_id = request.query_params.get('file')
    node_uuid = get_node_uuid_from_request(request)
    if not is_node_request(request) or not node_uuid:
        return api_fail(message=i18n_text(MSG_ILLEGAL_ACCESS, fallback="非法访问：仅节点可获取下载授权"), http_status=403)
    if not task_id or not file_id:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not _validate_file_hash(file_id):
        return api_fail(message=i18n_text(MSG_FILE_HASH_INVALID, fallback="文件哈希格式不正确"))
    try:
        node = get_node_by_uuid(node_uuid)
    except Exception:
        return api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"), http_status=403)
    if not exists_task_by_uuid(task_id):
        return api_fail(message=i18n_text(MSG_FILE_SEND_TASK_NOT_FOUND, fallback="分发任务不存在"))
    task = get_task_by_uuid(task_id)
    if not exists_node_in_task(task, node):
        return api_fail(message=i18n_text(MSG_ILLEGAL_ACCESS, fallback="非法访问：文件未分配到该节点"), http_status=403)
    file = task.files.all().filter(file_hash=file_id)
    if not file.exists() or not exists_file_by_task(task, file_id):
        return api_fail(message=i18n_text(MSG_FILE_NOT_FOUND, fallback="文件不存在"))
    if not file_exists_in_s3(file_id):
        return api_fail(message=i18n_text(MSG_FILE_NOT_FOUND_IN_S3, fallback="文件不存在于S3存储"))
    presigned_url = get_presigned_url(file_id, DOWNLOAD_URL_EXPIRES)
    if not presigned_url:
        return api_fail(message=i18n_text(MSG_S3_DOWNLOAD_AUTH_FAILED, fallback="S3存储下载授权生成失败"))
    # 票据 URL 是站内相对路径；节点是独立进程，必须回绝对地址。
    from src.util.s3Utils import absolute_url
    presigned_url = absolute_url(presigned_url)
    file_obj = file.first()
    file_name_obj = file_obj.file_name.all().filter(task=task).first()
    return api_success(data={
        'url': presigned_url,
        'expires': DOWNLOAD_URL_EXPIRES,
        'file_name': file_name_obj.name if file_name_obj else file_id,
    }, url=presigned_url)
