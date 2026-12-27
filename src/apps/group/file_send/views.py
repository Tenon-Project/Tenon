"""集群文件分发的 HTTP 视图：上传、任务管理、下载与进度推送。"""
import hashlib
import json

from django.db import transaction
from django.db.models import Count, Q
from drf_spectacular.utils import OpenApiTypes, extend_schema
from rest_framework.views import APIView

from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.node_manager.rpc import default_file_rpc
from src.util.drf_views import SerializerAPIView
from src.util.permissions import PERM_CLUSTER_FILE_SEND
from src.util.response_serializers import api_fail, api_success, i18n_text
from src.util.sse_stream import SSEPollResult, polling_sse_response

from src.apps.group.file_send.api import manager, upload
from src.apps.group.file_send.models import (
    DistributionNodeProgress,
    DistributionTaskV2,
    FileBundle,
    FileBundleEntry,
    File_DistributionTask,
)
from src.apps.group.file_send.serializers import (
    DEFAULT_DEPLOY_DIRECTORY,
    DistributionDownloadQuerySerializer,
    DistributionTaskCreateSerializer,
    DistributionTaskDetailResponseSerializer,
    DistributionTaskListQuerySerializer,
    DistributionTaskListResponseSerializer,
    DistributionTaskV2CreateSerializer,
    FileUploadPresignSerializer,
    FileUploadPresignResponseSerializer,
    FileUploadCompleteResponseSerializer,
    FileSendMessageResponseSerializer,
)
from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
from src.apps.group.file_send.utils.taskUtils import get_task_file_name
from src.apps.group.manager.models import Node_Group
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.s3Utils import file_exists_in_s3
from src.util.requestUtils import get_user_id_from_request


def _can_access_group(user, group) -> bool:
    """检查用户是否可以访问指定集群（IDOR 防护）"""
    from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
    from src.apps.core.authz.service import default_authorization_service as authz
    if not user:
        return False
    if authz.is_superuser(user):
        return True
    return GroupAccessRepository.can_access_group(user, group)


def _create_bundle_from_uploaded_files(*, files: list[dict], bundle_name: str, creator):
    """由已上传文件清单创建文件包及其条目。"""
    entries = [
        {
            "rel_path": item["rel_path"],
            "file_hash": item["hash"],
            "size": int(item.get("size") or 0),
            "mode": item.get("mode") or "0644",
        }
        for item in files
    ]
    manifest = json.dumps(entries, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    bundle = FileBundle.objects.create(
        name=bundle_name or (files[0]["file_name"] if files else "文件分发包"),
        bundle_type="file" if len(files) == 1 else "archive",
        total_size=sum(entry["size"] for entry in entries),
        file_count=len(entries),
        manifest_hash=hashlib.sha256(manifest.encode("utf-8")).hexdigest(),
        creator=creator,
    )
    FileBundleEntry.objects.bulk_create(
        FileBundleEntry(
            bundle=bundle,
            rel_path=entry["rel_path"],
            file_hash=entry["file_hash"],
            size=entry["size"],
            mode=entry["mode"],
        )
        for entry in entries
    )
    return bundle


class FileUploadPresignAPIView(SerializerAPIView):
    """上传预签名授权视图。"""

    request_serializer_classes = {"post": FileUploadPresignSerializer}
    response_serializer_classes = {"post": FileUploadPresignResponseSerializer}

    @extend_schema(request=FileUploadPresignSerializer, responses=FileUploadPresignResponseSerializer)
    def post(self, request):
        """签发直传 S3 存储的短时上传地址。"""
        return upload.presign_upload(request)


class FileUploadCompleteAPIView(SerializerAPIView):
    """上传完成确认视图。"""

    request_serializer_classes = {"post": FileUploadPresignSerializer}
    response_serializer_classes = {"post": FileUploadCompleteResponseSerializer}

    @extend_schema(request=FileUploadPresignSerializer, responses=FileUploadCompleteResponseSerializer)
    def post(self, request):
        """确认直传结果并纳入文件分发。"""
        return upload.complete_upload(request)


class FileTasksAPIView(SerializerAPIView):
    """分发任务列表与创建视图（V1）。"""

    query_serializer_classes = {"get": DistributionTaskListQuerySerializer}
    request_serializer_classes = {"post": DistributionTaskCreateSerializer}
    response_serializer_classes = {
        "get": DistributionTaskListResponseSerializer,
        "post": FileSendMessageResponseSerializer,
    }

    @extend_schema(parameters=[DistributionTaskListQuerySerializer], responses=DistributionTaskListResponseSerializer)
    def get(self, request):
        """获取分发任务分页列表。"""
        return manager.get_distribution_tasks(request)

    @extend_schema(request=DistributionTaskCreateSerializer, responses=FileSendMessageResponseSerializer)
    def post(self, request):
        """创建分发任务。"""
        return manager.create_distribution_task(request)


class FileTaskDetailAPIView(SerializerAPIView):
    """分发任务详情视图（V1）。"""

    response_serializer_class = DistributionTaskDetailResponseSerializer

    @extend_schema(responses=DistributionTaskDetailResponseSerializer)
    def get(self, request, task_id):
        """获取分发任务详情。"""
        return manager.get_distribution_task_info(request, task_id=task_id)


class FileTaskRetryFailedAPIView(APIView):
    """文件分发失败节点重试入口（V1）。"""

    @api_permission(PERM_CLUSTER_FILE_SEND)
    def post(self, request, task_id):
        """将失败/离线节点重置为进行中并重新派发文件下载。"""
        try:
            task = File_DistributionTask.objects.select_related("group").get(uuid=task_id)
        except File_DistributionTask.DoesNotExist:
            return api_fail(message=i18n_text("MSG_FILE_SEND_TASK_NOT_FOUND", fallback="分发任务不存在"))

        user = get_user_by_id(get_user_id_from_request(request))
        if not _can_access_group(user, task.group):
            return api_fail(
                message=i18n_text("MSG_ILLEGAL_ACCESS", fallback="无权访问该集群"),
                http_status=403,
            )

        file_entries = [
            {
                "hash": file.file_hash,
                "file_name": get_task_file_name(task, file.file_hash) or file.file_hash,
            }
            for file in task.files.all()
        ]
        retried_nodes = []

        with transaction.atomic():
            locked_task = File_DistributionTask.objects.select_for_update().get(uuid=task.uuid)
            failed_progress = list(
                File_DistributionTask.Progress.objects.select_for_update()
                .select_related("node")
                .filter(progress=locked_task, status__in=("Failure", "Offline"))
            )
            if not failed_progress:
                return api_fail(message="没有需要重试的失败节点")

            for progress in failed_progress:
                progress.status = "Activity"
                progress.failure_files.clear()
                progress.save(update_fields=["status"])
                retried_nodes.append(progress.node)

            task_uuid = str(locked_task.uuid)
            receive_directory = locked_task.receive_directory

            def dispatch_retry():
                """事务提交后向重试节点派发下载 RPC。"""
                for node in retried_nodes:
                    try:
                        default_file_rpc.download_tasks(
                            str(node.uuid),
                            task=task_uuid,
                            save_path=receive_directory,
                            files=file_entries,
                        )
                    except GatewayRpcError as exc:
                        Log.warning(f"[FileSend] 重试文件下载 RPC 失败 node={node.uuid} code={exc.code}: {exc.message}")

            transaction.on_commit(dispatch_retry)

        return api_success(data={"task_uuid": str(task.uuid), "retried_count": len(retried_nodes)})


class FileTaskRetryFailedV2APIView(APIView):
    """文件分发失败节点重试入口（V2）。"""

    @api_permission(PERM_CLUSTER_FILE_SEND)
    def post(self, request, task_id):
        """经 V2 服务重试失败节点。"""
        try:
            task = DistributionTaskV2.objects.select_related("group").get(uuid=task_id)
        except DistributionTaskV2.DoesNotExist:
            return api_fail(message=i18n_text("MSG_FILE_SEND_TASK_NOT_FOUND", fallback="分发任务不存在"))

        user = get_user_by_id(get_user_id_from_request(request))
        if not _can_access_group(user, task.group):
            return api_fail(
                message=i18n_text("MSG_ILLEGAL_ACCESS", fallback="无权访问该集群"),
                http_status=403,
            )

        try:
            result = FileSendServiceV2.retry_failed_nodes(
                task_uuid=str(task.uuid),
                expected_group_id=task.group_id,
            )
        except DistributionTaskV2.DoesNotExist:
            return api_fail(
                message=i18n_text(
                    "MSG_FILE_SEND_TASK_NOT_FOUND",
                    fallback="分发任务不存在",
                )
            )
        except PermissionError:
            return api_fail(
                message=i18n_text("MSG_ILLEGAL_ACCESS", fallback="无权访问该集群"),
                http_status=403,
            )

        if result.retried_count == 0:
            return api_fail(message="没有需要重试的失败节点")
        return api_success(
            data={
                "task_uuid": result.task_uuid,
                "retried_count": result.retried_count,
            }
        )


class FileDownloadAPIView(SerializerAPIView):
    """分发文件下载视图。"""

    query_serializer_classes = {"get": DistributionDownloadQuerySerializer}

    @extend_schema(parameters=[DistributionDownloadQuerySerializer], responses=OpenApiTypes.BINARY)
    def get(self, request):
        """签发分发文件预签名下载地址。"""
        return manager.download_file(request)


class FileTasksV2APIView(APIView):
    """文件分发任务列表与创建（V2）。"""

    @api_permission(PERM_CLUSTER_FILE_SEND)
    def get(self, request):
        """获取 V2 分发任务列表（按用户组访问权限过滤）"""
        page = int(request.query_params.get("page", 1))
        page_size = int(request.query_params.get("pageSize", 20))
        user = get_user_by_id(get_user_id_from_request(request))
        qs = DistributionTaskV2.objects.select_related("group", "bundle", "creator").order_by("-created_at")
        # 非超管仅可见自己有权限的集群任务
        from src.apps.core.authz.service import default_authorization_service as authz
        if user and not authz.is_superuser(user):
            from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
            accessible_group_ids = [
                g.id for g in Node_Group.objects.all()
                if GroupAccessRepository.can_access_group(user, g)
            ]
            qs = qs.filter(group_id__in=accessible_group_ids)
        elif not user:
            qs = qs.none()
        # 用 annotate 一次性带出进度统计，避免逐行查询
        qs = qs.annotate(
            progress_total=Count('node_progress', distinct=True),
            progress_success=Count('node_progress', filter=Q(node_progress__status='success'), distinct=True),
            progress_failure=Count('node_progress', filter=Q(node_progress__status='failure'), distinct=True),
            progress_pending=Count('node_progress', filter=Q(node_progress__status='pending'), distinct=True),
            progress_running=Count(
                'node_progress',
                filter=~Q(node_progress__status__in=('pending', 'success', 'failure')),
                distinct=True,
            ),
        )
        total = qs.count()
        start = (page - 1) * page_size
        tasks = list(qs[start : start + page_size])
        items = []
        for task in tasks:
            items.append({
                "uuid": str(task.uuid),
                "group": {"id": task.group.id, "name": task.group.name},
                "bundle": {"uuid": str(task.bundle.uuid), "name": task.bundle.name},
                "receive_directory": task.receive_directory,
                "status": task.status,
                "ctime": task.created_at,
                "created_at": task.created_at,
                "completed_at": task.completed_at,
                "creator": {"id": task.creator.id, "user_name": task.creator.userName},
                "progress_summary": {
                    "total": task.progress_total,
                    "success": task.progress_success,
                    "failure": task.progress_failure,
                    "pending": task.progress_pending,
                    "running": task.progress_running,
                },
            })
        return api_success(data={
            "maxPage": max(1, -(-total // page_size)),
            "currentPage": page,
            "list": items,
        })

    @api_permission(PERM_CLUSTER_FILE_SEND)
    def post(self, request):
        """创建 V2 文件分发任务"""
        serializer = DistributionTaskV2CreateSerializer(data=request.data)
        if not serializer.is_valid():
            return api_fail(message=serializer.errors, http_status=400)
        data = serializer.validated_data
        bundle_uuid = data.get("bundle_uuid")
        group_id = data.get("group_id")
        receive_directory = data.get("receive_directory", DEFAULT_DEPLOY_DIRECTORY)
        strategy = data.get("strategy", {})

        try:
            group = Node_Group.objects.get(id=group_id)
        except Node_Group.DoesNotExist:
            return api_fail(message=i18n_text("MSG_GROUP_NOT_FOUND", fallback="集群不存在"))

        user = get_user_by_id(get_user_id_from_request(request))

        # 目标集群必须对当前用户可见，否则等同于跨集群越权
        if not _can_access_group(user, group):
            return api_fail(
                message=i18n_text("MSG_ILLEGAL_ACCESS", fallback="无权访问该集群"),
                http_status=403,
            )

        files = data.get("files") or []
        if files:
            missing_files = [
                item["file_name"]
                for item in files
                if not file_exists_in_s3(item["hash"])
            ]
            if missing_files:
                return api_fail(
                    message=i18n_text(
                        "MSG_FILE_NOT_FOUND_IN_S3",
                        fallback=f"文件 {missing_files[0]} 不存在于S3存储中！",
                        fileName=missing_files[0],
                    )
                )

        try:
            with transaction.atomic():
                if bundle_uuid:
                    try:
                        bundle = FileBundle.objects.select_for_update().get(uuid=bundle_uuid)
                    except FileBundle.DoesNotExist:
                        return api_fail(message=i18n_text("MSG_FILE_BUNDLE_NOT_FOUND", fallback="文件包不存在"))
                    from src.apps.core.authz.service import default_authorization_service as authz
                    if bundle.creator_id != user.id and not authz.is_superuser(user):
                        return api_fail(
                            message=i18n_text("MSG_ILLEGAL_ACCESS", fallback="无权访问该文件包"),
                            http_status=403,
                        )
                else:
                    bundle = _create_bundle_from_uploaded_files(
                        files=files,
                        bundle_name=data.get("bundle_name") or "",
                        creator=user,
                    )
                task = FileSendServiceV2.create_task(
                    bundle=bundle,
                    group=group,
                    receive_directory=receive_directory,
                    strategy=strategy,
                    creator=user,
                )
        except ValueError as e:
            return api_fail(message=str(e))
        except PermissionError as e:
            return api_fail(message=str(e), http_status=403)

        return api_success(data={"uuid": str(task.uuid), "bundle_uuid": str(bundle.uuid)}, message="分发任务已创建")


class FileTaskDetailV2APIView(APIView):
    """文件分发任务详情（V2）。"""

    @api_permission(PERM_CLUSTER_FILE_SEND)
    def get(self, request, task_id):
        """获取 V2 分发任务详情（含各节点进度）（IDOR 组访问校验）"""
        try:
            task = DistributionTaskV2.objects.select_related(
                "group", "bundle", "creator"
            ).get(uuid=task_id)
        except DistributionTaskV2.DoesNotExist:
            return api_fail(message=i18n_text("MSG_FILE_SEND_TASK_NOT_FOUND", fallback="分发任务不存在"))

        # 任务所属集群必须对当前用户可见，否则等同于跨集群越权
        user = get_user_by_id(get_user_id_from_request(request))
        if not _can_access_group(user, task.group):
            return api_fail(
                message=i18n_text("MSG_ILLEGAL_ACCESS", fallback="无权访问该集群"),
                http_status=403,
            )

        entries = list(task.bundle.entries.values("rel_path", "file_hash", "size", "mode"))
        file_list = [
            {"file_name": entry["rel_path"], "hash": entry["file_hash"]}
            for entry in entries
        ]
        node_progress = []
        for prog in task.node_progress.select_related("node").all():
            node_progress.append({
                "node_uuid": str(prog.node.uuid),
                "node_name": prog.node.name,
                "status": prog.status,
                "downloaded_files": prog.downloaded_files,
                "total_files": prog.total_files,
                "error_message": prog.error_message,
                "updated_at": prog.updated_at,
            })

        return api_success(data={
            "uuid": str(task.uuid),
            "group": {"id": task.group.id, "name": task.group.name},
            "bundle": {
                "uuid": str(task.bundle.uuid),
                "name": task.bundle.name,
                "type": task.bundle.bundle_type,
                "file_count": task.bundle.file_count,
                "total_size": task.bundle.total_size,
            },
            "entries": entries,
            "file_list": file_list,
            "receive_directory": task.receive_directory,
            "strategy": task.strategy,
            "status": task.status,
            "ctime": task.created_at,
            "created_at": task.created_at,
            "completed_at": task.completed_at,
            "creator": {"id": task.creator.id, "user_name": task.creator.userName},
            "node_progress": node_progress,
        })


class FileTaskProgressSSEView(APIView):
    """分发任务进度 SSE 推送（V1）。"""

    @api_permission(PERM_CLUSTER_FILE_SEND)
    def get(self, request, task_id):
        """流式推送任务进度变化（V1）。"""
        try:
            task = File_DistributionTask.objects.select_related("group").get(uuid=task_id)
        except File_DistributionTask.DoesNotExist:
            return api_fail(message=i18n_text("MSG_FILE_SEND_TASK_NOT_FOUND", fallback="分发任务不存在"))

        user = get_user_by_id(get_user_id_from_request(request))
        if not _can_access_group(user, task.group):
            return api_fail(
                message=i18n_text("MSG_ILLEGAL_ACCESS", fallback="无权访问该集群"),
                http_status=403,
            )

        task_uuid = task.uuid
        last_snapshot: list[str | None] = [None]

        def produce_progress() -> SSEPollResult:
            """读取一次分发进度快照；仅在变化时产出事件。"""
            progress_rows = list(
                File_DistributionTask.Progress.objects.filter(
                    progress__uuid=task_uuid,
                )
                .select_related("node")
                .annotate(
                    success_count=Count("success_files", distinct=True),
                    failure_count=Count("failure_files", distinct=True),
                )
            )
            snapshot = [
                {
                    "node_uuid": str(prog.node.uuid),
                    "node_name": prog.node.name,
                    "status": prog.status,
                    "downloaded_files": prog.success_count,
                    "total_files": prog.success_count + prog.failure_count,
                    "error_message": "",
                }
                for prog in progress_rows
            ]
            all_done = bool(progress_rows) and all(
                p.status in ("Success", "Failure", "Offline")
                for p in progress_rows
            )
            events: list[tuple[str, object]] = []
            snapshot_json = json.dumps(snapshot, ensure_ascii=False)
            if snapshot_json != last_snapshot[0]:
                last_snapshot[0] = snapshot_json
                events.append(("progress", snapshot))
            if all_done:
                events.append(("done", {"status": "completed"}))
            return SSEPollResult(events=tuple(events), done=all_done)

        return polling_sse_response(produce_progress, request=request)


class FileTaskProgressV2SSEView(APIView):
    """分发任务进度 SSE 推送（V2）。"""

    @api_permission(PERM_CLUSTER_FILE_SEND)
    def get(self, request, task_id):
        """流式推送任务进度变化（IDOR 组访问校验）。"""
        try:
            task = DistributionTaskV2.objects.select_related("group").get(uuid=task_id)
        except DistributionTaskV2.DoesNotExist:
            return api_fail(message=i18n_text("MSG_FILE_SEND_TASK_NOT_FOUND", fallback="分发任务不存在"))

        # 任务所属集群必须对当前用户可见，否则等同于跨集群越权
        user = get_user_by_id(get_user_id_from_request(request))
        if not _can_access_group(user, task.group):
            return api_fail(
                message=i18n_text("MSG_ILLEGAL_ACCESS", fallback="无权访问该集群"),
                http_status=403,
            )

        task_uuid = task.uuid
        last_snapshot: list[str | None] = [None]

        def produce_progress() -> SSEPollResult:
            """读取一次 V2 分发进度快照；仅在变化时产出事件。"""
            progress_rows = list(
                DistributionNodeProgress.objects.filter(task_id=task_uuid)
                .select_related("node")
            )
            task_status = (
                DistributionTaskV2.objects.filter(uuid=task_uuid)
                .values_list("status", flat=True)
                .first()
            )
            snapshot = [
                {
                    "node_uuid": str(prog.node.uuid),
                    "node_name": prog.node.name,
                    "status": prog.status,
                    "downloaded_files": prog.downloaded_files,
                    "total_files": prog.total_files,
                    "error_message": prog.error_message,
                }
                for prog in progress_rows
            ]
            done = task_status in ("completed", "partial", "failed")
            events: list[tuple[str, object]] = []
            snapshot_json = json.dumps(snapshot, ensure_ascii=False)
            if snapshot_json != last_snapshot[0]:
                last_snapshot[0] = snapshot_json
                events.append(("progress", snapshot))
            if done:
                events.append(("done", {"status": task_status}))
            return SSEPollResult(events=tuple(events), done=done)

        return polling_sse_response(produce_progress, request=request)
