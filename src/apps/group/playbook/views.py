"""Playbook模块视图。"""

from django.db import transaction
from django.utils import timezone
from drf_spectacular.utils import extend_schema
from src.util.drf_views import SerializerAPIView
from src.util.response_serializers import api_success, api_fail, i18n_text
from src.util.messages import MSG_PARAMS_INCOMPLETE, MSG_REQUEST_INVALID
from src.util.permissions import PERM_PLAYBOOK_READ, PERM_PLAYBOOK_EDIT, PERM_PLAYBOOK_RUN
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.requestUtils import get_user_id_from_request

from src.apps.group.playbook.serializers import (
    TemplateListQuerySerializer,
    TemplateCreateSerializer,
    TemplateUpdateSerializer,
    TemplateListResponseSerializer,
    TemplateDetailResponseSerializer,
    PlaybookListQuerySerializer,
    PlaybookCreateSerializer,
    PlaybookUpdateSerializer,
    PlaybookListResponseSerializer,
    PlaybookDetailResponseSerializer,
    PlaybookRunRequestSerializer,
    PlaybookRunActionResponseSerializer,
    PlaybookRunResponseSerializer,
    PlaybookRunListQuerySerializer,
    PlaybookRunListResponseSerializer,
    PlaybookMessageResponseSerializer,
)
from src.apps.group.playbook.services.playbook_service import TemplateService, PlaybookService
from src.apps.group.playbook.services.playbook_preview_service import PlaybookPreviewService
from src.apps.group.playbook.models import PlaybookRun
from src.apps.group.manager.models import Node_Group
from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
from src.apps.group.manager.services.group_resolver import group_resolver
from src.apps.group.playbook.tasks import enqueue_playbook_run
from src.apps.user_manager.util.userUtils import get_user_by_id


def _serialize_template(template):
    """序列化命令模板为字典。

    Args:
        template: CommandTemplate 实例。

    Returns:
        模板字段字典。
    """
    owner_name = None
    if template.owner:
        owner_name = template.owner.userName
    return {
        "uuid": str(template.uuid),
        "name": template.name,
        "description": template.description,
        "body": template.body,
        "params_schema": template.params_schema,
        "audit_level": template.audit_level,
        "owner": owner_name,
        "version": template.version,
        "created_at": template.created_at,
        "updated_at": template.updated_at,
    }


def _serialize_playbook(playbook):
    """序列化 Playbook 及其步骤为字典。

    Args:
        playbook: Playbook 实例。

    Returns:
        包含步骤列表的 Playbook 字段字典。
    """
    owner_name = None
    if playbook.owner:
        owner_name = playbook.owner.userName
    steps = []
    for step in playbook.steps.all().order_by("order"):
        step_data = {
            "uuid": str(step.uuid),
            "order": step.order,
            "name": step.name,
            "template_uuid": str(step.template.uuid),
            "template_name": step.template.name,
            "params_override": step.params_override,
            "on_failure": step.on_failure,
            "rollback_template_uuid": str(step.rollback_template.uuid) if step.rollback_template else None,
            "rollback_template_name": step.rollback_template.name if step.rollback_template else None,
            "rollback_params": step.rollback_params,
            "register_as": step.register_as,
        }
        steps.append(step_data)
    return {
        "uuid": str(playbook.uuid),
        "name": playbook.name,
        "description": playbook.description,
        "owner": owner_name,
        "steps": steps,
        "created_at": playbook.created_at,
        "updated_at": playbook.updated_at,
    }


def _serialize_run(run):
    """序列化 PlaybookRun 及其步骤运行记录为字典。

    Args:
        run: PlaybookRun 实例。

    Returns:
        包含步骤运行记录的 PlaybookRun 字段字典。
    """
    owner_name = None
    if run.started_by:
        owner_name = run.started_by.userName
    group_name = run.target_group.name
    step_runs = []
    for sr in run.step_runs.all().select_related("step"):
        step_runs.append({
            "uuid": str(sr.uuid),
            "step_order": sr.step.order,
            "step_name": sr.step.name,
            "execute_uuid": str(sr.execute.uuid) if sr.execute else None,
            "status": sr.status,
            "started_at": sr.started_at,
            "completed_at": sr.completed_at,
        })
    return {
        "uuid": str(run.uuid),
        "playbook_uuid": str(run.playbook.uuid),
        "playbook_name": run.playbook.name,
        "target_group_id": run.target_group.id,
        "target_group_name": group_name,
        "status": run.status,
        "current_step": run.current_step,
        "started_by": owner_name,
        "started_at": run.started_at,
        "completed_at": run.completed_at,
        "variables": run.variables,
        "step_runs": step_runs,
    }


def _visible_run_queryset(request):
    """按当前最终用户的集群对象范围过滤运行记录查询集。

    Args:
        request: 当前 DRF 请求对象。

    Returns:
        限定在可见集群范围内的 PlaybookRun QuerySet。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    visible_group_ids = GroupAccessRepository.visible_group_ids_for_user(user)
    return PlaybookRun.objects.select_related(
        "playbook", "target_group", "started_by",
    ).filter(target_group_id__in=visible_group_ids)


class TemplateListCreateAPIView(SerializerAPIView):
    """命令模板列表查询与创建接口。"""

    query_serializer_classes = {"get": TemplateListQuerySerializer}
    request_serializer_classes = {"post": TemplateCreateSerializer}
    response_serializer_classes = {
        "get": TemplateListResponseSerializer,
        "post": PlaybookMessageResponseSerializer,
    }

    @extend_schema(parameters=[TemplateListQuerySerializer], responses=TemplateListResponseSerializer)
    @api_permission(PERM_PLAYBOOK_READ)
    def get(self, request):
        """分页查询命令模板列表。

        Args:
            request: 当前 HTTP 请求对象。

        Returns:
            包含分页信息与模板列表的 API 响应。
        """
        params = request.validated_query_params or request.query_params
        page = int(params.get("page", 1))
        page_size = int(params.get("pageSize", 20))
        search = params.get("search", "")
        result = TemplateService.list_templates(page=page, page_size=page_size, search=search)
        items = [_serialize_template(t) for t in result["items"]]
        return api_success(data={
            "maxPage": max(1, -(-result["total"] // page_size)),
            "currentPage": page,
            "list": items,
        })

    @extend_schema(request=TemplateCreateSerializer, responses=PlaybookMessageResponseSerializer)
    @api_permission(PERM_PLAYBOOK_EDIT)
    def post(self, request):
        """创建新的命令模板。

        Args:
            request: 当前 HTTP 请求对象。

        Returns:
            包含新建模板 UUID 或参数校验错误的 API 响应。
        """
        req = request.validated_data
        name = req.get("name", "").strip()
        body = req.get("body", "").strip()
        if not name or not body:
            return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="模板名称和内容不能为空"))
        uid = get_user_id_from_request(request)
        template = TemplateService.create_template(
            name=name,
            body=body,
            description=req.get("description", ""),
            params_schema=req.get("params_schema", []),
            audit_level=req.get("audit_level", "command"),
            owner_id=uid,
        )
        return api_success(data={"uuid": str(template.uuid)})


class TemplateDetailAPIView(SerializerAPIView):
    """命令模板详情查询、更新与删除接口。"""

    request_serializer_classes = {"put": TemplateUpdateSerializer}
    response_serializer_classes = {
        "get": TemplateDetailResponseSerializer,
        "put": PlaybookMessageResponseSerializer,
        "delete": PlaybookMessageResponseSerializer,
    }

    @extend_schema(responses=TemplateDetailResponseSerializer)
    @api_permission(PERM_PLAYBOOK_READ)
    def get(self, request, template_uuid):
        """获取指定命令模板详情。

        Args:
            request: 当前 HTTP 请求对象。
            template_uuid: 模板 UUID 字符串。

        Returns:
            模板详情或不存在错误的 API 响应。
        """
        template = TemplateService.get_template(template_uuid=template_uuid)
        if not template:
            return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="模板不存在"))
        return api_success(data=_serialize_template(template))

    @extend_schema(request=TemplateUpdateSerializer, responses=PlaybookMessageResponseSerializer)
    @api_permission(PERM_PLAYBOOK_EDIT)
    def put(self, request, template_uuid):
        """更新指定命令模板。

        Args:
            request: 当前 HTTP 请求对象。
            template_uuid: 模板 UUID 字符串。

        Returns:
            更新后的模板数据或不存在错误的 API 响应。
        """
        req = request.validated_data
        updated = TemplateService.update_template(template_uuid=template_uuid, **req)
        if not updated:
            return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="模板不存在"))
        return api_success(data=_serialize_template(updated))

    @extend_schema(responses=PlaybookMessageResponseSerializer)
    @api_permission(PERM_PLAYBOOK_EDIT)
    def delete(self, request, template_uuid):
        """删除指定命令模板。

        Args:
            request: 当前 HTTP 请求对象。
            template_uuid: 模板 UUID 字符串。

        Returns:
            删除成功或不存在错误的 API 响应。
        """
        deleted = TemplateService.delete_template(template_uuid=template_uuid)
        if not deleted:
            return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="模板不存在"))
        return api_success()


class PlaybookListCreateAPIView(SerializerAPIView):
    """Playbook 列表查询与创建接口。"""

    query_serializer_classes = {"get": PlaybookListQuerySerializer}
    request_serializer_classes = {"post": PlaybookCreateSerializer}
    response_serializer_classes = {
        "get": PlaybookListResponseSerializer,
        "post": PlaybookMessageResponseSerializer,
    }

    @extend_schema(parameters=[PlaybookListQuerySerializer], responses=PlaybookListResponseSerializer)
    @api_permission(PERM_PLAYBOOK_READ)
    def get(self, request):
        """分页查询 Playbook 列表。

        Args:
            request: 当前 HTTP 请求对象。

        Returns:
            包含分页信息与 Playbook 列表的 API 响应。
        """
        params = request.validated_query_params or request.query_params
        page = int(params.get("page", 1))
        page_size = int(params.get("pageSize", 20))
        search = params.get("search", "")
        result = PlaybookService.list_playbooks(page=page, page_size=page_size, search=search)
        items = [_serialize_playbook(p) for p in result["items"]]
        return api_success(data={
            "maxPage": max(1, -(-result["total"] // page_size)),
            "currentPage": page,
            "list": items,
        })

    @extend_schema(request=PlaybookCreateSerializer, responses=PlaybookMessageResponseSerializer)
    @api_permission(PERM_PLAYBOOK_EDIT)
    def post(self, request):
        """创建新的 Playbook。

        Args:
            request: 当前 HTTP 请求对象。

        Returns:
            包含新建 Playbook UUID 或校验错误的 API 响应。
        """
        req = request.validated_data
        name = req.get("name", "").strip()
        if not name:
            return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="Playbook名称不能为空"))
        uid = get_user_id_from_request(request)
        try:
            playbook = PlaybookService.create_playbook(
                name=name,
                description=req.get("description", ""),
                steps=req.get("steps", []),
                owner_id=uid,
            )
        except ValueError as e:
            return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback=str(e)))
        return api_success(data={"uuid": str(playbook.uuid)})


class PlaybookDetailAPIView(SerializerAPIView):
    """Playbook 详情查询、更新与删除接口。"""

    request_serializer_classes = {"put": PlaybookUpdateSerializer}
    response_serializer_classes = {
        "get": PlaybookDetailResponseSerializer,
        "put": PlaybookMessageResponseSerializer,
        "delete": PlaybookMessageResponseSerializer,
    }

    @extend_schema(responses=PlaybookDetailResponseSerializer)
    @api_permission(PERM_PLAYBOOK_READ)
    def get(self, request, playbook_uuid):
        """获取指定 Playbook 详情。

        Args:
            request: 当前 HTTP 请求对象。
            playbook_uuid: Playbook UUID 字符串。

        Returns:
            Playbook 详情或不存在错误的 API 响应。
        """
        playbook = PlaybookService.get_playbook(playbook_uuid=playbook_uuid)
        if not playbook:
            return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="Playbook不存在"))
        return api_success(data=_serialize_playbook(playbook))

    @extend_schema(request=PlaybookUpdateSerializer, responses=PlaybookMessageResponseSerializer)
    @api_permission(PERM_PLAYBOOK_EDIT)
    def put(self, request, playbook_uuid):
        """更新指定 Playbook。

        Args:
            request: 当前 HTTP 请求对象。
            playbook_uuid: Playbook UUID 字符串。

        Returns:
            更新后的 Playbook 数据或不存在错误的 API 响应。
        """
        req = request.validated_data
        updated = PlaybookService.update_playbook(playbook_uuid=playbook_uuid, **req)
        if not updated:
            return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="Playbook不存在"))
        return api_success(data=_serialize_playbook(updated))

    @extend_schema(responses=PlaybookMessageResponseSerializer)
    @api_permission(PERM_PLAYBOOK_EDIT)
    def delete(self, request, playbook_uuid):
        """删除指定 Playbook。

        Args:
            request: 当前 HTTP 请求对象。
            playbook_uuid: Playbook UUID 字符串。

        Returns:
            删除成功或不存在错误的 API 响应。
        """
        deleted = PlaybookService.delete_playbook(playbook_uuid=playbook_uuid)
        if not deleted:
            return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="Playbook不存在"))
        return api_success()


class PlaybookRunAPIView(SerializerAPIView):
    """Playbook 执行与只读预演接口。"""

    request_serializer_classes = {"post": PlaybookRunRequestSerializer}
    response_serializer_classes = {
        "post": PlaybookRunActionResponseSerializer,
    }

    @extend_schema(request=PlaybookRunRequestSerializer, responses=PlaybookRunActionResponseSerializer)
    @api_permission(PERM_PLAYBOOK_RUN)
    def post(self, request, playbook_uuid):
        """触发 Playbook 执行或返回只读预演结果。

        Args:
            request: 当前 HTTP 请求对象。
            playbook_uuid: Playbook UUID 字符串。

        Returns:
            预演结果、运行记录 UUID 或对应错误响应。
        """
        req = request.validated_data
        target_group_id = req.get("target_group")
        variables = req.get("variables", {})
        run_mode = req.get("audit_level", "execute")
        if not target_group_id:
            return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="目标集群ID不能为空"))

        playbook = PlaybookService.get_playbook(playbook_uuid=playbook_uuid)
        if not playbook:
            return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="Playbook不存在"))

        target_group = Node_Group.objects.filter(id=target_group_id).first()
        if not target_group:
            return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="目标集群不存在"))

        uid = get_user_id_from_request(request)
        user = get_user_by_id(uid)

        if run_mode == "dry_run":
            try:
                preview = PlaybookPreviewService.preview(
                    playbook=playbook,
                    target_group=target_group,
                    actor=user,
                    variables=variables,
                )
            except PermissionError:
                return api_fail(
                    message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="无权操作目标集群"),
                    code="GROUP_ACCESS_DENIED",
                    http_status=403,
                )
            except ValueError as exc:
                return api_fail(
                    message=i18n_text(MSG_REQUEST_INVALID, fallback=str(exc)),
                    code="PLAYBOOK_PREVIEW_INVALID",
                    http_status=400,
                )
            return api_success(data=preview.to_dict())

        # IDOR 防护：校验用户对目标集群的权限
        try:
            group_resolver.from_group(target_group, user=user)
        except PermissionError:
            return api_fail(
                message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="无权操作目标集群"),
                code="GROUP_ACCESS_DENIED",
                http_status=403,
            )

        with transaction.atomic():
            active_run = (
                PlaybookRun.objects.select_for_update()
                .filter(
                    playbook=playbook,
                    target_group=target_group,
                    status__in=("pending", "running", "blocked"),
                )
                .first()
            )
            if active_run:
                return api_fail(
                    message=i18n_text(MSG_REQUEST_INVALID, fallback="该 Playbook 在目标集群上已有运行中的任务"),
                    http_status=409,
                )

            run = PlaybookRun.objects.create(
                playbook=playbook,
                target_group=target_group,
                status="pending",
                started_by=user,
                variables=variables,
            )

        try:
            enqueue_playbook_run(run.uuid)
        except Exception:
            run.status = "failed"
            run.completed_at = timezone.now()
            run.save(update_fields=["status", "completed_at"])
            return api_fail(
                message=i18n_text(MSG_REQUEST_INVALID, fallback="Playbook 执行队列暂不可用"),
                code="PLAYBOOK_QUEUE_UNAVAILABLE",
                http_status=503,
            )

        return api_success(data={"run_uuid": str(run.uuid)})


class PlaybookRunDetailAPIView(SerializerAPIView):
    """Playbook 单次运行记录详情接口。"""

    response_serializer_classes = {
        "get": PlaybookRunResponseSerializer,
    }

    @extend_schema(responses=PlaybookRunResponseSerializer)
    @api_permission(PERM_PLAYBOOK_READ)
    def get(self, request, run_uuid):
        """获取当前用户可见的 Playbook 运行记录详情。

        Args:
            request: 当前 HTTP 请求对象。
            run_uuid: 运行记录 UUID 字符串。

        Returns:
            运行记录详情或不存在错误的 API 响应。
        """
        run = _visible_run_queryset(request).filter(uuid=run_uuid).first()
        if not run:
            return api_fail(
                message=i18n_text(MSG_REQUEST_INVALID, fallback="运行记录不存在"),
                code="PLAYBOOK_RUN_NOT_FOUND",
                http_status=404,
            )
        return api_success(data=_serialize_run(run))


class PlaybookRunListAPIView(SerializerAPIView):
    """按当前用户可见集群返回 Playbook 执行历史。"""
    query_serializer_classes = {"get": PlaybookRunListQuerySerializer}
    response_serializer_classes = {
        "get": PlaybookRunListResponseSerializer,
    }

    @extend_schema(
        parameters=[PlaybookRunListQuerySerializer],
        responses=PlaybookRunListResponseSerializer,
    )
    @api_permission(PERM_PLAYBOOK_READ)
    def get(self, request):
        """分页查询当前用户可见的 Playbook 运行历史。

        Args:
            request: 当前 HTTP 请求对象。

        Returns:
            包含分页信息、总数与运行记录列表的 API 响应。
        """
        params = request.validated_query_params
        page = params["page"]
        page_size = params["pageSize"]
        playbook_uuid = params.get("playbook_uuid")
        status = params.get("status")

        queryset = _visible_run_queryset(request).order_by("-started_at")
        if playbook_uuid:
            queryset = queryset.filter(playbook_id=playbook_uuid)
        if status:
            queryset = queryset.filter(status=status)

        total = queryset.count()
        start = (page - 1) * page_size
        end = start + page_size
        runs = queryset[start:end]

        return api_success(data={
            "maxPage": max(1, -(-total // page_size)),
            "currentPage": page,
            "total": total,
            "list": [_serialize_run(r) for r in runs],
        })
