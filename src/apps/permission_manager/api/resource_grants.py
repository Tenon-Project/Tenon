"""资源作用域授权管理 API（ResourceGrant / ResourceRoleTemplate / 目录 / 模拟排障）。"""
from __future__ import annotations

from django.db import IntegrityError, transaction
from rest_framework import status
from rest_framework.views import APIView

from src.apps.core.authz.resource import (
    default_resource_authz_service,
    invalidate_resource_authz_cache,
)
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.permission_manager.models import (
    PermissionCode,
    PermissionGroup,
    ResourceGrant,
    ResourceRoleTemplate,
)
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.permission_manager.serializers_resource import (
    ResourceGrantCreateSerializer,
    ResourceGrantPatchSerializer,
    ResourceGrantQuerySerializer,
    ResourceGrantSimulateSerializer,
    ResourceRoleTemplateInputSerializer,
    ResourceRoleTemplatePatchSerializer,
    serialize_resource_grant,
    serialize_role_template,
)
from src.apps.user_manager.models import User
from src.util.permissions import (
    PERM_CLUSTER_ACCESS_MANAGE,
    PERM_NODE_ACCESS_MANAGE,
    PERM_PERMISSION_INSPECT,
    PERM_PERMISSION_MANAGE,
    PERM_PERMISSION_READ,
)
from src.util.response_serializers import api_fail, api_success


def api_response(*, status: int = 200, msg: str = "", data=None):
    """根据 HTTP 状态码返回标准成功或失败响应。

    Args:
        status: HTTP 状态码。
        msg: 可选响应消息。
        data: 可选响应载荷。

    Returns:
        经 ``api_success`` 或 ``api_fail`` 封装的 DRF 响应。
    """
    if status >= 400:
        return api_fail(message=msg or "操作失败", data=data, http_status=status)
    return api_success(data=data, message=msg, http_status=status)


def _can_manage_scope(user, scope_type: str, scope_id: str) -> bool:
    """判断 ``user`` 是否有权管理指定资源作用域的访问控制授权。

    Args:
        user: 操作者用户实例。
        scope_type: 资源作用域类型（``node``、``node_group`` 或 ``node_tag``）。
        scope_id: 规范化后的作用域 ID。

    Returns:
        具备管理权限时返回 True。
    """
    if authz.is_superuser(user) or authz.check_user_permission(user, PERM_PERMISSION_MANAGE):
        return True
    if scope_type == "node":
        return default_resource_authz_service.can_node(user, scope_id, PERM_NODE_ACCESS_MANAGE)
    if scope_type == "node_group":
        return default_resource_authz_service.can_group(user, scope_id, PERM_CLUSTER_ACCESS_MANAGE)
    # node_tag 批量授权仅允许超管或具备全局 permission.manage / node.access.manage 的管理员
    return authz.check_user_permission(user, PERM_NODE_ACCESS_MANAGE)


def _can_view_scope(user, scope_type: str, scope_id: str) -> bool:
    """判断 ``user`` 是否有权查看指定资源作用域的访问控制授权。

    Args:
        user: 操作者用户实例。
        scope_type: 资源作用域类型（``node``、``node_group`` 或 ``node_tag``）。
        scope_id: 规范化后的作用域 ID。

    Returns:
        具备查看权限时返回 True。
    """
    if _can_manage_scope(user, scope_type, scope_id):
        return True
    if authz.check_user_permission(user, PERM_PERMISSION_READ):
        return True
    if scope_type == "node":
        return default_resource_authz_service.can_node(user, scope_id, "node.view")
    if scope_type == "node_group":
        return default_resource_authz_service.can_group(user, scope_id, "cluster.group.read")
    return False


def _enrich_grants(grants: list[ResourceGrant]) -> list[dict]:
    """批量补全主体与作用域显示名称后序列化资源授权列表。

    Args:
        grants: 待序列化的 ``ResourceGrant`` 实例列表。

    Returns:
        补全名称后的授权字典列表。
    """
    from src.apps.group.manager.models import Node_Group
    from src.apps.node_manager.models import Node, Node_Tag

    user_ids = {g.principal_id for g in grants if g.principal_type == "user"}
    group_ids = {g.principal_id for g in grants if g.principal_type == "permission_group"}
    node_uuids = {g.scope_id for g in grants if g.scope_type == "node"}
    ng_ids = {int(g.scope_id) for g in grants if g.scope_type == "node_group" and g.scope_id.isdigit()}
    tag_ids = {int(g.scope_id) for g in grants if g.scope_type == "node_tag" and g.scope_id.isdigit()}

    user_names = dict(User.objects.filter(id__in=user_ids).values_list("id", "userName")) if user_ids else {}
    pg_names = dict(PermissionGroup.objects.filter(id__in=group_ids).values_list("id", "name")) if group_ids else {}
    node_names = {str(u): n for u, n in Node.objects.filter(uuid__in=node_uuids).values_list("uuid", "name")} if node_uuids else {}
    ng_names = {str(i): n for i, n in Node_Group.objects.filter(id__in=ng_ids).values_list("id", "name")} if ng_ids else {}
    tag_names = {str(i): (n or "") for i, n in Node_Tag.objects.filter(id__in=tag_ids).values_list("id", "tag_name")} if tag_ids else {}

    out: list[dict] = []
    for g in grants:
        p_name = user_names.get(g.principal_id, "") if g.principal_type == "user" else pg_names.get(g.principal_id, "")
        if g.scope_type == "node":
            s_name = node_names.get(g.scope_id, "")
        elif g.scope_type == "node_group":
            s_name = ng_names.get(g.scope_id, "")
        else:
            s_name = tag_names.get(g.scope_id, "")
        out.append(serialize_resource_grant(g, principal_name=p_name, scope_name=s_name))
    return out


def _grant_identity_filter(data: dict, tpl) -> dict:
    """构建用于幂等去重的授权身份字段过滤条件（不含 permissionCodes / note）。

    Args:
        data: 校验后的创建授权请求数据。
        tpl: 解析出的 ``ResourceRoleTemplate`` 实例，或 None。

    Returns:
        ORM 过滤关键字参数字典。
    """
    return {
        "principal_type": data["principalType"],
        "principal_id": int(data["principalId"]),
        "scope_type": data["scopeType"],
        "scope_id": data["scopeId"],
        "effect": data["effect"],
        "role_template": tpl,
        "schedule_enabled": bool(data["scheduleEnabled"]),
        "weekdays": int(data["weekdays"]),
        "start_time": data["startTime"],
        "end_time": data["endTime"],
        "expires_at": data["expiresAt"],
    }


def _build_grant_dedupe_key(data: dict, tpl) -> str:
    """根据校验后的请求字段生成数据库级幂等去重键。

    Args:
        data: 校验后的创建授权请求数据。
        tpl: 解析出的 ``ResourceRoleTemplate`` 实例，或 None。

    Returns:
        SHA-256 去重摘要字符串。
    """
    return ResourceGrant.build_dedupe_key(
        principal_type=data["principalType"],
        principal_id=int(data["principalId"]),
        scope_type=data["scopeType"],
        scope_id=data["scopeId"],
        effect=data["effect"],
        role_template_key=tpl.key if tpl is not None else "",
        permission_codes=list(data["permissionCodes"]),
        schedule_enabled=bool(data["scheduleEnabled"]),
        weekdays=int(data["weekdays"]),
        start_time=data["startTime"],
        end_time=data["endTime"],
        expires_at=data["expiresAt"],
    )


class ResourceGrantListCreateAPIView(APIView):
    """资源授权列表查询与创建接口（``GET/POST /api/permissions/resource-grants``）。"""

    def get(self, request):
        """按作用域、主体或全局管理员视图列出资源授权记录。

        Args:
            request: DRF 请求对象。

        Returns:
            包含直接授权及可选继承授权的 API 响应。
        """
        user = request.user
        qser = ResourceGrantQuerySerializer(data=request.query_params.dict())
        if not qser.is_valid():
            return api_response(status=status.HTTP_400_BAD_REQUEST, msg="查询参数校验失败", data=qser.errors)
        qdata = qser.validated_data
        scope_type = qdata.get("scopeType") or ""
        scope_id = str(qdata.get("scopeId") or "").strip()
        principal_type = qdata.get("principalType") or ""
        principal_id = qdata.get("principalId")
        include_inherited = bool(qdata.get("includeInherited", False))

        qs = ResourceGrant.objects.select_related("role_template").order_by("-created_at")

        if scope_type and scope_id:
            if not _can_view_scope(user, scope_type, scope_id):
                return api_response(status=status.HTTP_403_FORBIDDEN, msg="无权查看该资源的访问控制")
            direct = list(qs.filter(scope_type=scope_type, scope_id=scope_id))
            payload = {"grants": _enrich_grants(direct)}
            if include_inherited and scope_type == "node":
                from src.apps.group.manager.models import NodeGroupMembership, NodeGroupResolution
                from src.apps.node_manager.models import Node

                gids = {
                    str(g) for g in NodeGroupMembership.objects.filter(node_id=scope_id).values_list("group_id", flat=True)
                } | {
                    str(g) for g in NodeGroupResolution.objects.filter(node_id=scope_id).values_list("group_id", flat=True)
                }
                tids = {
                    str(t) for t in Node.tags.through.objects.filter(node_id=scope_id).values_list("node_tag_id", flat=True)
                }
                inherited_list: list[ResourceGrant] = []
                if gids:
                    inherited_list.extend(qs.filter(scope_type="node_group", scope_id__in=gids))
                if tids:
                    inherited_list.extend(qs.filter(scope_type="node_tag", scope_id__in=tids))
                payload["inheritedGrants"] = _enrich_grants(inherited_list)
            return api_response(data=payload)

        if principal_type and principal_id is not None:
            if not (authz.is_superuser(user) or authz.check_user_permission(user, PERM_PERMISSION_READ)):
                if not (principal_type == "user" and int(user.id) == int(principal_id)):
                    return api_response(status=status.HTTP_403_FORBIDDEN, msg="无权查看该主体的资源授权")
            grants = list(qs.filter(principal_type=principal_type, principal_id=int(principal_id)))
            return api_response(data={"grants": _enrich_grants(grants)})

        if not (authz.is_superuser(user) or authz.check_user_permission(user, PERM_PERMISSION_READ)):
            return api_response(status=status.HTTP_403_FORBIDDEN, msg="无权查看全局资源授权列表")
        if scope_type:
            qs = qs.filter(scope_type=scope_type)
        return api_response(data={"grants": _enrich_grants(list(qs[:500]))})

    def post(self, request):
        """幂等创建新的资源作用域授权记录。

        Args:
            request: DRF 请求对象。

        Returns:
            包含新建或已匹配授权记录的 API 响应。
        """
        ser = ResourceGrantCreateSerializer(data=request.data)
        if not ser.is_valid():
            return api_response(status=status.HTTP_400_BAD_REQUEST, msg="参数校验失败", data=ser.errors)
        data = ser.validated_data
        scope_type = data["scopeType"]
        scope_id = data["scopeId"]

        if not _can_manage_scope(request.user, scope_type, scope_id):
            return api_response(status=status.HTTP_403_FORBIDDEN, msg="无权管理该资源的访问控制")

        # 校验主体存在性
        if data["principalType"] == "user":
            if not User.objects.filter(id=data["principalId"]).exists():
                return api_response(status=status.HTTP_404_NOT_FOUND, msg="目标用户不存在")
        else:
            if not PermissionGroup.objects.filter(id=data["principalId"]).exists():
                return api_response(status=status.HTTP_404_NOT_FOUND, msg="目标权限组不存在")

        tpl = None
        if data["roleTemplateKey"]:
            tpl = ResourceRoleTemplate.objects.filter(key=data["roleTemplateKey"]).first()
            if tpl is None:
                return api_response(status=status.HTTP_404_NOT_FOUND, msg="资源角色模板不存在")
            if scope_type == "node_group" and tpl.scope_kind != "node_group":
                return api_response(status=status.HTTP_400_BAD_REQUEST, msg="集群作用域仅支持集群角色模板")
            if scope_type in ("node", "node_tag") and tpl.scope_kind != "node":
                return api_response(status=status.HTTP_400_BAD_REQUEST, msg="节点/标签作用域仅支持节点角色模板")

        actor_id = int(request.user.id)
        identity = _grant_identity_filter(data, tpl)
        dedupe_key = _build_grant_dedupe_key(data, tpl)
        with transaction.atomic():
            candidates = list(ResourceGrant.objects.select_for_update().filter(**identity))
            for candidate in candidates:
                if list(candidate.permission_codes or []) == list(data["permissionCodes"]):
                    note = str(data["note"] or "")
                    if note and note != candidate.note:
                        candidate.note = note
                        candidate.save(update_fields=["note", "updated_at"])
                    return api_response(status=status.HTTP_200_OK, data={"grant": _enrich_grants([candidate])[0]})

            create_kwargs = {
                **identity,
                "permission_codes": data["permissionCodes"],
                "note": data["note"],
                "created_by_id": actor_id,
                "dedupe_key": dedupe_key,
            }
            try:
                with transaction.atomic():
                    grant = ResourceGrant.objects.create(**create_kwargs)
            except IntegrityError:
                grant = ResourceGrant.objects.select_for_update().filter(dedupe_key=dedupe_key).first()
                if grant is None:
                    raise
                return api_response(status=status.HTTP_200_OK, data={"grant": _enrich_grants([grant])[0]})

            transaction.on_commit(lambda: invalidate_resource_authz_cache())
            gid = str(grant.id)
            transaction.on_commit(
                lambda: default_audit_publisher.write_audit(
                    actor_id,
                    "创建资源授权",
                    "权限管理",
                    f"grant={gid} {data['principalType']}:{data['principalId']} -> {scope_type}:{scope_id} ({data['effect']})",
                )
            )

        return api_response(status=status.HTTP_201_CREATED, data={"grant": _enrich_grants([grant])[0]})


class ResourceGrantDetailAPIView(APIView):
    """单条资源授权详情、更新与删除接口（``GET/PATCH/DELETE /api/permissions/resource-grants/<uuid:grant_id>``）。"""

    def _get_grant(self, grant_id):
        """按主键查询授权记录并预加载角色模板。

        Args:
            grant_id: 目标授权 UUID。

        Returns:
            匹配的 ``ResourceGrant`` 实例，不存在时返回 None。
        """
        return ResourceGrant.objects.select_related("role_template").filter(id=grant_id).first()

    @staticmethod
    def _role_template_key(grant: ResourceGrant) -> str:
        """读取授权记录关联角色模板键（避免对可空外键做 FOR UPDATE 连接加锁）。

        Args:
            grant: 已锁定的 ``ResourceGrant`` 实例。

        Returns:
            角色模板键字符串，未关联时返回空串。
        """
        if grant.role_template_id is None:
            return ""
        return (
            ResourceRoleTemplate.objects.filter(pk=grant.role_template_id).values_list("key", flat=True).first() or ""
        )

    def get(self, request, grant_id):
        """获取单条资源授权记录详情。

        Args:
            request: DRF 请求对象。
            grant_id: 目标授权 UUID。

        Returns:
            包含授权详情或错误信息的 API 响应。
        """
        grant = self._get_grant(grant_id)
        if grant is None:
            return api_response(status=status.HTTP_404_NOT_FOUND, msg="授权记录不存在")
        if not _can_view_scope(request.user, grant.scope_type, grant.scope_id):
            return api_response(status=status.HTTP_403_FORBIDDEN, msg="无权查看该授权记录")
        return api_response(data={"grant": _enrich_grants([grant])[0]})

    def patch(self, request, grant_id):
        """在行锁保护下部分更新资源授权记录。

        Args:
            request: DRF 请求对象。
            grant_id: 目标授权 UUID。

        Returns:
            包含更新后授权记录或错误信息的 API 响应。
        """
        ser = ResourceGrantPatchSerializer(data=request.data)
        if not ser.is_valid():
            return api_response(status=status.HTTP_400_BAD_REQUEST, msg="参数校验失败", data=ser.errors)
        data = ser.validated_data
        actor_id = int(request.user.id)

        with transaction.atomic():
            grant = ResourceGrant.objects.select_for_update().filter(id=grant_id).first()
            if grant is None:
                return api_response(status=status.HTTP_404_NOT_FOUND, msg="授权记录不存在")
            if not _can_manage_scope(request.user, grant.scope_type, grant.scope_id):
                return api_response(status=status.HTTP_403_FORBIDDEN, msg="无权修改该授权记录")

            # 合并现有记录与 PATCH 字段后统一做完整组合校验（修复 R21 & R25 并发覆盖）
            merged_effect = data.get("effect", grant.effect)
            if "roleTemplateKey" in data:
                rkey = str(data["roleTemplateKey"] or "").strip()
            else:
                rkey = self._role_template_key(grant)
            merged_perms = data["permissionCodes"] if "permissionCodes" in data else list(grant.permission_codes or [])
            merged_sched = data["scheduleEnabled"] if "scheduleEnabled" in data else grant.schedule_enabled
            merged_weekdays = data["weekdays"] if "weekdays" in data else grant.weekdays
            merged_start = data["startTime"] if "startTime" in data else grant.start_time
            merged_end = data["endTime"] if "endTime" in data else grant.end_time
            merged_expires = data["expiresAt"] if "expiresAt" in data else grant.expires_at
            merged_note = data["note"] if "note" in data else grant.note

            if not rkey and not merged_perms:
                return api_response(status=status.HTTP_400_BAD_REQUEST, msg="不能同时清空角色模板与细分权限")
            if merged_sched:
                if int(merged_weekdays) == 0:
                    return api_response(status=status.HTTP_400_BAD_REQUEST, msg="启用时间窗时至少需选择一天")
                if (merged_start is None) != (merged_end is None):
                    return api_response(status=status.HTTP_400_BAD_REQUEST, msg="开始时间与结束时间必须同时提供或同时留空")

            tpl = None
            if rkey:
                tpl = ResourceRoleTemplate.objects.filter(key=rkey).first()
                if tpl is None:
                    return api_response(status=status.HTTP_404_NOT_FOUND, msg="资源角色模板不存在")
                if grant.scope_type == "node_group" and tpl.scope_kind != "node_group":
                    return api_response(status=status.HTTP_400_BAD_REQUEST, msg="集群作用域仅支持集群角色模板")
                if grant.scope_type in ("node", "node_tag") and tpl.scope_kind != "node":
                    return api_response(status=status.HTTP_400_BAD_REQUEST, msg="节点/标签作用域仅支持节点角色模板")

            grant.effect = merged_effect
            grant.role_template = tpl
            grant.permission_codes = merged_perms
            grant.schedule_enabled = merged_sched
            grant.weekdays = merged_weekdays
            grant.start_time = merged_start
            grant.end_time = merged_end
            grant.expires_at = merged_expires
            grant.note = merged_note
            grant.dedupe_key = self._recompute_dedupe_key(grant, tpl)
            grant.save()
            transaction.on_commit(lambda: invalidate_resource_authz_cache())
            gid = str(grant.id)
            transaction.on_commit(
                lambda: default_audit_publisher.write_audit(
                    actor_id,
                    "更新资源授权",
                    "权限管理",
                    f"grant={gid} effect={merged_effect} role={rkey}",
                )
            )

        return api_response(data={"grant": _enrich_grants([grant])[0]})

    @staticmethod
    def _recompute_dedupe_key(grant: ResourceGrant, tpl) -> str | None:
        """按合并后的记录状态重算去重键；与已存在记录冲突时释放本行去重键。

        Args:
            grant: 持有合并后字段值的授权实例。
            tpl: 关联的 ``ResourceRoleTemplate`` 实例，或 None。

        Returns:
            去重 SHA-256 十六进制摘要；若已被其他行占用则返回 None。
        """
        key = ResourceGrant.build_dedupe_key(
            principal_type=grant.principal_type,
            principal_id=int(grant.principal_id),
            scope_type=grant.scope_type,
            scope_id=grant.scope_id,
            effect=grant.effect,
            role_template_key=tpl.key if tpl is not None else "",
            permission_codes=list(grant.permission_codes or []),
            schedule_enabled=bool(grant.schedule_enabled),
            weekdays=int(grant.weekdays),
            start_time=grant.start_time,
            end_time=grant.end_time,
            expires_at=grant.expires_at,
        )
        if ResourceGrant.objects.filter(dedupe_key=key).exclude(pk=grant.pk).exists():
            return None
        return key

    def delete(self, request, grant_id):
        """删除资源授权记录并在事务提交后失效资源鉴权缓存。

        Args:
            request: DRF 请求对象。
            grant_id: 目标授权 UUID。

        Returns:
            删除结果或错误信息的 API 响应。
        """
        actor_id = int(request.user.id)
        with transaction.atomic():
            grant = ResourceGrant.objects.select_for_update().filter(id=grant_id).first()
            if grant is None:
                return api_response(status=status.HTTP_404_NOT_FOUND, msg="授权记录不存在")
            if not _can_manage_scope(request.user, grant.scope_type, grant.scope_id):
                return api_response(status=status.HTTP_403_FORBIDDEN, msg="无权删除该授权记录")
            summary = f"grant={grant.id} {grant.principal_type}:{grant.principal_id} -> {grant.scope_type}:{grant.scope_id}"
            grant.delete()
            transaction.on_commit(lambda: invalidate_resource_authz_cache())
            transaction.on_commit(
                lambda: default_audit_publisher.write_audit(actor_id, "删除资源授权", "权限管理", summary)
            )
        return api_response(msg="删除成功")


class ResourceRoleTemplateListCreateAPIView(APIView):
    """资源角色模板列表查询与创建接口（``GET/POST /api/permissions/resource-role-templates``）。"""

    def get(self, request):
        """列出资源角色模板，支持按 ``scopeKind`` 筛选。

        Args:
            request: DRF 请求对象。

        Returns:
            包含序列化角色模板列表的 API 响应。
        """
        scope_kind = str(request.query_params.get("scopeKind") or "").strip()
        qs = ResourceRoleTemplate.objects.all().order_by("-builtin", "scope_kind", "key")
        if scope_kind in ("node", "node_group"):
            qs = qs.filter(scope_kind=scope_kind)
        return api_response(data={"templates": [serialize_role_template(t) for t in qs]})

    def post(self, request):
        """创建自定义资源角色模板。

        Args:
            request: DRF 请求对象。

        Returns:
            包含新建模板或错误信息的 API 响应。
        """
        if not (authz.is_superuser(request.user) or authz.check_user_permission(request.user, PERM_PERMISSION_MANAGE)):
            return api_response(status=status.HTTP_403_FORBIDDEN, msg="需要 permission.manage 权限")
        ser = ResourceRoleTemplateInputSerializer(data=request.data)
        if not ser.is_valid():
            return api_response(status=status.HTTP_400_BAD_REQUEST, msg="参数校验失败", data=ser.errors)
        data = ser.validated_data
        if ResourceRoleTemplate.objects.filter(key__iexact=data["key"]).exists():
            return api_response(status=status.HTTP_409_CONFLICT, msg="模板键已存在")

        with transaction.atomic():
            tpl = ResourceRoleTemplate.objects.create(
                key=data["key"],
                name=data["name"],
                description=data["description"],
                scope_kind=data["scopeKind"],
                permission_codes=data["permissionCodes"],
                implied_node_role_key=data["impliedNodeRoleKey"],
                include_plugin_role_hooks=data["includePluginRoleHooks"],
                builtin=False,
                created_by_id=int(request.user.id),
            )
            invalidate_resource_authz_cache()
            tkey = tpl.key
            actor_id = int(request.user.id)
            transaction.on_commit(
                lambda: default_audit_publisher.write_audit(actor_id, "创建资源角色模板", "权限管理", f"template={tkey}")
            )
        return api_response(status=status.HTTP_201_CREATED, data={"template": serialize_role_template(tpl)})


class ResourceRoleTemplateDetailAPIView(APIView):
    """资源角色模板更新与删除接口（``PATCH/DELETE /api/permissions/resource-role-templates/<str:key>``）。"""

    def patch(self, request, key: str):
        """部分更新现有资源角色模板。

        Args:
            request: DRF 请求对象。
            key: 待更新模板的唯一键。

        Returns:
            包含更新后模板或错误信息的 API 响应。
        """
        if not (authz.is_superuser(request.user) or authz.check_user_permission(request.user, PERM_PERMISSION_MANAGE)):
            return api_response(status=status.HTTP_403_FORBIDDEN, msg="需要 permission.manage 权限")
        actor_id = int(request.user.id)
        with transaction.atomic():
            tpl = ResourceRoleTemplate.objects.select_for_update().filter(key=key).first()
            if tpl is None:
                return api_response(status=status.HTTP_404_NOT_FOUND, msg="模板不存在")
            ser = ResourceRoleTemplatePatchSerializer(
                data=request.data, context={"scope_kind": tpl.scope_kind}
            )
            if not ser.is_valid():
                return api_response(status=status.HTTP_400_BAD_REQUEST, msg="参数校验失败", data=ser.errors)
            data = ser.validated_data
            merged_perms = data["permissionCodes"] if "permissionCodes" in data else list(tpl.permission_codes or [])
            merged_implied = (
                data["impliedNodeRoleKey"] if "impliedNodeRoleKey" in data else (tpl.implied_node_role_key or "")
            )
            if not merged_perms and not merged_implied:
                return api_response(
                    status=status.HTTP_400_BAD_REQUEST, msg="不能同时清空权限码与隐含成员节点角色"
                )

            if "name" in data:
                tpl.name = data["name"]
            if "description" in data:
                tpl.description = data["description"]
            if "permissionCodes" in data:
                tpl.permission_codes = merged_perms
            if "impliedNodeRoleKey" in data:
                tpl.implied_node_role_key = merged_implied
            if "includePluginRoleHooks" in data:
                tpl.include_plugin_role_hooks = data["includePluginRoleHooks"]
            tpl.save()
            transaction.on_commit(lambda: invalidate_resource_authz_cache())
            tkey = tpl.key
            transaction.on_commit(
                lambda: default_audit_publisher.write_audit(actor_id, "更新资源角色模板", "权限管理", f"template={tkey}")
            )
        return api_response(data={"template": serialize_role_template(tpl)})

    def delete(self, request, key: str):
        """删除未被授权记录引用的自定义资源角色模板。

        Args:
            request: DRF 请求对象。
            key: 待删除模板的唯一键。

        Returns:
            删除结果或错误信息的 API 响应。
        """
        if not (authz.is_superuser(request.user) or authz.check_user_permission(request.user, PERM_PERMISSION_MANAGE)):
            return api_response(status=status.HTTP_403_FORBIDDEN, msg="需要 permission.manage 权限")
        actor_id = int(request.user.id)
        with transaction.atomic():
            tpl = ResourceRoleTemplate.objects.select_for_update().filter(key=key).first()
            if tpl is None:
                return api_response(status=status.HTTP_404_NOT_FOUND, msg="模板不存在")
            if tpl.builtin:
                return api_response(status=status.HTTP_400_BAD_REQUEST, msg="内置角色模板不可删除")
            if tpl.grants.exists():
                return api_response(status=status.HTTP_409_CONFLICT, msg="该模板仍被授权记录引用，请先解除引用")
            tpl.delete()
            transaction.on_commit(lambda: invalidate_resource_authz_cache())
            transaction.on_commit(
                lambda: default_audit_publisher.write_audit(actor_id, "删除资源角色模板", "权限管理", f"template={key}")
            )
        return api_response(msg="删除成功")


class ResourceScopeCatalogAPIView(APIView):
    """返回支持 ``node`` / ``node_group`` 作用域权限目录的 API 视图。"""

    def get(self, request):
        """列出支持节点或节点组作用域的启用中权限目录（含插件权限）。

        Args:
            request: DRF 请求对象。

        Returns:
            包含匹配作用域权限条目列表的 API 响应。
        """
        scope = str(request.query_params.get("scope") or "").strip()
        rows = PermissionCode.objects.filter(active=True).order_by("category_id", "code")
        items = []
        for row in rows:
            scopes = list(row.scopes or [])
            if scope:
                if scope not in scopes:
                    continue
            else:
                if not any(s in ("node", "node_group") for s in scopes):
                    continue
            items.append(
                {
                    "code": row.code,
                    "moduleId": row.module_id,
                    "categoryId": row.category_id,
                    "labelKey": row.label_key,
                    "descriptionKey": row.description_key,
                    "labelI18n": row.label_i18n or {},
                    "descriptionI18n": row.description_i18n or {},
                    "riskLevel": row.risk_level,
                    "scopes": scopes,
                    "defaultResourceRoles": list(row.default_resource_roles or []),
                    "isPlugin": row.module_id.startswith("plugin.") or row.code.startswith("plugin."),
                }
            )
        return api_response(data={"items": items})


class ResourceGrantSimulateAPIView(APIView):
    """模拟资源权限裁决并输出命中溯源链的 API 视图。"""

    def post(self, request):
        """模拟用户在指定作用域上的单个权限裁决或计算全部生效权限。

        Args:
            request: DRF 请求对象。

        Returns:
            包含模拟裁决或生效权限集合的 API 响应。
        """
        ser = ResourceGrantSimulateSerializer(data=request.data)
        if not ser.is_valid():
            return api_response(status=status.HTTP_400_BAD_REQUEST, msg="参数校验失败", data=ser.errors)
        data = ser.validated_data
        scope_type = data["scopeType"]
        scope_id = data["scopeId"]
        if not (
            _can_manage_scope(request.user, scope_type, scope_id)
            or authz.check_user_permission(request.user, PERM_PERMISSION_INSPECT)
        ):
            return api_response(status=status.HTTP_403_FORBIDDEN, msg="无权模拟该资源的权限裁决")

        target_user = User.objects.filter(id=data["userId"]).first()
        if target_user is None:
            return api_response(status=status.HTTP_404_NOT_FOUND, msg="目标用户不存在")

        code = str(data.get("permissionCode") or "").strip()
        if code:
            if scope_type == "node":
                dec = default_resource_authz_service.resolve_node_permission(target_user, scope_id, code)
            else:
                dec = default_resource_authz_service.resolve_group_permission(target_user, scope_id, code)
            return api_response(data={"decision": dec.to_dict()})

        if scope_type == "node":
            eff = default_resource_authz_service.effective_node_permissions(target_user, scope_id)
        else:
            eff = default_resource_authz_service.effective_group_permissions(target_user, scope_id)
        return api_response(data={"effective": eff.to_dict()})
