"""节点 SBOM（软件物料清单）的 REST 视图：生成、查询与下载。"""
from __future__ import annotations

import json

from django.http import HttpRequest, HttpResponse

from src.apps.node_manager.models import Node, NodeSbomArtifact
from src.apps.node_manager.services.sbom import NodeSbomError, NodeSbomService, serialize_artifact
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_VIEW_NODE_INVENTORY
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _user(request: HttpRequest):
    """解析当前请求的操作者，未登录时抛出 NodeSbomError。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise NodeSbomError("TOKEN_MISSING", "账户未登录", 403)
    return user


def _node(user, node_uuid: str, permission_code: str) -> Node:
    """解析目标节点并按指定动作权限码裁决。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise NodeSbomError("NODE_NOT_FOUND", "节点不存在", 404)
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        raise NodeSbomError("PERMISSION_DENIED", "当前无权限访问该节点", 403)
    return node


def create(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """按指定格式生成节点当前 SBOM 制品。"""
    try:
        user = _user(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        artifact = NodeSbomService.create_current(node_uuid=str(node.uuid), format_name=request.validated_data["format"], actor=user)
        return api_success(data=serialize_artifact(artifact), http_status=201)
    except NodeSbomError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def list_current(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """列出节点当前快照对应的 SBOM 制品。"""
    try:
        user = _user(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        artifacts = NodeSbomArtifact.objects.filter(node=node, package_snapshot__is_current=True).order_by("format")
        return api_success(data={"items": [serialize_artifact(artifact) for artifact in artifacts]})
    except NodeSbomError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def download(request: HttpRequest, *, node_uuid: str, artifact_id: str) -> HttpResponse:
    """下载 SBOM 制品（JSON 附件），并写入审计。"""
    try:
        user = _user(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        artifact = NodeSbomArtifact.objects.filter(artifact_id=artifact_id, node=node).first()
        if artifact is None:
            raise NodeSbomError("SBOM_ARTIFACT_NOT_FOUND", "SBOM 制品不存在", 404)
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(
            action_id="node_manager.sbom_downloaded",
            actor=user.id,
            node=node,
            target_type="node_sbom_artifact",
            target_id=str(artifact.artifact_id),
            related_node_uuid=str(node.uuid),
            content=f"下载节点 OS SBOM: {artifact.format}",
            payload={"format": artifact.format, "content_sha256": artifact.content_sha256},
            idempotency_key=f"node-sbom:{artifact.artifact_id}:download:{user.id}",
        )
        response = HttpResponse(
            json.dumps(artifact.document, ensure_ascii=False, separators=(",", ":")),
            content_type="application/json; charset=utf-8",
        )
        extension = "spdx.json" if artifact.format == "spdx-json" else "cdx.json"
        response["Content-Disposition"] = f'attachment; filename="node-sbom-{artifact.artifact_id}.{extension}"'
        response["Cache-Control"] = "no-store"
        return response
    except NodeSbomError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
