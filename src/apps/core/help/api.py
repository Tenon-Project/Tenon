"""系统文档中心的只读 HTTP API。"""

from __future__ import annotations

import mimetypes
import re
from pathlib import Path

from django.conf import settings
from django.http import FileResponse, Http404, HttpRequest, HttpResponse
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny

from src.apps.core.help.contracts import HelpDocumentSpec
from src.apps.core.help.docs_directory import resolve_docs_asset
from src.apps.core.help.serializers import (
    HelpGroupDocumentsQuerySerializer,
    HelpDocumentLookupSerializer,
    HelpLanguageQuerySerializer,
    HelpSearchQuerySerializer,
)
from src.apps.core.help.service import (
    can_access_help_asset,
    get_help_document_for_user,
    list_help_documents_for_user,
    list_help_groups_for_user,
    search_help_for_user,
    visible_help_actions_for_user,
)
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _principal_is_superuser(request: HttpRequest) -> bool:
    """从统一请求上下文读取最终用户超级管理员状态。"""

    principal = request.context.principal
    return bool(principal.is_superuser)


def _document_summary(document: HelpDocumentSpec) -> dict[str, object]:
    """构造不含正文的文档导航摘要。"""

    return {
        "id": document.document_id,
        "group_id": document.group_id,
        "owner_kind": document.owner_kind,
        "owner_id": document.owner_id,
        "language": document.language,
        "title": document.title,
        "summary": document.summary,
        "navigation_title": document.navigation_title or document.title,
        "navigation_order": document.navigation_order,
        "route": document.route,
        "tags": list(document.tags),
        "version": document.version,
        "content_hash": document.content_hash,
    }


@api_view(["GET"])
def help_groups(request: HttpRequest) -> HttpResponse:
    """列出当前用户可见的系统文档分组及其导航。"""

    serializer = HelpLanguageQuerySerializer(data=request.GET)
    if not serializer.is_valid():
        return api_fail(message="文档查询参数无效", data=serializer.errors, http_status=400)
    language = str(serializer.validated_data["language"])
    user_id = get_user_id_from_request(request)
    is_superuser = _principal_is_superuser(request)
    groups = list_help_groups_for_user(user_id, language=language, is_superuser=is_superuser)
    payload: list[dict[str, object]] = []
    for group in groups:
        documents = list_help_documents_for_user(
            user_id,
            group.owner_kind,
            group.owner_id,
            group.group_id,
            language=language,
            is_superuser=is_superuser,
        )
        payload.append({
            **group.to_dict(),
            "documents": [_document_summary(document) for document in documents],
        })
    return api_success(data={"list": payload, "count": len(payload)})


@api_view(["GET"])
def help_group_documents(request: HttpRequest) -> HttpResponse:
    """按所有者和分组返回当前用户可见的文档导航。"""

    serializer = HelpGroupDocumentsQuerySerializer(data=request.GET)
    if not serializer.is_valid():
        return api_fail(message="文档分组参数无效", data=serializer.errors, http_status=400)
    values = serializer.validated_data
    documents = list_help_documents_for_user(
        get_user_id_from_request(request),
        str(values["owner_kind"]),
        str(values["owner_id"]),
        str(values["group_id"]),
        language=str(values["language"]),
        is_superuser=_principal_is_superuser(request),
    )
    return api_success(data={
        "list": [_document_summary(document) for document in documents],
        "count": len(documents),
    })


@api_view(["GET"])
def help_document(
    request: HttpRequest,
    owner_kind: str,
    owner_id: str,
    document_id: str,
) -> HttpResponse:
    """读取当前用户有权访问的单个 Markdown 文档。"""

    serializer = HelpDocumentLookupSerializer(data={
        **request.GET.dict(),
        "owner_kind": owner_kind,
        "owner_id": owner_id,
        "document_id": document_id,
    })
    if not serializer.is_valid():
        return api_fail(message="文档参数无效", data=serializer.errors, http_status=400)
    user_id = get_user_id_from_request(request)
    is_superuser = _principal_is_superuser(request)
    document = get_help_document_for_user(
        user_id,
        owner_kind,
        owner_id,
        document_id,
        language=str(serializer.validated_data["language"]),
        is_superuser=is_superuser,
    )
    if document is None:
        return api_fail(message="文档不存在或无权访问", code="HELP_DOCUMENT_NOT_FOUND", http_status=404)
    actions = visible_help_actions_for_user(user_id, document, is_superuser=is_superuser)
    return api_success(data={
        **_document_summary(document),
        "content": document.content,
        "actions": [action.to_dict() for action in actions],
    })


@api_view(["GET"])
def help_search(request: HttpRequest) -> HttpResponse:
    """检索当前用户可见的系统与插件文档。"""

    serializer = HelpSearchQuerySerializer(data=request.GET)
    if not serializer.is_valid():
        return api_fail(message="文档搜索参数无效", data=serializer.errors, http_status=400)
    values = serializer.validated_data
    results = search_help_for_user(
        get_user_id_from_request(request),
        str(values["query"]),
        language=str(values["language"]),
        limit=int(values["limit"]),
        is_superuser=_principal_is_superuser(request),
    )
    return api_success(data={
        "list": [result.to_dict() for result in results],
        "count": len(results),
    })


def _plugin_asset_path(plugin_id: str, asset_path: str) -> Path:
    """从已启用插件清单解析帮助资源的真实文件路径。"""

    from src.apps.plugin.core.help_manifest import resolve_plugin_docs_asset
    from src.apps.plugin.core.loader import PluginLoader
    from src.apps.plugin.core.manager import plugin_manager
    from src.apps.plugin.models import Plugin

    plugin = Plugin.objects.filter(name=plugin_id, status="enabled").only("directory_name").first()
    if plugin is None:
        raise ValueError("插件未启用")
    # 插件根已拆分为内置根（支持分组嵌套布局）与外置根；按目录名经管理器
    # 双根解析（内置根优先），未解析到视为越界或缺失。
    plugin_dir_str, _is_builtin = plugin_manager.resolve_plugin_dir(str(plugin.directory_name))
    if not plugin_dir_str:
        raise ValueError("插件目录越过插件根目录")
    plugin_dir = Path(plugin_dir_str).resolve()
    # 保留原越界防护语义：解析结果必须位于任一插件根之下。
    for root_name in (settings.BUILTIN_PLUGINS_DIR, settings.PLUGINS_DIR):
        try:
            plugin_dir.relative_to(Path(str(root_name)).resolve())
        except ValueError:
            continue
        break
    else:
        raise ValueError("插件目录越过插件根目录")
    manifest = PluginLoader().load_manifest(str(plugin_dir))
    if str(manifest.get("id") or "").strip() != plugin_id:
        raise ValueError("插件清单 ID 与数据库记录不一致")
    return resolve_plugin_docs_asset(plugin_id, str(plugin_dir), manifest.get("docs"), asset_path)


@api_view(["GET"])
@permission_classes([AllowAny])
def help_asset(
    request: HttpRequest,
    owner_kind: str,
    owner_id: str,
    asset_path: str,
) -> HttpResponse:
    """读取被当前用户可见文档明确引用的图片或下载资源。"""

    principal = request.context.principal
    user_id = int(get_user_id_from_request(request) or 0)
    if (
        owner_kind not in {"system", "plugin"}
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", owner_id)
        or principal is None
        or principal.is_anonymous
        or principal.is_node
        or user_id <= 0
    ):
        raise Http404
    if not can_access_help_asset(
        user_id,
        owner_kind,
        owner_id,
        asset_path,
        is_superuser=_principal_is_superuser(request),
    ):
        raise Http404
    try:
        path = (
            resolve_docs_asset(Path(settings.BASE_DIR).resolve() / "docs" / "help", asset_path)
            if owner_kind == "system" and owner_id == "tenon"
            else _plugin_asset_path(owner_id, asset_path)
        )
    except (OSError, ValueError):
        raise Http404 from None
    content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    response = FileResponse(path.open("rb"), content_type=content_type)
    response["Cache-Control"] = "private, max-age=120"
    response["X-Content-Type-Options"] = "nosniff"
    return response
