"""节点管理的 HTTP API 处理函数：节点增删改查、批量导入导出与列表遥测汇总。"""
import math
import secrets
import os
from typing import Callable
from django.apps import apps
from django.core.cache import cache
from django.db import transaction
from src.apps.node_manager.utils.node_cache import get_node_usage_many
from django.db.models import Count, Q
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
from src.apps.group.manager.utils.groupUtil import get_node_group_by_name
from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid, node_uuid_exists, node_name_exists, \
    filter_user_available_nodes, is_node_available_for_user, get_import_node_list_excel_object, \
    filter_node, save_node_token_secret
from src.apps.node_manager.utils.searchUtil import extract_search_info
from src.apps.node_manager.utils.tagUtil import add_tags, get_node_tags
from src.apps.auth.utils.otpUtils import verify_otp_for_request
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import PERM_EDIT_NODE, PERM_NODE_CREATE, PERM_VIEW_ALL_NODE
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.screen.utils import screenUtil
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util import uploadFile
from src.util.response_serializers import api_success, api_fail, i18n_text
from src.util.messages import MSG_GROUP_NOT_FOUND, MSG_NODE_ALREADY_EXISTS, MSG_NODE_AUTH_RESTRICTION_METHOD, MSG_NODE_AUTH_RESTRICTION_VALUE, MSG_NODE_CREATED, MSG_NODE_DELETED, MSG_NODE_IMPORT_COMPLETED, MSG_NODE_IMPORT_PARTIAL, MSG_NODE_NOT_FOUND, MSG_NODE_PERMISSION_DENIED, MSG_NODE_TOKEN_RESET, MSG_NODE_UPDATED, MSG_OPERATION_FAILED, MSG_OTP_VERIFY_FAILED, MSG_PARAMS_INCOMPLETE, MSG_TABLE_PARSE_FAILED, MSG_UPLOAD_FAILED
from src.util.asgi_file import get_file_response
from src.util.listUtil import is_exist_by_list_index, is_exist_by_double_list
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, get_page_content, get_max_page, parse_positive_int
from src.util.passwordUtils import encrypt_password
from src.util.ticketUtils import issue_ticket, consume_ticket
from src.apps.setting.entity.Config import config as SettingsConfig
from src.util.excelUtils import ExcelUtils
from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request
from src.apps.node_manager.services.import_upload_cleanup import (
    IMPORT_NODE_LIST_TEMP_DIRECTORY,
)
get_config: Callable[[], SettingsConfig] = apps.get_app_config('setting').get_config
FILE_SAVE_BASE_PATH = IMPORT_NODE_LIST_TEMP_DIRECTORY
NODE_IMPORT_TOKEN_TICKET_KIND = "node_import_tokens"
NODE_IMPORT_TOKEN_TICKET_TTL_SECONDS = 120
def __advanced_search(search: str):
    """
    高级搜索节点列表
    """
    normal_search_info, tags, groups, status = extract_search_info(search)
    query = Q(name__icontains=normal_search_info) if normal_search_info else Q()
    if tags:
        query &= Q(tags__tag_name__in=tags)
    if groups:
        query &= Q(group__name__in=groups)
    match status:
        case "online":
            query &= Q(node_baseinfo__online=True)
        case "offline":
            query &= Q(node_baseinfo__online=False)
        case "uninitialized":
            query &= Q(node_baseinfo__online=None)
        case "warning":
            query &= Q(node_event__level__in=["Warning", "Error"], node_event__end_time=None)
    return Node.objects.filter(query)


def _numeric(value) -> float:
    """将值转为 float；非数值（含 None）返回 0.0。"""
    return float(value) if isinstance(value, (int, float)) else 0.0


def _is_number_value(value) -> bool:
    """判定遥测值是否为可用数值；``None``、字符串与非有限值都视为未上报。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value)


def _percent(numerator, denominator) -> float:
    """计算百分比（分母 <= 0 时返回 0.0），结果保留一位小数。"""
    denominator_value = _numeric(denominator)
    if denominator_value <= 0:
        return 0.0
    return round(_numeric(numerator) / denominator_value * 100, 1)


def _usage_storage_percent(usage: dict) -> float:
    """从磁盘分区遥测汇总已用与总容量，计算存储使用百分比。"""
    partitions = usage.get("disk_space") if isinstance(usage, dict) else None
    if not isinstance(partitions, list):
        return 0.0
    used = total = 0.0
    for partition in partitions:
        if not isinstance(partition, dict):
            continue
        used += _numeric(partition.get("used"))
        total += _numeric(partition.get("total"))
    return _percent(used, total)


def _usage_accelerators(usage: dict) -> tuple[int, float | None]:
    """统计已上报加速器数量与平均使用率。

    返回 ``(设备数, 平均使用率)``。平均使用率只对真正上报了 ``usage`` 的设备
    求平均：部分加速器（例如非 root 运行时读不到 debugfs 的 NPU）没有该字段，
    此时返回 ``None`` 而不是 0，避免把「未采集到」显示成「空载 0%」。
    """
    accelerators = usage.get("accelerators") if isinstance(usage, dict) else None
    if not isinstance(accelerators, list):
        return 0, None
    reported = [
        item for item in accelerators
        if isinstance(item, dict) and _is_number_value(item.get("usage"))
    ]
    count = len([item for item in accelerators if isinstance(item, dict)])
    if not reported:
        return count, None
    return count, round(sum(_numeric(item.get("usage")) for item in reported) / len(reported), 1)


def _network_totals(usage: dict) -> tuple[int, int]:
    """汇总网络遥测的接收与发送字节数（兼容按网卡分组与历史聚合结构）。"""
    network = usage.get("network_io") if isinstance(usage, dict) else None
    if not isinstance(network, dict):
        return 0, 0
    received = sent = 0.0
    # 最新遥测按网卡分组；同时兼容历史聚合缓存中的单层 bytes_* 结构。
    network_entries = [network] + [item for item in network.values() if isinstance(item, dict)]
    for entry in network_entries:
        received += _numeric(entry.get("bytes_recv"))
        sent += _numeric(entry.get("bytes_sent"))
    return int(received), int(sent)


def _node_list_summary(result) -> dict:
    """聚合节点查询结果，统计总数、在线、离线、未初始化与告警数量。"""
    aggregates = result.aggregate(
        total=Count("uuid", distinct=True),
        online=Count("uuid", filter=Q(node_baseinfo__online=True), distinct=True),
        uninitialized=Count("uuid", filter=Q(node_baseinfo__isnull=True), distinct=True),
        warning=Count(
            "uuid",
            filter=Q(
                node_event__level__in=["Warning", "Error", "Critical"],
                node_event__end_time__isnull=True,
            ),
            distinct=True,
        ),
    )
    total = aggregates["total"] or 0
    online = aggregates["online"] or 0
    uninitialized = aggregates["uninitialized"] or 0
    warning = aggregates["warning"] or 0
    return {
        "total": total,
        "online": online,
        "offline": max(total - online - uninitialized, 0),
        "uninitialized": uninitialized,
        "warning": warning,
    }
@api_permission(PERM_NODE_CREATE)
def add_node(req):
    """添加节点"""
    from rest_framework import serializers as drf_serializers

    from src.apps.node_manager.serializers import validate_auth_restriction_values
    from src.apps.node_manager.services.node_installer.artifacts import list_available_agent_releases
    from src.apps.node_manager.services.node_installer.manual_guide import issue_node_deploy_ticket
    from src.apps.node_manager.services.node_lifecycle import NodeLifecycleService, CreateNodeCommand
    req_json = req.validated_data
    auth: dict = req_json.get('node_auth_restrictions', {}) or {}
    if not req_json.get('node_name') and not auth:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    auth_enable = bool(auth.get('enable', False))
    auth_method = auth.get('method')
    auth_value = auth.get('value')
    if auth_enable:
        if not auth_method:
            return api_fail(message=i18n_text(MSG_NODE_AUTH_RESTRICTION_METHOD, fallback="认证限制类型未填写"))
        if not auth_value:
            return api_fail(message=i18n_text(MSG_NODE_AUTH_RESTRICTION_VALUE, fallback="认证限制值未填写"))
        try:
            auth_enable, auth_method, auth_value = validate_auth_restriction_values(
                enable=True,
                method=auth_method,
                value=auth_value,
            )
        except drf_serializers.ValidationError as exc:
            return api_fail(message=i18n_text(MSG_OPERATION_FAILED, fallback=_format_validation_error(exc)))
    creator = get_user_by_id(get_user_id_from_request(req))
    try:
        result = NodeLifecycleService.create_node(
            CreateNodeCommand(
                name=req_json.get('node_name', ''),
                description=req_json.get('node_description', ''),
                tags=req_json.get('node_tags', []),
                group_id=req_json.get('node_group'),
                auth_enable=auth_enable,
                auth_method=auth_method,
                auth_value=auth_value,
                tls_client_cert_sha256=str(req_json.get('node_tls_client_cert_sha256') or '').lower(),
            ),
            creator=creator,
            server_host=get_config().base.website_url,
        )
    except ValueError as e:
        msg = str(e)
        if "已存在" in msg:
            return api_fail(message=i18n_text(MSG_NODE_ALREADY_EXISTS, fallback=msg))
        if "不存在" in msg:
            return api_fail(message=i18n_text(MSG_GROUP_NOT_FOUND, fallback=msg))
        return api_fail(message=i18n_text(MSG_OPERATION_FAILED, fallback=msg))
    deploy_ticket = (
        issue_node_deploy_ticket(node_uuid=result.node_uuid, user_id=creator.id)
        if creator is not None
        else ""
    )
    releases = list_available_agent_releases()
    available_targets: list[dict[str, str]] = []
    if releases:
        latest = releases[0]
        latest_ver = str(latest.get("version") or "")
        raw_targets = latest.get("targets")
        if isinstance(raw_targets, list):
            for entry in raw_targets:
                if isinstance(entry, dict):
                    available_targets.append({
                        "os": str(entry.get("os") or ""),
                        "arch": str(entry.get("arch") or ""),
                        "version": latest_ver,
                    })
    return api_success(
        data={
            "node_uuid": result.node_uuid,
            "node_name": result.node_name,
            "token": result.token,
            "server_host": result.server_host,
            "deploy_ticket": deploy_ticket,
            "available_targets": available_targets,
        },
        message=i18n_text(MSG_NODE_CREATED, fallback="节点创建成功")
    )


@api_permission(PERM_NODE_CREATE)
def validate_node_names(req):
    """创建向导第一步名称预检：批量校验节点名称格式、批次内重复及库内重名。"""
    raw_names = req.validated_data.get("names") or []
    seen: set[str] = set()
    candidates: list[str] = []
    duplicates: list[str] = []
    invalid: dict[str, str] = {}
    for raw in raw_names:
        raw_text = str(raw or "")
        name = raw_text.strip()
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_text):
            invalid[raw_text] = "节点名称长度需在 1~100 字符之间且不含控制字符"
            continue
        if not name:
            invalid[name] = "节点名称不能为空"
            continue
        if len(name) > 100:
            invalid[name] = "节点名称长度需在 1~100 字符之间且不含控制字符"
            continue
        if name in seen:
            if name not in duplicates:
                duplicates.append(name)
            continue
        seen.add(name)
        candidates.append(name)
    if candidates:
        existing = set(Node.objects.filter(name__in=candidates).values_list("name", flat=True))
        for name in candidates:
            if name in existing and name not in duplicates:
                duplicates.append(name)
    return api_success(data={"duplicates": duplicates, "invalid": invalid})
def delete_preflight(req, node_uuid=None):
    """删除节点预检：返回在线状态、已保存 SSH 凭证与活跃冲突项。"""
    from src.apps.core.authz.resource import default_resource_authz_service
    from src.apps.node_manager.services.node_lifecycle import NodeLifecycleService

    if not node_uuid or not node_uuid_exists(node_uuid):
        return api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"), http_status=404)
    uid = get_user_id_from_request(req)
    user = get_user_by_id(uid)
    node = get_node_by_uuid(node_uuid)
    if not default_resource_authz_service.can_node(user, node.uuid, "node.delete"):
        return api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限操作该节点"), http_status=403)
    return api_success(data=NodeLifecycleService.delete_preflight(str(node.uuid)))


def del_node(req, node_uuid=None):
    """删除节点（支持可选异步 SSH 卸载、冲突软拦截与强删；由 ResourceAuthzService 统一裁决 node.delete）"""
    from src.apps.core.authz.resource import default_resource_authz_service
    from src.apps.node_manager.install.api import _ssh_from_data
    from src.apps.node_manager.models import NodeInstallTask
    from src.apps.node_manager.services.node_installer.contracts import StartInstallCommand
    from src.apps.node_manager.services.node_installer.installer_service import NodeInstallerService
    from src.apps.node_manager.services.node_lifecycle import (
        DeleteNodeCommand,
        NodeDeleteConflictError,
        NodeLifecycleService,
    )

    req_json = dict(getattr(req, "validated_data", None) or {})
    if req.method == 'DELETE' and node_uuid:
        node_id = node_uuid
        code = req_json.get("code") if "code" in req_json else req.query_params.get('code')
    else:
        node_id = req_json.get('uuid') or node_uuid
        code = req_json.get('code')
    if not node_id or code is None:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not verify_otp_for_request(req, code):
        return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败，请检查您的手机令牌"))
    if not node_uuid_exists(node_id):
        return api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"), http_status=404)
    uid = get_user_id_from_request(req)
    user = get_user_by_id(uid)
    node = get_node_by_uuid(node_id)
    if not default_resource_authz_service.can_node(user, node.uuid, "node.delete"):
        return api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限操作该节点"), http_status=403)

    uninstall_agent = bool(req_json.get("uninstall_agent", False))
    force = bool(req_json.get("force", False))
    if uninstall_agent:
        if not default_resource_authz_service.can_node(user, node.uuid, "node.edit"):
            return api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="需要节点编辑权限才能远程卸载客户端"), http_status=403)
        use_saved = bool(req_json.get("use_saved_credential", True))
        ssh_input = _ssh_from_data(req_json.get("ssh")) if not use_saved else None
        try:
            res = NodeLifecycleService.start_uninstall_delete(
                node_uuid=str(node.uuid),
                command=StartInstallCommand(
                    node_uuid=str(node.uuid),
                    action=NodeInstallTask.Action.UNINSTALL,
                    code=str(code or ""),
                    ssh=ssh_input,
                    allow_unknown_host=bool(req_json.get("allow_unknown_host", False)),
                    use_saved_credential=use_saved,
                    save_credential=False,
                    delete_node_on_success=True,
                    auto_elevate_root=bool(req_json.get("auto_elevate_root", True)),
                ),
                actor=user,
                request=req,
                force=force,
            )
        except NodeDeleteConflictError as exc:
            return api_fail(
                message=str(exc),
                code="DELETE_CONFLICT",
                data={"conflicts": exc.conflicts},
                http_status=409,
            )
        except ValueError as exc:
            return api_fail(message=str(exc), code="INVALID_PARAMS")
        except PermissionError as exc:
            return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)
        except Exception:
            return api_fail(message=i18n_text(MSG_OPERATION_FAILED, fallback="操作失败"))
        return api_success(
            data={
                "deleting": True,
                "delete_state": "uninstalling",
                "task_id": res.task_id,
                "sse_path": res.sse_path,
                "sse_purpose": res.sse_purpose,
            },
            message="已开始远程卸载客户端，卸载完成后将自动删除节点",
            http_status=202,
        )

    try:
        NodeLifecycleService.delete_node(DeleteNodeCommand(node_uuid=str(node.uuid), force=force), actor_id=uid)
    except NodeDeleteConflictError as exc:
        return api_fail(
            message=str(exc),
            code="DELETE_CONFLICT",
            data={"conflicts": exc.conflicts},
            http_status=409,
        )
    except Exception:
        return api_fail(message=i18n_text(MSG_OPERATION_FAILED, fallback="操作失败"))
    return api_success(message=i18n_text(MSG_NODE_DELETED, fallback="节点已删除"))


def batch_delete_nodes(req):
    """批量删除节点（可选通过已保存 SSH 凭证逐个发起卸载删除）。"""
    from src.apps.core.authz.resource import default_resource_authz_service
    from src.apps.node_manager.models import NodeInstallTask
    from src.apps.node_manager.services.node_installer.contracts import StartInstallCommand
    from src.apps.node_manager.services.node_installer.installer_service import NodeInstallerService
    from src.apps.node_manager.services.node_lifecycle import (
        DeleteNodeCommand,
        NodeDeleteConflictError,
        NodeLifecycleService,
    )

    data = req.validated_data
    uid = get_user_id_from_request(req)
    user = get_user_by_id(uid)
    if user is None:
        return api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="账户未登录"), http_status=403)
    uninstall_agent = bool(data.get("uninstall_agent", False))
    requested_uuids = [str(raw or "").strip() for raw in (data.get("node_uuids") or []) if str(raw or "").strip()]
    if uninstall_agent:
        authorized_any = any(
            node_uuid_exists(nid)
            and default_resource_authz_service.can_node(user, get_node_by_uuid(nid).uuid, "node.delete")
            and default_resource_authz_service.can_node(user, get_node_by_uuid(nid).uuid, "node.edit")
            for nid in requested_uuids
        )
    else:
        authorized_any = any(
            node_uuid_exists(nid) and default_resource_authz_service.can_node(user, get_node_by_uuid(nid).uuid, "node.delete")
            for nid in requested_uuids
        )
    if not authorized_any:
        return api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限删除目标节点"), http_status=403)
    code = str(data.get("code") or "")
    if not verify_otp_for_request(req, code):
        return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败，请检查您的手机令牌"))
    force = bool(data.get("force", False))
    results: list[dict[str, object]] = []
    for raw_uuid in data.get("node_uuids") or []:
        node_id = str(raw_uuid or "").strip()
        if not node_id or not node_uuid_exists(node_id):
            results.append({"node_uuid": node_id, "status": "error", "error": "节点不存在"})
            continue
        node = get_node_by_uuid(node_id)
        if not default_resource_authz_service.can_node(user, node.uuid, "node.delete"):
            results.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "error", "error": "无删除权限"})
            continue
        if uninstall_agent:
            if not default_resource_authz_service.can_node(user, node.uuid, "node.edit"):
                results.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "error", "error": "无远程卸载权限"})
                continue
            try:
                res = NodeLifecycleService.start_uninstall_delete(
                    node_uuid=str(node.uuid),
                    command=StartInstallCommand(
                        node_uuid=str(node.uuid),
                        action=NodeInstallTask.Action.UNINSTALL,
                        use_saved_credential=True,
                        save_credential=False,
                        delete_node_on_success=True,
                        allow_unknown_host=bool(data.get("allow_unknown_host", False)),
                        auto_elevate_root=bool(data.get("auto_elevate_root", True)),
                    ),
                    actor=user,
                    request=req,
                    force=force,
                )
                results.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "uninstalling", "task_id": res.task_id})
            except NodeDeleteConflictError as exc:
                results.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "conflict", "error": str(exc), "conflicts": exc.conflicts})
            except Exception as exc:
                results.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "error", "error": str(exc)})
            continue
        try:
            NodeLifecycleService.delete_node(DeleteNodeCommand(node_uuid=str(node.uuid), force=force), actor_id=uid)
            results.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "deleted"})
        except NodeDeleteConflictError as exc:
            results.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "conflict", "error": str(exc), "conflicts": exc.conflicts})
        except Exception as exc:
            results.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "error", "error": str(exc)})
    return api_success(data={"items": results}, message="批量删除请求已处理")
def reset_node_token(req, node_uuid=None):
    """重置节点Token（由 ResourceAuthzService 统一裁决 node.credential.reset，修复 R12）"""
    from src.apps.core.authz.resource import default_resource_authz_service
    from src.apps.node_manager.services.node_lifecycle import NodeLifecycleService, ResetNodeTokenCommand
    req_json = req.validated_data
    node_id = node_uuid or req_json['uuid']
    code = req_json['code']
    uid = get_user_id_from_request(req)
    user = get_user_by_id(uid)
    if node_id is None or code is None:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not verify_otp_for_request(req, code):
        return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败，请检查您的手机令牌"))
    if not node_uuid_exists(node_id):
        return api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"))
    node = get_node_by_uuid(node_id)
    if not default_resource_authz_service.can_node(user, node.uuid, "node.credential.reset"):
        return api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限操作该节点"), http_status=403)
    try:
        result = NodeLifecycleService.reset_node_token(ResetNodeTokenCommand(node_uuid=node_id), actor_id=uid)
    except Exception:
        return api_fail(message=i18n_text(MSG_OPERATION_FAILED, fallback="操作失败"))
    return api_success(
        data={"token": result.token},
        message=i18n_text(MSG_NODE_TOKEN_RESET, fallback="Token重置成功")
    )
def get_node_list(req):
    """获取节点列表"""
    items: list = []
    params = req.validated_query_params or req.query_params
    page = parse_positive_int(params.get("page"), 1)
    pageSize = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    search = params.get("search", "")
    import json
    status_raw = params.get("status", "[]")
    try:
        status: list = json.loads(status_raw) if status_raw else []
    except (json.JSONDecodeError, TypeError):
        status = []
    auth_restriction_raw = params.get("auth_restriction", "")
    auth_restriction = None if not auth_restriction_raw else auth_restriction_raw == "true"
    warning_raw = params.get("warning", "")
    warning = None if not warning_raw else warning_raw == "true"
    group_id = params.get("group_id")
    tag = str(params.get("tag", "") or "").strip()
    sort = str(params.get("sort", "name_asc") or "name_asc")
    uid = get_user_id_from_request(req)
    user = get_user_by_id(uid)

    result = __advanced_search(search)
    # 无条件走 filter_user_available_nodes（由 ResourceAuthzService 处理 node.view_all 与显式 deny，修复 R04）
    result = filter_user_available_nodes(user, result)
    result = filter_node(result, status, auth_restriction, warning)
    if group_id:
        result = result.filter(
            Q(group_memberships__group_id=group_id, group_memberships__primary=True)
            | Q(group_id=group_id)
        ).distinct()
    if tag:
        result = result.filter(tags__tag_name__iexact=tag).distinct()
    ordering = {
        "name_asc": ("name",),
        "name_desc": ("-name",),
        "status": ("-node_baseinfo__online", "name"),
        "created_desc": ("-create_time", "name"),
    }.get(sort, ("name",))
    result = result.order_by(*ordering)
    summary = _node_list_summary(result)
    total_count = result.count()
    pageQuery = list(result.select_related("node_baseinfo", "creator", "group").prefetch_related("tags")[
        max(page - 1, 0) * pageSize: max(page - 1, 0) * pageSize + pageSize
    ])
    if pageQuery:
        # 批量查询主组映射（优先 NodeGroupMembership，回退 Node.group FK）
        node_uuids = [node.uuid for node in pageQuery]
        from src.apps.group.manager.models import NodeGroupMembership, Node_Group
        memberships = NodeGroupMembership.objects.filter(
            node__uuid__in=node_uuids, primary=True
        ).select_related("group")
        group_map = {
            str(m.node_id): {"group_id": m.group.id, "group_name": m.group.name}
            for m in memberships
        }
        legacy_group_ids = {
            node.group_id
            for node in pageQuery
            if node.group_id
        }
        legacy_group_map = {
            group.id: {"group_id": group.id, "group_name": group.name}
            for group in Node_Group.objects.filter(id__in=legacy_group_ids)
        }

        warning_count_by_node = {
            str(row["node_id"]): row["count"]
            for row in Node_Event.objects.filter(
                node_id__in=node_uuids,
                level__in=["Warning", "Error", "Critical"],
                end_time__isnull=True,
            ).values("node_id").annotate(count=Count("id"))
        }
        from src.apps.node_manager.services.node_installer.artifacts import (
            is_upgrade_available,
            latest_available_agent_version,
        )
        latest_agent_ver = latest_available_agent_version()

        snapshots = get_node_usage_many(node.uuid for node in pageQuery)
        for node in pageQuery:
            try:
                node_base_info = node.node_baseinfo
            except Node_BaseInfo.DoesNotExist:
                node_base_info = None
            node_usage = snapshots.get(str(node.uuid)) or {}
            online = node_base_info.online if node_base_info else False
            agent_version = str((node_base_info.node_version if node_base_info else "") or "").strip()
            try:
                cpu_usage_val = node_usage.get('cpu_usage', 0)
                memory_used_val = node_usage.get('memory', 0)
                memory_used = round((memory_used_val / node_base_info.memory_total) * 100, 1) if node_base_info and node_base_info.memory_total and memory_used_val else 0
            except (TypeError, ZeroDivisionError, AttributeError):
                cpu_usage_val = 0
                memory_used = 0
            storage_used = _usage_storage_percent(node_usage)
            gpu_count, gpu_usage = _usage_accelerators(node_usage)
            network_received, network_sent = _network_totals(node_usage)
            node_uuid = str(node.uuid)
            # 优先从 NodeGroupMembership 获取组名，回退到旧 FK
            node_group_data = group_map.get(node_uuid)
            if node_group_data is None:
                node_group_data = legacy_group_map.get(node.group_id)
            group_name = node_group_data.get("group_name") if node_group_data else None
            node_tags = [entry.tag_name for entry in node.tags.all()]
            items.append({
                "uuid": node_uuid,
                "node_uuid": node_uuid,
                "name": node.name,
                "node_name": node.name,
                "description": node.description,
                "node_desc": node.description,
                "node_description": node.description,
                "group": group_name,
                "node_group": node_group_data,
                "tags": node_tags,
                "node_tags": node_tags,
                'enable_auth_restrictions': node.auth_restrictions_enable,
                "creator": node.creator.userName if node.creator else None,
                "warning_count": warning_count_by_node.get(node_uuid, 0),
                "agent_version": agent_version,
                "latest_agent_version": latest_agent_ver,
                "upgrade_available": is_upgrade_available(agent_version, latest_agent_ver),
                "delete_state": node.delete_state,
                "delete_task_id": node.delete_task_id,
                "baseData": {
                    "platform": node_base_info.system if node_base_info else "未知",
                    "hostname": node_base_info.hostname if node_base_info else "未知",
                    "online": online,
                    "cpu_usage": f"{cpu_usage_val}%",
                    "memory_used": f"{memory_used}%" if online and node_base_info.memory_total else "0%",
                    "memory_total": node_base_info.memory_total if node_base_info else None,
                    "core_count": node_base_info.core_count if node_base_info else None,
                    "storage_used": f"{storage_used}%" if online else "0%",
                    "gpu_count": gpu_count,
                    # 未采集到使用率时保持空串，避免与真实空载 0% 混淆。
                    "gpu_usage": f"{gpu_usage}%" if gpu_usage is not None else "",
                    "network_received": network_received,
                    "network_sent": network_sent,
                    "last_telemetry_at": node_usage.get("timestamp") if isinstance(node_usage.get("timestamp"), str) else "",
                }
            })
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "节点管理",
                     f"获取节点列表(搜索条件: {search if search else '无'} 页码: {page} 页大小: {pageSize})")
    from src.apps.core.authz.resource import default_resource_authz_service
    actor = get_user_by_id(get_user_id_from_request(req))
    summary_codes = (
        "node.view",
        "node.edit",
        "node.delete",
        "node.credential.reset",
        "node.access.manage",
        "node.terminal.connect",
        "node.docker.read",
        "node.file.list",
        "node.process.read",
    )
    eff_map = default_resource_authz_service.batch_effective_node_permissions(
        actor, [it["uuid"] for it in items], summary_codes
    )
    for it in items:
        it["effectivePermissions"] = eff_map.get(it["uuid"], [])
    return api_success(data={
        "maxPage": get_max_page(total_count, pageSize),
        "currentPage": page,
        "list": items,
        "summary": summary,
    })
def get_base_node_list(req):
    """获取节点基础列表"""
    items: list = []
    params = req.validated_query_params or req.query_params
    page = parse_positive_int(params.get("page"), 1)
    pageSize = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    search = params.get("search", "")
    uid = get_user_id_from_request(req)
    user = get_user_by_id(uid)

    result = __advanced_search(search)
    # 无条件走 filter_user_available_nodes（由 ResourceAuthzService 处理 node.view_all 与显式 deny，修复 R04）
    result = filter_user_available_nodes(user, result)
    pageQuery = get_page_content(result, page, pageSize)
    if pageQuery:
        for item in pageQuery:
            items.append({
                "uuid": item.get("uuid"),
                "name": item.get("name"),
                "group": True if item.get("group_id") else False,
            })
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "节点管理",
                     f"获取节点列表-基础(搜索条件: {search if search else '无'} 页码: {page} 页大小: {pageSize})")
    return api_success(data={
        "maxPage": get_max_page(result.all().count(), pageSize),
        "currentPage": page,
        "list": items
    })
def get_node_info(req, node_uuid=None):
    """获取节点信息"""
    if node_uuid is None:
        req_json = req.validated_data
        node_uuid = req_json.get("uuid")
    if node_uuid is None:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not node_uuid_exists(node_uuid):
        return api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"))
    uid = get_user_id_from_request(req)
    user = get_user_by_id(uid)

    from src.apps.core.authz.resource import default_resource_authz_service

    node = get_node_by_uuid(node_uuid)
    if not default_resource_authz_service.can_node(user, node.uuid, "node.view"):
        return api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限操作该节点"), http_status=403)
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "节点管理", f"获取节点信息：{node.name}(uuid: {node.uuid})")
    # 从 NodeGroupMembership 获取主组信息
    from src.apps.group.manager.models import NodeGroupMembership
    primary_membership = NodeGroupMembership.objects.filter(
        node=node, primary=True
    ).select_related("group").first()
    node_group_data = None
    if primary_membership:
        node_group_data = {"group_id": primary_membership.group.id, "group_name": primary_membership.group.name}
    elif node.group:  # 向后兼容旧 FK
        node_group_data = {"group_id": node.group.id, "group_name": node.group.name}

    node_tags = list(get_node_tags(node.uuid))
    effective_perms = default_resource_authz_service.effective_node_permissions(user, node.uuid)
    from src.apps.node_manager.services.node_installer.artifacts import (
        is_upgrade_available,
        latest_available_agent_version,
    )
    base_info = Node_BaseInfo.objects.filter(node=node).first()
    agent_version = str((base_info.node_version if base_info else "") or "").strip()
    latest_agent_ver = latest_available_agent_version()
    return api_success(data={
        "uuid": str(node.uuid),
        "node_uuid": str(node.uuid),
        "name": node.name,
        "node_name": node.name,
        "description": node.description,
        "node_desc": node.description,
        "node_description": node.description,
        "agent_version": agent_version,
        "latest_agent_version": latest_agent_ver,
        "upgrade_available": is_upgrade_available(agent_version, latest_agent_ver),
        "delete_state": node.delete_state,
        "delete_task_id": node.delete_task_id,
        "group": node_group_data.get("group_name") if node_group_data else None,
        "node_group": node_group_data,
        "tags": node_tags,
        "node_tags": node_tags,
        "auth_restrictions": {
            "enable": node.auth_restrictions_enable,
            "method": node.auth_restrictions_method,
            "value": node.auth_restrictions_value,
        },
        "node_tls_client_cert_sha256": node.tls_client_cert_sha256,
        "effectivePermissions": list(effective_perms.allowed_codes),
    })
def edit_node(req, node_uuid=None):
    """编辑节点（由 ResourceAuthzService 统一裁决 node.edit，修复 R12）"""
    from src.apps.node_manager.services.node_lifecycle import NodeLifecycleService, UpdateNodeCommand
    req_json = req.validated_data
    node_id = node_uuid or req_json.get("node_uuid")
    auth_restrictions: dict = req_json.get('node_auth_restrictions', {})
    tls_fingerprint_provided = "node_tls_client_cert_sha256" in req_json
    if not node_id or (not auth_restrictions and not tls_fingerprint_provided):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not node_uuid_exists(node_id):
        return api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"))
    auth_enable = auth_restrictions.get("enable")
    if auth_enable and (not auth_restrictions.get("method") or not auth_restrictions.get("value")):
        if not auth_restrictions.get("method"):
            return api_fail(message=i18n_text(MSG_NODE_AUTH_RESTRICTION_METHOD, fallback="认证限制类型未填写"))
        if not auth_restrictions.get("value"):
            return api_fail(message=i18n_text(MSG_NODE_AUTH_RESTRICTION_VALUE, fallback="认证限制值未填写"))
        return api_fail(message=i18n_text(MSG_OPERATION_FAILED, fallback="未知错误"))
    uid = get_user_id_from_request(req)
    user = get_user_by_id(uid)

    from src.apps.core.authz.resource import default_resource_authz_service

    node = get_node_by_uuid(node_id)
    if not default_resource_authz_service.can_node(user, node.uuid, PERM_EDIT_NODE):
        return api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限操作该节点"), http_status=403)
    try:
        NodeLifecycleService.update_node(
            UpdateNodeCommand(
                node_uuid=node_id,
                name=req_json.get("node_name"),
                description=req_json.get("node_description"),
                group_id=req_json.get("node_group"),
                group_provided="node_group" in req_json,
                tags=req_json.get("node_tags"),
                auth_enable=auth_enable if auth_restrictions else None,
                auth_method=auth_restrictions.get("method"),
                auth_value=auth_restrictions.get("value"),
                tls_client_cert_sha256=(
                    str(req_json.get("node_tls_client_cert_sha256") or "").lower()
                    if tls_fingerprint_provided
                    else None
                ),
            ),
            actor_id=uid,
        )
    except Exception:
        return api_fail(message=i18n_text(MSG_OPERATION_FAILED, fallback="操作失败"))
    return api_success(message=i18n_text(MSG_NODE_UPDATED, fallback="节点信息保存成功"))
@api_permission(PERM_NODE_CREATE)
def download_node_table_template(req):
    """生成节点导入 Excel 模板并返回文件下载响应。"""
    from tempfile import NamedTemporaryFile
    import os
    eutils: ExcelUtils = get_import_node_list_excel_object()
    tmp_path = None
    try:
        with NamedTemporaryFile(delete=False, suffix='.xlsx') as tmp:
            tmp_path = tmp.name
            eutils.createExcelTemplate(tmp.name)
            response = get_file_response(tmp.name, "节点导入模板.xlsx")
            response._resource_closer = lambda: _cleanup_temp_file(tmp_path)
            return response
    except Exception:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
def _cleanup_temp_file(path):
    """删除临时文件；路径无效或删除失败时静默跳过。"""
    import os
    if path and os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass
@api_permission(PERM_NODE_CREATE)
def upload_node_list_file_chunk(req):
    """
    上传节点列表文件块
    """
    return uploadFile.upload_chunk(req)


def _parse_auth_restriction_method(raw_method: object) -> int | None:
    """将 Excel 中文限制方式或整型编码归一化为认证限制方法枚举值。"""
    if raw_method in (1, "1", "限制网段"):
        return 1
    if raw_method in (2, "2", "限制IP"):
        return 2
    if raw_method in (3, "3", "限制MAC"):
        return 3
    return None


def _parse_excel_bool(raw: object) -> bool:
    """严格解析 Excel 单元格布尔值，避免文本 'False'/'0'/'否' 被 bool() 误判为 True。"""
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return bool(raw)
    text = str(raw or "").strip().lower()
    if text in {"true", "1", "yes", "y", "on", "是", "启用", "开启"}:
        return True
    if text in {"", "false", "0", "no", "n", "off", "否", "关闭", "不启用"}:
        return False
    return False


@api_permission(PERM_NODE_CREATE)
def merge_node_list_file(req):
    """
    合并节点列表文件块并解析
    """
    from src.apps.group.manager.models import Node_Group

    if not os.path.exists(FILE_SAVE_BASE_PATH):
        os.makedirs(FILE_SAVE_BASE_PATH)
    # 分块按内容哈希共享；使用内容寻址的已完成输出后，重复并发导入可复用
    # 同一完整文件，并在首次合并成功后安全回收块文件。
    merge_status, hash256 = uploadFile.merge_chunks(
        req,
        FILE_SAVE_BASE_PATH,
        remove_chunks=True,
        content_addressed_output=True,
    )
    if not merge_status:
        return api_fail(message=i18n_text(MSG_UPLOAD_FAILED, fallback="文件上传失败"))
    eutils: ExcelUtils = get_import_node_list_excel_object()
    try:
        eutils.loadExcel(os.path.join(FILE_SAVE_BASE_PATH, hash256))
    except Exception as e:
        Log.error(f"节点导入表格解析失败: {e}")
        return api_fail(message=i18n_text(MSG_TABLE_PARSE_FAILED, fallback="表格解析失败"))
    datas = []
    errors = []
    error_msgs = []
    structured_rows: list[dict[str, object]] = []
    group_id_by_name = {
        group.name: group.id
        for group in Node_Group.objects.only("id", "name")
    }
    node_list_table = eutils.tables.get("节点列表")
    for index, row in enumerate(node_list_table.rows):
        if not row.error[0]:
            if node_name_exists(row.data[0]):
                row.error[0] = True
                row.error_message[0] = f"节点 {row.data[0]} 已存在"
            elif is_exist_by_list_index(datas, 0, row.data[0]):
                row.error[0] = True
                row.error_message[0] = f"节点 {row.data[0]} 已重复"
        # 切分节点tag
        if not row.error[1] and row.data[1]:
            row.data[1] = [tag.strip() for tag in str(row.data[1]).split(",") if tag.strip()]
        datas.append(row.data)
        errors.append(row.error)
        error_msgs.append(row.error_message)

        group_name = str(row.data[3] or "").strip() if len(row.data) > 3 and row.data[3] else ""
        auth_enable = _parse_excel_bool(row.data[4]) if len(row.data) > 4 else False
        auth_method = _parse_auth_restriction_method(row.data[5]) if auth_enable and len(row.data) > 5 else None
        auth_value = str(row.data[6] or "").strip() if auth_enable and len(row.data) > 6 and row.data[6] else ""
        row_errors = [msg for flag, msg in zip(row.error, row.error_message) if flag and msg]
        structured_rows.append({
            "node_name": str(row.data[0] or "").strip(),
            "node_tags": list(row.data[1]) if isinstance(row.data[1], list) else [],
            "description": str(row.data[2] or "").strip() if len(row.data) > 2 and row.data[2] else "",
            "group_name": group_name or None,
            "node_group": group_id_by_name.get(group_name) if group_name else None,
            "node_auth_restrictions": {
                "enable": auth_enable,
                "method": auth_method,
                "value": auth_value or None,
            },
            "errors": row_errors,
        })
    table_exist_error = is_exist_by_double_list(errors, True)
    results = {
        "col_names": [col.column_name for col in node_list_table.cols],
        "datas": datas,
        "errors": errors,
        "error_msgs": error_msgs,
        "rows": structured_rows,
    }
    return api_success(data={
        "error": table_exist_error,
        "results": results
    })


def _normalize_import_items(req_json: dict[str, object]) -> list[dict[str, object]]:
    """把批量导入请求（结构化 nodes 或兼容二维 node_list）统一归一化为节点创建项列表。"""
    structured = req_json.get("nodes")
    if isinstance(structured, list) and structured:
        normalized: list[dict[str, object]] = []
        for item in structured:
            if not isinstance(item, dict):
                continue
            auth = item.get("node_auth_restrictions")
            auth_dict = auth if isinstance(auth, dict) else {}
            auth_enable = _parse_excel_bool(auth_dict.get("enable", False))
            auth_method = _parse_auth_restriction_method(auth_dict.get("method")) if auth_enable else None
            auth_value = str(auth_dict.get("value") or "").strip() if auth_enable else None
            raw_group = item.get("node_group")
            group_id: int | None = None
            if isinstance(raw_group, int) and raw_group > 0:
                group_id = raw_group
            elif isinstance(raw_group, str) and raw_group.strip():
                if raw_group.strip().isdigit():
                    group_id = int(raw_group.strip())
                else:
                    grp = get_node_group_by_name(raw_group.strip())
                    group_id = grp.id if grp else None
            normalized.append({
                "node_name": str(item.get("node_name") or "").strip(),
                "node_tags": [str(tag).strip() for tag in (item.get("node_tags") or []) if str(tag).strip()],
                "description": str(item.get("description") or item.get("node_description") or "").strip(),
                "group_id": group_id,
                "auth_enable": auth_enable,
                "auth_method": auth_method,
                "auth_value": auth_value or None,
            })
        return normalized

    legacy_rows = req_json.get("node_list") or []
    normalized = []
    for row in legacy_rows:
        if not isinstance(row, list) or not row:
            continue
        raw_tags = row[1] if len(row) > 1 else []
        if isinstance(raw_tags, list):
            tags = [str(tag).strip() for tag in raw_tags if str(tag).strip()]
        elif raw_tags:
            tags = [tag.strip() for tag in str(raw_tags).split(",") if tag.strip()]
        else:
            tags = []
        group_id = None
        if len(row) > 3 and row[3]:
            if isinstance(row[3], int):
                group_id = row[3]
            else:
                grp = get_node_group_by_name(str(row[3]).strip())
                group_id = grp.id if grp else None
        auth_enable = _parse_excel_bool(row[4]) if len(row) > 4 else False
        auth_method = _parse_auth_restriction_method(row[5]) if auth_enable and len(row) > 5 else None
        auth_value = str(row[6]).strip() if auth_enable and len(row) > 6 and row[6] else None
        normalized.append({
            "node_name": str(row[0] or ""),
            "node_tags": tags,
            "description": str(row[2] or "").strip() if len(row) > 2 and row[2] else "",
            "group_id": group_id,
            "auth_enable": auth_enable,
            "auth_method": auth_method,
            "auth_value": auth_value,
        })
    return normalized


def _format_validation_error(exc) -> str:
    """将 DRF ValidationError 提取为单行中文错误描述。"""
    detail = exc.detail
    if isinstance(detail, dict):
        for val in detail.values():
            if isinstance(val, list) and val:
                return str(val[0])
            return str(val)
    if isinstance(detail, list) and detail:
        return str(detail[0])
    return str(detail)


@api_permission(PERM_NODE_CREATE)
def save_import_node_list(req):
    """
    保存节点列表导入（统一经 NodeLifecycleService.create_node 落库，生成短期配置包票据）。
    """
    from rest_framework import serializers as drf_serializers

    from src.apps.node_manager.serializers import validate_auth_restriction_values, validate_node_name_text
    from src.apps.node_manager.services.node_installer.safe_config import validate_safe_config_overrides
    from src.apps.node_manager.services.node_lifecycle import CreateNodeCommand, NodeLifecycleService

    req_json = req.validated_data
    code = req_json.get("code")
    if not verify_otp_for_request(req, code):
        return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败，请检查您的手机令牌"))
    items = _normalize_import_items(req_json)
    safe_config = validate_safe_config_overrides(req_json.get("safe_config") or {})
    user = get_user_by_id(get_user_id_from_request(req))
    server_host = get_config().base.website_url

    node_data: list[dict[str, str]] = []
    failed_items: list[dict[str, str]] = []
    for entry in items:
        raw_name = str(entry["node_name"])
        try:
            node_name = validate_node_name_text(raw_name, allow_blank=False)
        except drf_serializers.ValidationError as exc:
            failed_items.append({"node_name": raw_name.strip(), "error": _format_validation_error(exc)})
            continue
        try:
            auth_enable, auth_method, auth_value = validate_auth_restriction_values(
                enable=bool(entry["auth_enable"]),
                method=entry["auth_method"],
                value=entry["auth_value"],
            )
        except drf_serializers.ValidationError as exc:
            failed_items.append({"node_name": node_name, "error": _format_validation_error(exc)})
            continue
        try:
            created = NodeLifecycleService.create_node(
                CreateNodeCommand(
                    name=node_name,
                    description=str(entry["description"]),
                    tags=list(entry["node_tags"]),
                    group_id=entry["group_id"],
                    auth_enable=auth_enable,
                    auth_method=auth_method,
                    auth_value=auth_value,
                ),
                creator=user,
                server_host=server_host,
            )
            node_data.append({
                "node_uuid": created.node_uuid,
                "node_name": created.node_name,
                "node_token": created.token,
            })
        except ValueError as exc:
            failed_items.append({"node_name": node_name, "error": str(exc)})

    config_ticket = (
        issue_ticket(
            NODE_IMPORT_TOKEN_TICKET_KIND,
            {
                "user_id": user.id,
                "server_host": server_host,
                "safe_config": safe_config,
                "node_data_list": node_data,
            },
            NODE_IMPORT_TOKEN_TICKET_TTL_SECONDS,
        )
        if node_data
        else ""
    )
    failure = len(failed_items)
    response_data = {
        "config_ticket": config_ticket,
        "config_ticket_expires": NODE_IMPORT_TOKEN_TICKET_TTL_SECONDS,
        "node_count": len(node_data),
        "failed_count": failure,
        "failed_items": failed_items,
    }
    if failure:
        return api_success(
            data=response_data,
            message=i18n_text(MSG_NODE_IMPORT_PARTIAL, fallback=f"成功{len(node_data)} 失败{failure}", success=len(node_data), failure=failure)
        )
    return api_success(
        data=response_data,
        message=i18n_text(MSG_NODE_IMPORT_COMPLETED, fallback="操作成功")
    )


@api_permission(PERM_NODE_CREATE)
def consume_import_node_config_ticket(req):
    """
    消费批量导入配置票据，返回含后端权威渲染 config.toml 的一次性节点配置包数据。
    """
    from src.apps.node_manager.services.node_installer.manual_guide import render_node_config_for_manual_deploy

    req_json = req.validated_data
    ticket = req_json.get("config_ticket", "")
    if not ticket:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    payload = consume_ticket(NODE_IMPORT_TOKEN_TICKET_KIND, ticket)
    if not payload:
        return api_fail(message=i18n_text(MSG_OPERATION_FAILED, fallback="配置票据无效或已过期"))
    uid = get_user_id_from_request(req)
    if int(payload.get("user_id") or 0) != int(uid or 0):
        return api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限操作该节点"))

    server_host = str(payload.get("server_host") or get_config().base.website_url or "")
    safe_config = payload.get("safe_config") if isinstance(payload.get("safe_config"), dict) else {}
    raw_nodes = payload.get("node_data_list") or []
    enriched_nodes: list[dict[str, str]] = []
    panel_ca_pem = ""
    for item in raw_nodes:
        if not isinstance(item, dict):
            continue
        config_toml, trust_pem = render_node_config_for_manual_deploy(
            website_url=server_host,
            node_uuid=str(item.get("node_uuid") or ""),
            node_name=str(item.get("node_name") or ""),
            node_token=str(item.get("node_token") or ""),
            safe_config=safe_config,
        )
        if trust_pem and not panel_ca_pem:
            panel_ca_pem = trust_pem
        enriched_nodes.append({
            "node_uuid": str(item.get("node_uuid") or ""),
            "node_name": str(item.get("node_name") or ""),
            "node_token": str(item.get("node_token") or ""),
            "config_toml": config_toml,
        })
    return api_success(data={
        "server_host": server_host,
        "panel_ca_pem": panel_ca_pem,
        "node_data_list": enriched_nodes,
    })
