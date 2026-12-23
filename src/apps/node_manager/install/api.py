from __future__ import annotations

from dataclasses import asdict

from src.apps.node_manager.models import NodeInstallTask
from src.apps.node_manager.services.node_installer.contracts import (
    BatchInstallCommand,
    BatchInstallItem,
    SshCredentialInput,
    StartInstallCommand,
)
from src.apps.node_manager.services.node_installer.installer_service import NodeInstallerService
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.logger import Log
from src.util.permissions import PERM_EDIT_NODE
from src.util.response_serializers import api_fail, api_success


def _ssh_from_data(data: dict | None) -> SshCredentialInput | None:
    if not data:
        return None
    return SshCredentialInput(
        host=str(data.get("host") or "").strip(),
        port=int(data.get("port") or 22),
        username=str(data.get("username") or "root").strip() or "root",
        auth_method=str(data.get("auth_method") or "password"),
        password=str(data.get("password") or ""),
        private_key=str(data.get("private_key") or ""),
        passphrase=str(data.get("passphrase") or ""),
        host_key_sha256=str(data.get("host_key_sha256") or ""),
    )


def _auth_restrictions(data: dict | None) -> tuple[bool, int | None, str | None]:
    value = data or {}
    enabled = bool(value.get("enable", False))
    return enabled, value.get("method"), value.get("value")


def _handle_install_error(exc: Exception):
    message = str(exc) or "操作失败"
    if isinstance(exc, PermissionError):
        if "验证" in message or "令牌" in message:
            return api_fail(message=message, code="OTP_VERIFY_FAILED")
        return api_fail(message=message, code="PERMISSION_DENIED", http_status=403)
    if isinstance(exc, ValueError):
        return api_fail(message=message, code="INVALID_PARAMS")
    Log.error(f"节点远程安装接口失败: {exc}")
    return api_fail(message="操作失败", code="OPERATION_FAILED")


@api_permission(PERM_EDIT_NODE)
def start_install(request, node_uuid: str):
    data = request.validated_data
    try:
        result = NodeInstallerService.start_install(
            StartInstallCommand(
                node_uuid=node_uuid,
                action=data.get("action") or NodeInstallTask.Action.INSTALL,
                code=data.get("code") or "",
                ssh=_ssh_from_data(data.get("ssh")),
                allow_unknown_host=bool(data.get("allow_unknown_host", False)),
                use_saved_credential=bool(data.get("use_saved_credential", False)),
                save_credential=data.get("save_credential"),
                enable_docker=bool(data.get("enable_docker", False)),
                auto_elevate_root=bool(data.get("auto_elevate_root", False)),
                provision_ssh_key=bool(data.get("provision_ssh_key", False)),
                python_version=str(data.get("python_version") or "3.11"),
                target_version=str(data.get("target_version") or "").strip(),
                sudo_password=str(data.get("sudo_password") or ""),
            ),
            request=request,
        )
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=asdict(result), message="安装任务已提交")


@api_permission(PERM_EDIT_NODE)
def cancel_install(request, node_uuid: str):
    data = request.validated_data
    try:
        result = NodeInstallerService.cancel_install(node_uuid, str(data.get("task_id") or ""), request=request)
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result, message="安装任务已取消")


@api_permission(PERM_EDIT_NODE)
def submit_sudo_password(request, node_uuid: str, task_id: str):
    data = request.validated_data
    try:
        result = NodeInstallerService.submit_sudo_password(
            node_uuid,
            task_id,
            password=str(data.get("password") or ""),
            code=str(data.get("code") or ""),
            request=request,
        )
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result, message="sudo 密码已提交，安装将继续")


@api_permission(PERM_EDIT_NODE)
def list_tasks(request, node_uuid: str):
    params = request.validated_query_params or request.validated_data
    try:
        NodeInstallerService.require_node_access(node_uuid, request=request)
        items, total, max_page = NodeInstallerService.list_tasks(
            node_uuid,
            page=int(params.get("page") or 1),
            page_size=int(params.get("pageSize") or 20),
        )
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data={
        "list": items,
        "total": total,
        "currentPage": int(params.get("page") or 1),
        "maxPage": max_page,
    })


@api_permission(PERM_EDIT_NODE)
def get_task(request, node_uuid: str, task_id: str):
    try:
        NodeInstallerService.require_node_access(node_uuid, request=request)
        result = NodeInstallerService.get_task(node_uuid, task_id)
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result)


@api_permission(PERM_EDIT_NODE)
def get_credential(request, node_uuid: str):
    try:
        NodeInstallerService.require_node_access(node_uuid, request=request)
        result = NodeInstallerService.get_credential(node_uuid)
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result)


@api_permission(PERM_EDIT_NODE)
def delete_credential(request, node_uuid: str):
    data = request.validated_data
    try:
        result = NodeInstallerService.delete_saved_credential(node_uuid, request=request, code=str(data.get("code") or ""))
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result, message="SSH 凭据已删除")


@api_permission(PERM_EDIT_NODE)
def save_credential(request, node_uuid: str):
    data = request.validated_data
    try:
        result = NodeInstallerService.save_saved_credential(
            node_uuid,
            _ssh_from_data(data.get("ssh")),
            request=request,
            code=str(data.get("code") or ""),
            verify_before_save=bool(data.get("verify_before_save", False)),
            allow_unknown_host=bool(data.get("allow_unknown_host", False)),
        )
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result, message="SSH 凭据已保存")


@api_permission(PERM_EDIT_NODE)
def test_credential(request, node_uuid: str):
    data = request.validated_data
    try:
        result = NodeInstallerService.test_credential(
            node_uuid,
            use_saved_credential=bool(data.get("use_saved_credential", True)),
            ssh=_ssh_from_data(data.get("ssh")),
            allow_unknown_host=bool(data.get("allow_unknown_host", False)),
            request=request,
        )
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result, message="SSH 连通性测试通过")


@api_permission(PERM_EDIT_NODE)
def batch_install(request):
    data = request.validated_data
    nodes: list[BatchInstallItem] = []
    for item in data.get("nodes") or []:
        auth_enable, auth_method, auth_value = _auth_restrictions(item.get("node_auth_restrictions"))
        nodes.append(BatchInstallItem(
            node_name=str(item.get("node_name") or "").strip(),
            description=str(item.get("description") or ""),
            tags=list(item.get("node_tags") or []),
            group_id=item.get("node_group"),
            auth_enable=auth_enable,
            auth_method=auth_method,
            auth_value=auth_value,
            ssh=_ssh_from_data(item.get("ssh")),
            allow_unknown_host=bool(item.get("allow_unknown_host", False)),
            enable_docker=bool(item.get("enable_docker", False)),
            auto_elevate_root=bool(item.get("auto_elevate_root", False)),
            provision_ssh_key=bool(item.get("provision_ssh_key", False)),
        ))
    try:
        result = NodeInstallerService.batch_install(
            BatchInstallCommand(
                code=str(data.get("code") or ""),
                nodes=nodes,
                python_version=str(data.get("python_version") or "3.11"),
            ),
            request=request,
        )
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=asdict(result), message="批量安装任务已提交")
