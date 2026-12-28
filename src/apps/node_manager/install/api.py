"""节点远程安装 API：安装任务、sudo 密码与 SSH 凭据管理端点。"""

from __future__ import annotations

from dataclasses import asdict

from src.apps.node_manager.models import NodeInstallTask
from src.apps.node_manager.services.node_installer.contracts import (
    BatchInstallCommand,
    BatchInstallItem,
    SshCredentialInput,
    StartInstallCommand,
)
from src.apps.node_manager.services.node_installer.installer_service import (
    NodeInstallerService,
    SshProbeRateLimitError,
)
from src.apps.node_manager.services.node_installer.safe_config import safe_config_schema_snapshot
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.logger import Log
from src.util.permissions import PERM_EDIT_NODE, PERM_NODE_CREATE
from src.util.response_serializers import api_fail, api_success


def _ssh_from_data(data: dict | None) -> SshCredentialInput | None:
    """由请求数据构建 SSH 凭据输入对象；数据为空时返回 None。

    Args:
        data: 请求中的 SSH 凭据字典或 None。

    Returns:
        SSH 凭据输入对象或 None。
    """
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
    """从请求数据中提取节点认证限制配置。

    Args:
        data: 认证限制字典或 None。

    Returns:
        （是否启用、认证方式、认证值）三元组。
    """
    value = data or {}
    enabled = bool(value.get("enable", False))
    return enabled, value.get("method"), value.get("value")


def _handle_install_error(exc: Exception):
    """把安装流程异常转换为统一失败响应。

    Args:
        exc: 捕获到的异常。

    Returns:
        带错误码的统一失败响应；OTP 验证失败、权限不足、参数非法
        分别映射为对应错误码，其余异常记录日志后返回通用失败。
    """
    message = str(exc) or "操作失败"
    if isinstance(exc, SshProbeRateLimitError):
        return api_fail(message=message, code="RATE_LIMITED", http_status=429)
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
    """启动单节点远程安装任务。

    Args:
        request: 请求对象（携带已校验数据）。
        node_uuid: 目标节点 UUID。

    Returns:
        统一响应；成功时返回安装任务提交结果。
    """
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
                safe_config=dict(data.get("safe_config") or {}),
                auto_elevate_root=bool(data.get("auto_elevate_root", False)),
                provision_ssh_key=bool(data.get("provision_ssh_key", False)),
                python_version=str(data.get("python_version") or "3.11"),
                target_version=str(data.get("target_version") or "").strip(),
                batch_id=str(data.get("batch_id") or "").strip(),
                sudo_password=str(data.get("sudo_password") or ""),
            ),
            request=request,
        )
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=asdict(result), message="安装任务已提交")


@api_permission(PERM_EDIT_NODE)
def cancel_install(request, node_uuid: str):
    """取消指定节点的安装任务。

    Args:
        request: 请求对象（携带 task_id）。
        node_uuid: 目标节点 UUID。

    Returns:
        统一响应。
    """
    data = request.validated_data
    try:
        result = NodeInstallerService.cancel_install(node_uuid, str(data.get("task_id") or ""), request=request)
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result, message="安装任务已取消")


@api_permission(PERM_EDIT_NODE)
def submit_sudo_password(request, node_uuid: str, task_id: str):
    """向等待 sudo 密码的安装任务提交密码并继续安装。

    Args:
        request: 请求对象（携带 password 与 code）。
        node_uuid: 目标节点 UUID。
        task_id: 安装任务 ID。

    Returns:
        统一响应。
    """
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
    """分页列出节点的安装任务。

    Args:
        request: 请求对象（携带分页参数）。
        node_uuid: 目标节点 UUID。

    Returns:
        统一响应；data 含任务列表、总数与页码信息。
    """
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
    """读取单个安装任务的详情。

    Args:
        request: 请求对象。
        node_uuid: 目标节点 UUID。
        task_id: 安装任务 ID。

    Returns:
        统一响应；data 为任务详情。
    """
    try:
        NodeInstallerService.require_node_access(node_uuid, request=request)
        result = NodeInstallerService.get_task(node_uuid, task_id)
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result)


@api_permission(PERM_EDIT_NODE)
def get_credential(request, node_uuid: str):
    """读取节点已保存的 SSH 凭据快照。

    Args:
        request: 请求对象。
        node_uuid: 目标节点 UUID。

    Returns:
        统一响应；data 为凭据快照（不含明文）。
    """
    try:
        NodeInstallerService.require_node_access(node_uuid, request=request)
        result = NodeInstallerService.get_credential(node_uuid)
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result)


@api_permission(PERM_EDIT_NODE)
def delete_credential(request, node_uuid: str):
    """删除节点已保存的 SSH 凭据。

    Args:
        request: 请求对象（携带操作验证码）。
        node_uuid: 目标节点 UUID。

    Returns:
        统一响应。
    """
    data = request.validated_data
    try:
        result = NodeInstallerService.delete_saved_credential(node_uuid, request=request, code=str(data.get("code") or ""))
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result, message="SSH 凭据已删除")


@api_permission(PERM_EDIT_NODE)
def save_credential(request, node_uuid: str):
    """保存节点 SSH 凭据，可选保存前先行连通性验证。

    Args:
        request: 请求对象（携带 ssh、code 与验证选项）。
        node_uuid: 目标节点 UUID。

    Returns:
        统一响应。
    """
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
    """测试节点 SSH 连通性（使用已保存凭据或一次性凭据）。

    Args:
        request: 请求对象。
        node_uuid: 目标节点 UUID。

    Returns:
        统一响应。
    """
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


@api_permission([PERM_NODE_CREATE, PERM_EDIT_NODE], mode="any")
def probe_ssh(request):
    """创建节点前的 SSH 连通性预检（含平台、主机指纹、提权状态与制品可用性）。"""
    data = request.validated_data
    try:
        result = NodeInstallerService.probe_ssh_credential(
            _ssh_from_data(data.get("ssh")),
            allow_unknown_host=bool(data.get("allow_unknown_host", True)),
            auto_elevate_root=bool(data.get("auto_elevate_root", True)),
            sudo_password=str(data.get("sudo_password") or ""),
            request=request,
        )
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result, message="SSH 连通性测试通过")


def manual_guide(request, node_uuid: str):
    """生成节点手动部署引导（支持新建短期票据或 node.credential.reset + OTP 双路径鉴权）。"""
    data = request.validated_data
    try:
        result = NodeInstallerService.get_manual_deploy_guide(
            node_uuid,
            target_os=str(data.get("target_os") or "linux"),
            target_arch=str(data.get("target_arch") or "x86_64"),
            safe_config=dict(data.get("safe_config") or {}),
            enable_docker=bool(data.get("enable_docker", False)),
            install_dir=str(data.get("install_dir") or ""),
            target_version=str(data.get("target_version") or ""),
            python_version=str(data.get("python_version") or "3.11"),
            deploy_ticket=str(data.get("deploy_ticket") or ""),
            code=str(data.get("code") or ""),
            request=request,
        )
    except Exception as exc:
        return _handle_install_error(exc)
    return api_success(data=result)


@api_permission([PERM_NODE_CREATE, PERM_EDIT_NODE], mode="any")
def safe_config_schema(request):
    """返回节点安全配置权威默认值与官方能力预设。"""
    return api_success(data=safe_config_schema_snapshot())


@api_permission([PERM_NODE_CREATE, PERM_EDIT_NODE], mode="all")
def batch_install(request):
    """批量远程安装：为多个节点创建设备记录并提交安装任务。

    Args:
        request: 请求对象（携带批量节点列表与操作验证码）。

    Returns:
        统一响应；data 含批次 ID、各节点任务信息与批量 SSE 订阅信息。
    """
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
            save_credential=bool(item.get("save_credential", True)),
            enable_docker=bool(item.get("enable_docker", False)),
            safe_config=dict(item.get("safe_config") or {}),
            auto_elevate_root=bool(item.get("auto_elevate_root", False)),
            provision_ssh_key=bool(item.get("provision_ssh_key", False)),
            sudo_password=str(item.get("sudo_password") or ""),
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
