"""节点安装冻结数据契约：安装命令、结果、制品与安装计划。"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SshCredentialInput:
    """SSH 连接凭据输入。"""

    host: str
    port: int = 22
    username: str = "root"
    auth_method: int | str = 1
    password: str = ""
    private_key: str = ""
    passphrase: str = ""
    host_key_sha256: str = ""


@dataclass(frozen=True)
class PlainSshCredential:
    """归一化后的明文 SSH 凭据。"""

    host: str
    port: int
    username: str
    auth_method: int
    password: str = ""
    private_key: str = ""
    passphrase: str = ""
    host_key_sha256: str = ""


@dataclass(frozen=True)
class StartInstallCommand:
    """启动单节点安装的命令。"""

    node_uuid: str
    action: int | str = 1
    code: str = ""
    ssh: SshCredentialInput | None = None
    allow_unknown_host: bool = False
    use_saved_credential: bool = False
    save_credential: bool | None = None
    delete_node_on_success: bool = False
    enable_docker: bool = False
    safe_config: dict[str, bool | str] = field(default_factory=dict)
    auto_elevate_root: bool = False
    provision_ssh_key: bool = False
    python_version: str = "3.11"
    target_version: str = ""
    batch_id: str = ""
    sudo_password: str = ""


@dataclass(frozen=True)
class StartInstallResult:
    """启动安装后的任务与 SSE 订阅信息。"""

    task_id: str
    sse_path: str
    sse_purpose: str


@dataclass(frozen=True)
class BatchInstallItem:
    """批量安装中的单个节点条目。"""

    node_name: str
    description: str = ""
    tags: list[str] = field(default_factory=list)
    group_id: int | None = None
    auth_enable: bool = False
    auth_method: int | None = None
    auth_value: str | None = None
    ssh: SshCredentialInput | None = None
    allow_unknown_host: bool = False
    save_credential: bool = True
    enable_docker: bool = False
    safe_config: dict[str, bool | str] = field(default_factory=dict)
    auto_elevate_root: bool = False
    provision_ssh_key: bool = False
    sudo_password: str = ""


@dataclass(frozen=True)
class BatchInstallCommand:
    """批量安装命令。"""

    code: str
    nodes: list[BatchInstallItem]
    python_version: str = "3.11"


@dataclass(frozen=True)
class BatchInstallResult:
    """批量安装结果：批次 ID、任务列表与批量 SSE 订阅信息。"""

    batch_id: str
    tasks: list[dict[str, object]]
    sse_path: str = ""
    sse_purpose: str = ""


@dataclass(frozen=True)
class NodeInstallWorkerPayload:
    """节点安装 Worker 任务载荷。"""

    task_id: str
    node_uuid: str
    initiator_id: int | None = None
    target_version: str = ""


@dataclass(frozen=True)
class InstallArtifact:
    """安装制品：远程对象名、下载地址与 SHA-256。"""

    object_name: str
    url: str
    sha256: str
    local_path: str = ""


@dataclass(frozen=True)
class InstallArtifactBundle:
    """安装制品集合：脚本、源码、依赖、wheelhouse、服务模板与二进制。"""

    install_script: InstallArtifact | None = None
    source: InstallArtifact | None = None
    requirements: InstallArtifact | None = None
    wheelhouse: InstallArtifact | None = None
    service_template: InstallArtifact | None = None
    binary: InstallArtifact | None = None


@dataclass(frozen=True)
class TargetPlatform:
    """目标平台：操作系统名与架构。"""

    os_name: str
    arch: str

    @property
    def is_windows(self) -> bool:
        """判断目标平台是否为 Windows。"""
        return self.os_name.lower().startswith("windows")

    @property
    def is_linux(self) -> bool:
        """判断目标平台是否为 Linux。"""
        return self.os_name.lower().startswith("linux")


@dataclass(frozen=True)
class InstallStepResult:
    """单个安装步骤的执行结果与进度。"""

    step: str
    success: bool
    log: str
    duration_ms: int = 0
    progress_current: int = 0
    progress_total: int = 0


@dataclass(frozen=True)
class InstallPlan:
    """完整安装计划：任务、凭据、制品、目标路径与 pip 受控源配置。"""

    task_id: str
    node_uuid: str
    node_name: str
    action: int
    website_url: str
    node_token: str
    credential: PlainSshCredential
    allow_unknown_host: bool
    use_saved_credential: bool
    enable_docker: bool
    python_version: str
    platform: TargetPlatform
    artifacts: InstallArtifactBundle
    config_toml: str
    install_dir: str = "/opt/node-client"
    service_name: str = "node-client"
    binary_name: str = "main.exe"
    venv_dir: str = "/opt/node-client/venv"
    entrypoint: str = "-m node_agent"
    skip: bool = False
    panel_ca_pem: str = ""
    auto_elevate_root: bool = False

    pip_index_url: str = ""
    pip_netrc_path: str = ""
    os_repo_dir: str = ""
    os_repo_manager: str = ""

    @property
    def panel_ca_path(self) -> str:
        """面板 CA 证书在目标机上的落地路径；未提供 PEM 时为空字符串。"""
        return panel_ca_path(self.install_dir, self.platform.is_windows) if self.panel_ca_pem else ""


def panel_ca_path(directory: str, windows: bool) -> str:
    """按平台分隔符拼接面板 CA 证书在安装目录下的路径。

    Args:
        directory: 安装目录。
        windows: 目标平台是否为 Windows（决定路径分隔符）。

    Returns:
        ``panel-ca.pem`` 的完整路径。
    """
    return directory + ("\\" if windows else "/") + "panel-ca.pem"
