from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SshCredentialInput:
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
    node_uuid: str
    action: int | str = 1
    code: str = ""
    ssh: SshCredentialInput | None = None
    allow_unknown_host: bool = False
    use_saved_credential: bool = False
    save_credential: bool | None = None
    delete_node_on_success: bool = False
    enable_docker: bool = False
    auto_elevate_root: bool = False
    provision_ssh_key: bool = False
    python_version: str = "3.11"
    target_version: str = ""
    sudo_password: str = ""


@dataclass(frozen=True)
class StartInstallResult:
    task_id: str
    sse_path: str
    sse_purpose: str


@dataclass(frozen=True)
class BatchInstallItem:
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
    auto_elevate_root: bool = False
    provision_ssh_key: bool = False


@dataclass(frozen=True)
class BatchInstallCommand:
    code: str
    nodes: list[BatchInstallItem]
    python_version: str = "3.11"


@dataclass(frozen=True)
class BatchInstallResult:
    batch_id: str
    tasks: list[dict]


@dataclass(frozen=True)
class NodeInstallWorkerPayload:
    task_id: str
    node_uuid: str
    initiator_id: int | None = None
    target_version: str = ""


@dataclass(frozen=True)
class InstallArtifact:
    object_name: str
    url: str
    sha256: str
    local_path: str = ""


@dataclass(frozen=True)
class InstallArtifactBundle:
    install_script: InstallArtifact | None = None
    source: InstallArtifact | None = None
    requirements: InstallArtifact | None = None
    wheelhouse: InstallArtifact | None = None
    service_template: InstallArtifact | None = None
    binary: InstallArtifact | None = None


@dataclass(frozen=True)
class TargetPlatform:
    os_name: str
    arch: str

    @property
    def is_windows(self) -> bool:
        return self.os_name.lower().startswith("windows")

    @property
    def is_linux(self) -> bool:
        return self.os_name.lower().startswith("linux")


@dataclass(frozen=True)
class InstallStepResult:
    step: str
    success: bool
    log: str
    duration_ms: int = 0
    progress_current: int = 0
    progress_total: int = 0


@dataclass(frozen=True)
class InstallPlan:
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

    @property
    def panel_ca_path(self) -> str:
        return panel_ca_path(self.install_dir, self.platform.is_windows) if self.panel_ca_pem else ""


def panel_ca_path(directory: str, windows: bool) -> str:
    return directory + ("\\" if windows else "/") + "panel-ca.pem"
