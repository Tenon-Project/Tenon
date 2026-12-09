"""通用全量编排（docker-compose.yml）的架构无关性契约测试。

x86_64 与 arm64 共用同一份全量编排；本文件固定「架构差异只能通过变量注入，
不得在编排里硬编码架构」的约束，防止后续改动退回按架构分叉文件的做法。
"""
from __future__ import annotations

from pathlib import Path

import re

import yaml


ROOT = Path(__file__).resolve().parents[4]
COMPOSE = "docker-compose.yml"

# 与合并前 docker-compose.x86.yml 完全一致的服务集合；增删服务应显式更新本清单。
EXPECTED_SERVICES = {
    "postgres",
    "redis",
    "rustfs",
    "gitea_db_init",
    "gitea_minio_init",
    "gitea",
    "gitea_backup",
    "gitea_restore",
    "registry",
    "tdengine",
    "django_app",
    "worker",
    "scheduler",
    "git_gateway",
    "workspace_runtime_gateway",
    "workspace_runtime_agent",
    "guacd",
    "remote_desktop_gateway",
    "node_gateway",
    "build_static",
    "nginx",
}


def _compose(filename: str = COMPOSE) -> dict:
    """读取编排文件。"""
    return yaml.safe_load((ROOT / filename).read_text(encoding="utf-8"))


def test_unified_compose_service_set_matches_pre_merge_x86() -> None:
    """服务集合必须与合并前的 x86 编排一致，合并不得悄悄丢服务。"""

    services = set(_compose()["services"])

    assert services == EXPECTED_SERVICES


def test_unified_compose_defaults_to_x86_build_but_stays_overridable() -> None:
    """应用构建默认走 x86 Dockerfile，arm64 主机只能通过 env 覆盖切换。"""

    django_app = _compose()["services"]["django_app"]

    assert django_app["build"]["dockerfile"] == "${TENON_APP_DOCKERFILE:-Dockerfile}"
    assert django_app["image"] == (
        "${TENON_APP_IMAGE:-${TENON_X86_APP_IMAGE:-tenon/tenon:x86-local}}"
    )


def test_unified_compose_worker_and_scheduler_share_app_anchors() -> None:
    """worker/scheduler 必须与 django_app 使用同一镜像、构建与环境锚点。"""

    services = _compose()["services"]
    django_app = services["django_app"]

    for name in ("worker", "scheduler"):
        assert services[name]["image"] == django_app["image"]
        assert services[name]["environment"] == django_app["environment"]


def test_unified_compose_arch_specific_image_variables_keep_legacy_fallback() -> None:
    """RustFS/TDengine 镜像变量已去架构化命名，但必须兼容旧变量名。"""

    services = _compose()["services"]

    assert services["rustfs"]["image"].startswith("${RUSTFS_IMAGE:-${RUSTFS_X86_IMAGE:?")
    assert services["tdengine"]["image"].startswith("${TDENGINE_IMAGE:-${TDENGINE_X86_IMAGE:?")


def test_unified_compose_has_no_hardcoded_x86_dockerfile_outside_defaults() -> None:
    """应用与前端镜像的构建文件必须来自变量，且变量默认值不得锁定架构。

    编排里另有若干架构中立的镜像（插件自带的 scm-gitea 备份、training
    workspace 网关、远程桌面网关），各自只有一份 Dockerfile，不存在按架构
    分叉的问题；本测试约束出现过 x86/arm64 分叉的那两个服务，并额外扫描
    全编排正文，禁止出现写到变量默认值里的架构专用文件名。
    """

    services = _compose()["services"]
    # 默认值只能是架构中立的裸 Dockerfile：arm64/x86 由部署方通过同名的
    # 环境变量覆盖，不能写进默认值（否则漏配变量时静默用错架构）。
    allowed_patterns = {
        "django_app": re.compile(r"^\$\{TENON_APP_DOCKERFILE:-Dockerfile\}$"),
        "build_static": re.compile(r"^\$\{WEB_APP_DOCKERFILE:-Dockerfile\}$"),
    }

    for name, pattern in allowed_patterns.items():
        dockerfile = services[name]["build"]["dockerfile"]
        assert pattern.match(dockerfile), (
            f"{name} 的 dockerfile 必须由变量注入且默认值为架构中立的 Dockerfile，"
            f"实际为 {dockerfile}"
        )

    # 兜底：正文（去掉整行注释与行尾注释）不得出现裸的架构专用 Dockerfile
    # 文件名。这条能抓住「变量包裹但默认值写死 x86」以及新增服务硬编码架构
    # 文件的回归。行尾注释必须一并剥离——变量说明里会自然地提到 arch 文件名。
    text = (ROOT / COMPOSE).read_text(encoding="utf-8")
    body = "\n".join(
        re.sub(r"\s+#.*$", "", line)
        for line in text.splitlines()
        if not line.lstrip().startswith("#")
    )
    for arch_token in ("Dockerfile.x86", "Dockerfile.arm64"):
        assert arch_token not in body, f"编排正文不得出现架构专用文件名：{arch_token}"


def test_unified_compose_header_documents_arm64_override() -> None:
    """头部注释必须说明 arm64 覆盖方式与 lite 编排的存在，否则部署者无从下手。"""

    text = (ROOT / COMPOSE).read_text(encoding="utf-8")

    assert "TENON_APP_DOCKERFILE" in text
    assert "docker-compose.lite.yml" in text


def test_loongarch_compose_remains_independent_with_same_service_set() -> None:
    """LoongArch 镜像生态独立，保留独立编排且服务集必须与通用编排同步。"""

    services = set(_compose("docker-compose.loongarch.yml")["services"])

    assert services == EXPECTED_SERVICES


def test_setup_script_targets_merged_compose_and_lite() -> None:
    """setup.sh 的安装入口必须指向合并后的编排与 lite 编排。"""

    text = (ROOT / "setup.sh").read_text(encoding="utf-8")

    assert "docker-compose.x86.yml" not in text
    assert "docker-compose.arm64.yml" not in text
    assert "docker-compose.yml" in text
    assert "docker-compose.lite.yml" in text
    assert ".env.lite" in text
