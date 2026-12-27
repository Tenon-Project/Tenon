"""容器创建时的内置仓库临时拉取凭证签发（服务器端签发，前端输入不可信）。"""
from __future__ import annotations

from src.apps.container_image.api.image_manager import issue_pull_session_for_image
from src.apps.container_image.models import ContainerImage
from src.apps.container_image.utils.registry_storage import get_registry_config


def _parse_bool(value, default: bool = False) -> bool:
    """把宽松布尔输入归一化为 bool；None 时返回默认值。"""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def build_registry_auth_for_container_create(
    registry_image_id: str,
    *,
    creator=None,
    expires: int = 900,
) -> dict:
    """根据面板内置镜像生成节点拉取所需的临时认证信息。

    Raises:
        ValueError: 镜像不存在或尚未发布。
    """
    image = ContainerImage.objects.filter(id=registry_image_id, status="ready").first()
    if not image:
        raise ValueError("镜像不存在或尚未发布，不能分发")

    session, password = issue_pull_session_for_image(image, expires=expires, creator=creator)
    registry_config = get_registry_config()
    return {
        "username": session.username,
        "password": password,
        "registry": registry_config["host"],
    }


def prepare_container_create_payload(payload: dict | None, *, creator=None, expires: int = 900) -> dict:
    """为 docker container:create 预处理 payload，服务器端补齐 registry_auth。"""
    prepared = dict(payload or {})
    # 任何来自前端的 registry_auth 都视为不可信，统一由面板后端签发。
    prepared.pop("registry_auth", None)
    registry_image_id = str(prepared.pop("registry_image_id", "") or "").strip()
    if not registry_image_id or not _parse_bool(prepared.get("pull_missing"), True):
        return prepared

    prepared["registry_auth"] = build_registry_auth_for_container_create(
        registry_image_id,
        creator=creator,
        expires=expires,
    )
    return prepared


__all__ = [
    "build_registry_auth_for_container_create",
    "prepare_container_create_payload",
]
