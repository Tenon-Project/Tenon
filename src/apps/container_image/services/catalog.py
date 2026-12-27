"""供已授权宿主能力使用的只读容器镜像目录服务。"""

from __future__ import annotations

from django.db.models import Q

from src.apps.container_image.models import ContainerImage
from src.apps.container_image.utils.registry_storage import get_registry_push_reference
from src.plugin_sdk.container_images import ContainerImageSummary


def list_ready_container_images(
    *,
    search: str = "",
    architecture: str = "",
    limit: int = 100,
) -> tuple[ContainerImageSummary, ...]:
    """返回已发布的只读容器镜像摘要列表。

    Args:
        search: 按名称、仓库或标签模糊匹配的关键字。
        architecture: 镜像架构过滤条件。
        limit: 返回结果的最大数量。

    Returns:
        已发布镜像摘要元组。
    """

    queryset = ContainerImage.objects.filter(status="ready")
    normalized_search = str(search or "").strip()
    normalized_architecture = str(architecture or "").strip()
    if normalized_search:
        queryset = queryset.filter(
            Q(name__icontains=normalized_search)
            | Q(repository__icontains=normalized_search)
            | Q(tag__icontains=normalized_search)
        )
    if normalized_architecture:
        queryset = queryset.filter(architecture=normalized_architecture)
    rows = queryset.only(
        "id",
        "name",
        "repository",
        "tag",
        "architecture",
        "digest",
        "source_type",
        "source_reference",
        "description",
        "created_at",
    ).order_by("-created_at")[:limit]
    return tuple(
        ContainerImageSummary(
            id=str(row.id),
            name=str(row.name or ""),
            repository=str(row.repository or ""),
            tag=str(row.tag or ""),
            architecture=str(row.architecture or ""),
            digest=str(row.digest or ""),
            push_reference=get_registry_push_reference(row.repository, row.tag),
            source_type=str(row.source_type or ""),
            source_reference=str(row.source_reference or ""),
            description=str(row.description or ""),
        )
        for row in rows
    )


__all__ = ("list_ready_container_images",)
