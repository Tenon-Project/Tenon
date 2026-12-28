"""插件 SDK 公开的容器镜像目录 DTO。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ContainerImageSummary:
    """已发布容器镜像的只读摘要。"""

    id: str
    name: str
    repository: str
    tag: str
    architecture: str
    digest: str
    push_reference: str
    source_type: str = ""
    source_reference: str = ""
    description: str = ""


__all__ = ("ContainerImageSummary",)
