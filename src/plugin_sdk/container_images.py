"""Public container-image catalog DTOs exposed through the plugin SDK."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ContainerImageSummary:
    """Read-only summary for a published container image."""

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
