from __future__ import annotations

import json
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from src.apps.core.runtime_control.panel_local import (
    PanelLocalRuntimeBootstrapConfig,
    PanelLocalRuntimeBootstrapService,
)


class Command(BaseCommand):
    """同步显式启用的 Panel-local Runtime Host、证书和默认 Pool。"""

    help = "同步显式启用的 Panel-local Runtime Host、证书和默认 Pool"

    def handle(self, *args, **options):
        """从 settings 构造 Panel-local 运行时引导配置并执行同步。

        Args:
            *args: 未使用的位置参数。
            **options: 未使用的已解析选项。

        Raises:
            CommandError: 当读取文件或校验/同步配置失败时抛出。
        """
        try:
            config = PanelLocalRuntimeBootstrapConfig(
                ca_certificate_file=Path(
                    settings.RUNTIME_PANEL_LOCAL_CA_CERTIFICATE_FILE
                ),
                agent_certificate_file=Path(
                    settings.RUNTIME_PANEL_LOCAL_AGENT_CERTIFICATE_FILE
                ),
                trusted_hosts_file=Path(
                    settings.RUNTIME_PANEL_LOCAL_TRUSTED_HOSTS_FILE
                ),
                image_catalog_file=Path(
                    settings.RUNTIME_PANEL_LOCAL_IMAGE_CATALOG_FILE
                ),
                host_id=settings.RUNTIME_PANEL_HOST_ID,
                host_instance_id=(
                    settings.RUNTIME_PANEL_HOST_INSTANCE_ID
                ),
                architecture=settings.RUNTIME_PANEL_ARCHITECTURE,
                agent_version=settings.RUNTIME_PANEL_AGENT_VERSION,
                agent_digest=settings.RUNTIME_PANEL_AGENT_DIGEST,
                allowed_agent_digests=frozenset(
                    settings.RUNTIME_ALLOWED_AGENT_DIGESTS
                ),
                display_name=settings.RUNTIME_PANEL_HOST_DISPLAY_NAME,
                pool_name=settings.RUNTIME_PANEL_POOL_NAME,
                cpu_capacity_millicores=(
                    settings.RUNTIME_PANEL_CPU_CAPACITY_MILLICORES
                ),
                memory_capacity_bytes=(
                    settings.RUNTIME_PANEL_MEMORY_CAPACITY_BYTES
                ),
                disk_capacity_bytes=(
                    settings.RUNTIME_PANEL_DISK_CAPACITY_BYTES
                ),
                max_running=settings.RUNTIME_PANEL_MAX_RUNNING,
                max_starting=settings.RUNTIME_PANEL_MAX_STARTING,
            )
            result = PanelLocalRuntimeBootstrapService().sync(config)
        except (OSError, TypeError, ValueError) as error:
            raise CommandError(str(error)) from error
        self.stdout.write(json.dumps(result, ensure_ascii=False, sort_keys=True))
