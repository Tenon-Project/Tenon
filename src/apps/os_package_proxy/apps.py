"""系统软件包代理应用。"""
from django.apps import AppConfig


class OsPackageProxyConfig(AppConfig):
    """系统包仓库独立于 Python 包缓存和权限域。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.os_package_proxy"
    verbose_name = "系统软件包代理"

    def ready(self) -> None:
        """仅注册 worker，不启动线程或写库。"""
        from . import tasks  # noqa: F401
        from .services import alpine_advisories, apk_catalog, hosted, housekeeping, transit, preheat_parallel, preheats  # noqa: F401
