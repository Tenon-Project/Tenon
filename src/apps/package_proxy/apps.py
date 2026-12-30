"""pip 中央代理应用的 Django 应用配置。"""

from django.apps import AppConfig


class PackageProxyConfig(AppConfig):
    """pip 中央代理应用配置：只做 manifest 可加载性确认。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.package_proxy'
    verbose_name = 'pip 中央代理'

    def ready(self) -> None:
        """导入 manifest 与 worker handler；不启动调度、不写 DB、不起线程。"""
        from src.apps.package_proxy import manifest  # noqa: F401
        from src.apps.package_proxy import tasks  # noqa: F401
        from django.db.models.signals import post_save, pre_delete
        from .services.plugin_locks import on_install, on_uninstall

        post_save.connect(on_install, sender="plugin.Plugin", dispatch_uid="package_proxy.plugin.install")
        pre_delete.connect(on_uninstall, sender="plugin.Plugin", dispatch_uid="package_proxy.plugin.uninstall")
