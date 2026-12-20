from django.apps import AppConfig


class PackageProxyConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.package_proxy'
    verbose_name = 'pip 中央代理'

    def ready(self):
        # 只读导入确认契约可加载；不启动调度、不写 DB、不起线程。
        from src.apps.package_proxy import manifest  # noqa: F401
