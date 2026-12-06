from django.apps import AppConfig


class ContainerImageConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.container_image'
    verbose_name = '容器镜像管理'

    def ready(self):
        # 注册镜像扫描/构建/Build Context 物化的 worker handler（纯注册表写入，
        # 无 DB/线程副作用），模式与 drift/apps.py、core/approval/apps.py 一致。
        import src.apps.container_image.tasks  # noqa: F401

        from src.apps.container_image.node_events import register_node_online_registry_sync

        register_node_online_registry_sync()
