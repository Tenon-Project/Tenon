"""单元测试用的 Django 引导辅助模块。"""

import os


def bootstrap_django() -> None:
    """初始化 Django 运行环境。

    Args:
        无参数。

    Returns:
        无返回值。

    Raises:
        ImproperlyConfigured: Django settings 模块无法加载时抛出。
    """
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")
    os.environ.setdefault("SKIP_READY_DB_ACCESS", "1")

    import django
    from django.apps import apps

    if not apps.ready:
        django.setup()

