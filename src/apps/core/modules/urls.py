from src.apps.core.modules.registry import default_module_registry


def urlpatterns_from_manifests():
    return default_module_registry.urlpatterns()

