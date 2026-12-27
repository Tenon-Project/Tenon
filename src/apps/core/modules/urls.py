"""全局 URL 聚合入口：从默认模块注册表汇总各模块声明的 URL 模式。"""
from src.apps.core.modules.registry import default_module_registry


def urlpatterns_from_manifests():
    """汇总并返回全部模块注册表中的 URL 模式。"""
    return default_module_registry.urlpatterns()

