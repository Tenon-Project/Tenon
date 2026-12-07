"""向后兼容导出 `_GPU_OPTIONAL_TEXT_FIELDS` 供外置插件契约测试读取；真实逻辑已迁至 services.mig_inventory。"""
from src.apps.node_manager.services.mig_inventory import _GPU_OPTIONAL_TEXT_FIELDS

__all__ = ["_GPU_OPTIONAL_TEXT_FIELDS"]
