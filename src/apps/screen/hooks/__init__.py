"""数据大屏 Hook：插件贡献面板与统计卡片的注册表与处理器导出。"""

from src.apps.screen.hooks.registry import ScreenHookRegistry
from src.apps.screen.hooks.processor import process_screen_data
from src.apps.screen.hooks.types import (
    PanelAction, StatAction,
    BUILTIN_PANELS,
    PanelHookConfig, StatHookConfig,
    PanelLayoutResult, StatLayoutResult,
)

__all__ = [
    "ScreenHookRegistry",
    "process_screen_data",
    "PanelAction",
    "StatAction",
    "BUILTIN_PANELS",
    "PanelHookConfig",
    "StatHookConfig",
    "PanelLayoutResult",
    "StatLayoutResult",
]
