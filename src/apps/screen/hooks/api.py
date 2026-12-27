from src.util.response_serializers import api_success
from src.apps.screen.hooks.registry import ScreenHookRegistry
from src.apps.screen.hooks.processor import resolve_panel_layout, resolve_stat_layout
def get_screen_hooks(req):
    """返回当前已注册的大屏 Hook 配置（供前端使用）。

    Args:
        req: HTTP 请求对象。

    Returns:
        包含面板与统计卡片 Hook 布局结果的统一响应。
    """
    registry = ScreenHookRegistry()
    panel_hooks = registry.get_hooks_by_type('inject_panel')
    stat_hooks = registry.get_hooks_by_type('inject_stat')
    panels = resolve_panel_layout(panel_hooks)
    stats = resolve_stat_layout(stat_hooks)
    return api_success(data={
        'panels': {
            'hidden': panels.hidden,
            'replaced': panels.replaced,
            'added': panels.added,
        },
        'stats': {
            'hidden': stats.hidden,
            'added': stats.added,
        },
    })
