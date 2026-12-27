from src.apps.screen.hooks.registry import ScreenHookRegistry
from src.apps.screen.hooks.types import (
    PanelAction, StatAction,
    PanelLayoutResult, StatLayoutResult,
)


def process_screen_data(raw_data: dict) -> dict:
    """处理大屏数据，应用插件 Hook。

    流程：
    1. transform_data Hook 链式处理（按启用时间排序）
    2. 解析面板布局（按优先级 + 启用时间解决冲突）
    3. 解析统计卡片布局
    4. 返回增强后的数据

    Args:
        raw_data: 已按查看者可见范围过滤的大屏数据分组。

    Returns:
        应用 Hook 后的大屏数据。
    """
    registry = ScreenHookRegistry()

    data = dict(raw_data)
    for hook in registry.get_hooks_by_type('transform_data'):
        config = hook['config']
        if callable(config):
            data = config(data)

    panel_layout = resolve_panel_layout(registry.get_hooks_by_type('inject_panel'))

    stat_layout = resolve_stat_layout(registry.get_hooks_by_type('inject_stat'))

    result = dict(data)
    result.setdefault('top', {})
    result.setdefault('body', {})
    result.setdefault('time', '')
    result['plugin_panels'] = {
        'hidden': panel_layout.hidden,
        'replaced': panel_layout.replaced,
        'added': panel_layout.added,
    }
    result['plugin_stats'] = {
        'hidden': stat_layout.hidden,
        'added': stat_layout.added,
    }
    return result


def resolve_panel_layout(hooks: list[dict]) -> PanelLayoutResult:
    """解析面板布局，处理冲突。

    冲突解决规则：
    1. 按 priority 降序（高优先级优先）
    2. priority 相同，按 enabled_at 升序（先启用的优先）
    3. 处理顺序：hide → replace → add
    4. 被 hide 的面板不可被 replace（除非更高优先级）
    5. 同一面板的多个 replace，高优先级获胜

    Args:
        hooks: 面板 Hook 记录列表。

    Returns:
        合并冲突后的面板布局结果。
    """
    sorted_hooks = sorted(hooks, key=lambda h: (
        -h['config'].priority,
        h['enabled_at']
    ))

    hidden = set()
    replaced = {}
    added = []

    for hook in sorted_hooks:
        config = hook['config']
        action = config.action
        plugin_id = hook['plugin_id']

        if action == PanelAction.HIDE:
            if config.target and config.target not in replaced:
                hidden.add(config.target)

        elif action == PanelAction.REPLACE:
            if config.target and config.target not in hidden and config.target not in replaced:
                replaced[config.target] = {
                    'plugin_id': plugin_id,
                    'id': config.id or f'replace-{config.target}',
                    'title': config.title,
                    'entry_file': config.entry_file,
                    'priority': config.priority,
                }

        elif action == PanelAction.ADD:
            added.append({
                'plugin_id': plugin_id,
                'id': config.id,
                'title': config.title,
                'entry_file': config.entry_file,
                'span': config.span,
                'position': config.position,
                'grid_pos': config.grid_pos,
                'priority': config.priority,
            })

    return PanelLayoutResult(
        hidden=list(hidden),
        replaced=replaced,
        added=added,
    )


def resolve_stat_layout(hooks: list[dict]) -> StatLayoutResult:
    """解析统计卡片布局。

    Args:
        hooks: 统计卡片 Hook 记录列表。

    Returns:
        按排序与优先级合并后的统计卡片布局结果。
    """
    sorted_hooks = sorted(hooks, key=lambda h: (
        -h['config'].priority,
        h['enabled_at']
    ))

    hidden = set()
    added = []

    for hook in sorted_hooks:
        config = hook['config']
        action = config.action

        if action == StatAction.HIDE:
            if config.target:
                hidden.add(config.target)
        elif action == StatAction.ADD:
            added.append({
                'id': config.id,
                'label': config.label,
                'icon': config.icon,
                'color': config.color,
                'order': config.order,
            })

    return StatLayoutResult(
        hidden=list(hidden),
        added=sorted(added, key=lambda item: item.get('order', 99)),
    )
