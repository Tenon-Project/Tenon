"""消息模块仪表盘组件注册。"""


def message_notifications_provider(request, config, source):
    """查询仪表盘展示所需的消息汇总统计与近期消息列表。

    Args:
        request: HTTP 请求对象。
        config: 组件配置字典（支持 ``limit`` 条数限制）。
        source: 已注册的仪表盘数据源键名。

    Returns:
        包含 ``summary`` 汇总统计与序列化 ``items`` 列表的字典。
    """
    from src.apps.message.models import UserMessage
    from src.util.requestUtils import get_user_id_from_request

    try:
        limit = max(1, min(50, int((config or {}).get("limit") or 8)))
    except (TypeError, ValueError):
        limit = 8
    
    user_id = get_user_id_from_request(request)
    
    total = UserMessage.objects.filter(user_id=user_id).count()
    unread = UserMessage.objects.filter(user_id=user_id, read=False).count()
    read = total - unread
    
    recent_messages = UserMessage.objects.filter(
        user_id=user_id
    ).select_related('message').order_by('-message__create_time')[:limit]
    
    items = []
    for um in recent_messages:
        items.append({
            'id': um.message_id,
            'title': um.message.title if um.message else '',
            'content': um.message.content[:100] if um.message else '',
            'category': um.message.category if um.message else 'system',
            'level': um.message.level if um.message else 'info',
            'linkUrl': um.message.link_url if um.message else '',
            'starred': bool(um.starred),
            'createTime': um.message.create_time.isoformat() if um.message and um.message.create_time else '',
            'read': um.read,
        })
    
    return {
        'summary': {
            'total': total,
            'unread': unread,
            'read': read,
        },
        'items': items,
    }


def register_dashboard():
    """注册内置消息通知仪表盘组件。"""
    from src.apps.dashboard.hooks import register_custom_dashboard_module

    register_custom_dashboard_module(
        module_type="builtin.messages",
        title="消息通知",
        icon="mdi-email-outline",
        color="info",
        category="message",
        component_path="message/MessageNotifications",
        provider=message_notifications_provider,
        source_key="dashboard.messages",
        fields=[
            {"key": "title", "label": "标题", "icon": "mdi-email-outline", "color": "primary", "valueType": "text"},
            {"key": "createTime", "label": "时间", "icon": "mdi-clock-outline", "color": "info", "valueType": "datetime", "sortable": True},
            {"key": "read", "label": "已读", "icon": "mdi-email-open-outline", "color": "success", "valueType": "boolean"},
        ],
        permission="",
        layout_constraints={"minW": 3, "minH": 3, "maxW": 12, "maxH": 8, "defaultW": 4, "defaultH": 4},
        display_modes=[
            {"mode": "list", "label": "列表", "icon": "mdi-format-list-bulleted"},
            {"mode": "table", "label": "表格", "icon": "mdi-table"},
            {"mode": "compact", "label": "简略", "icon": "mdi-view-compact-outline"},
        ],
        default_fields=["title", "createTime", "read"],
        default_limit=6,
    )
