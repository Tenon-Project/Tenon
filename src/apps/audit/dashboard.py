"""审计模块仪表盘组件注册。"""


def audit_log_stream_provider(request, config, source):
    """提供审计日志流组件的汇总统计与最近记录。

    Args:
        request: 当前 HTTP 请求对象。
        config: 仪表盘模块配置字典。
        source: 仪表盘框架传入的数据源描述符。

    Returns:
        包含 ``summary`` 汇总统计和 ``items`` 最近记录列表的字典。
    """
    from src.apps.audit.models import Audit
    from django.utils import timezone
    from datetime import timedelta
    
    today = timezone.now().replace(hour=0, minute=0, second=0, microsecond=0)
    
    today_count = Audit.objects.filter(time__gte=today).count()
    
    active_users = Audit.objects.filter(
        time__gte=today
    ).values('user').distinct().count()
    
    limit = 10
    recent_logs = Audit.objects.select_related('user').order_by('-time')[:limit]
    items = []
    for log in recent_logs:
        items.append({
            'id': log.id,
            'user': log.user.userName if log.user else '系统',
            'action': log.action or '',
            'module': log.module or '',
            'content': log.content or '',
            'time': log.time.isoformat() if log.time else '',
        })
    
    return {
        'summary': {
            'today_count': today_count,
            'active_users': active_users,
        },
        'items': items,
    }


def register_dashboard():
    """注册内置的审计日志流仪表盘组件。"""
    from src.apps.dashboard.hooks import register_custom_dashboard_module

    register_custom_dashboard_module(
        module_type="builtin.audit_log_stream",
        title="审计日志流",
        icon="mdi-file-document-outline",
        color="secondary",
        category="audit",
        component_path="audit/AuditLogStream",
        provider=audit_log_stream_provider,
        source_key="audit.log_stream",
        fields=[
            {"key": "today_count", "label": "今日操作", "valueType": "number"},
            {"key": "active_users", "label": "活跃用户", "valueType": "number"},
        ],
        permission="audit.read",
        layout_constraints={"minW": 4, "minH": 4, "maxW": 12, "maxH": 10, "defaultW": 5, "defaultH": 5},
    )
