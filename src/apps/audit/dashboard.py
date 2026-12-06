"""
审计模块仪表盘组件注册
"""


def audit_log_stream_provider(request, config, source):
    """审计日志流数据"""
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
    """注册审计仪表盘组件"""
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
