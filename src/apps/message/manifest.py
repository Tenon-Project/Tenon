"""消息模块清单：声明路由前缀、权限、消息分类与模板、插件服务、审计模块与审计操作。"""

from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditModuleSpec,
    MessageCategorySpec,
    MessageTemplateSpec,
    MessageTemplateVariableSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
)
from src.apps.message.permissions import PERMISSION_CATEGORIES, PERMISSIONS
from src.apps.message.plugin_services import MESSAGE_PLUGIN_SERVICE

MESSAGE_CATEGORIES = (
    MessageCategorySpec(
        id="system",
        module_id="message",
        label_key="messages.categories.system",
        icon="mdi-cog-outline",
        color="primary",
        order=10,
        allow_admin_compose=True,
    ),
    MessageCategorySpec(
        id="announcement",
        module_id="message",
        label_key="messages.categories.announcement",
        icon="mdi-bullhorn-outline",
        color="info",
        order=20,
        allow_admin_compose=True,
    ),
)

MESSAGE_TEMPLATES = (
    MessageTemplateSpec(
        key="system.tdengine_degraded",
        module_id="message",
        category="system",
        name_key="messages.templates.tdengineDegraded",
        title_template="TDengine 降级告警",
        content_template="时序数据库不可用（{reason}），监控图表历史区间可能空档，恢复后将自动回迁。",
        default_level="warning",
        variables=(
            MessageTemplateVariableSpec("reason", example="连接超时", required=True),
        ),
    ),
    MessageTemplateSpec(
        key="system.tdengine_recovered",
        module_id="message",
        category="system",
        name_key="messages.templates.tdengineRecovered",
        title_template="TDengine 已恢复",
        content_template="时序数据库已恢复，遥测恢复写入 TDengine，降级期数据正在回迁。",
        default_level="success",
    ),
    MessageTemplateSpec(
        key="system.s3_degraded",
        module_id="message",
        category="system",
        name_key="messages.templates.s3Degraded",
        title_template="S3存储 降级告警",
        content_template="对象存储不可用（{reason}），文件读写暂存本地文件系统，恢复后将自动回迁。",
        default_level="warning",
        variables=(
            MessageTemplateVariableSpec("reason", example="服务不可达", required=True),
        ),
    ),
    MessageTemplateSpec(
        key="system.s3_recovered",
        module_id="message",
        category="system",
        name_key="messages.templates.s3Recovered",
        title_template="S3存储 已恢复",
        content_template="对象存储已恢复，文件读写恢复 S3，本地暂存对象正在回迁。",
        default_level="success",
    ),
    MessageTemplateSpec(
        key="system.announcement",
        module_id="message",
        category="announcement",
        name_key="messages.templates.systemAnnouncement",
        title_template="系统公告：{subject}",
        content_template="{body}",
        default_level="info",
        variables=(
            MessageTemplateVariableSpec("subject", example="系统维护通知", required=True),
            MessageTemplateVariableSpec("body", example="系统将于今晚 23:00 进行例行维护，预计持续 15 分钟。", required=True),
        ),
    ),
)

MODULE_MANIFEST = ModuleManifest(
    module_id="message",
    label="消息",
    url_prefix="api/messages/",
    urls_module="src.apps.message.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    message_categories=MESSAGE_CATEGORIES,
    message_templates=MESSAGE_TEMPLATES,
    plugin_services=(MESSAGE_PLUGIN_SERVICE,),
    routes=(RouteSpec("messages", "api/messages/", permission=PermissionRequirement.public("用户只能访问自己的消息")),),
    audit_modules=(
        AuditModuleSpec(
            id="message",
            module_id="message",
            label_key="audit.module.message",
        ),
    ),
    audit_actions=(
        AuditActionSpec(
            id="message.delete",
            audit_module_id="message",
            module_id="message",
            label_key="audit.action.messageDelete",
            severity="info",
        ),
        AuditActionSpec(
            id="message.delete_read",
            audit_module_id="message",
            module_id="message",
            label_key="audit.action.messageDeleteRead",
            severity="info",
        ),
        AuditActionSpec(
            id="message.send",
            audit_module_id="message",
            module_id="message",
            label_key="audit.action.messageSend",
            severity="info",
        ),
        AuditActionSpec(
            id="message.template_update",
            audit_module_id="message",
            module_id="message",
            label_key="audit.action.messageTemplateUpdate",
            severity="info",
        ),
    ),
)
