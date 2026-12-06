from django.db import models
from django.db.models import QuerySet

from src.apps.group.manager.models import Node_Group
from src.apps.permission_manager.models import PermissionGroup
from src.apps.user_manager.models import User


class MessageLevel(models.TextChoices):
    INFO = 'info', '信息'
    SUCCESS = 'success', '成功'
    WARNING = 'warning', '警告'
    ERROR = 'error', '严重'


class MessageBody:
    title: str = None
    content: str = None
    name: str = None
    recipient: QuerySet[User] | User = None
    node_groups: QuerySet[Node_Group] | Node_Group = None
    permission: QuerySet[PermissionGroup] | PermissionGroup = None
    email_sms_only: bool = False
    category: str = 'system'
    level: str = MessageLevel.INFO
    source: str = ''
    link_url: str = ''
    link_label: str = ''
    template_key: str = ''
    variables: dict | None = None

    def __init__(
            self,
            title=None,
            content=None,
            name=None,
            recipient: QuerySet[User] | User = None,
            node_groups: QuerySet[Node_Group] | Node_Group = None,
            permission: QuerySet[PermissionGroup] | PermissionGroup = None,
            email_sms_only: bool = False,
            category: str = 'system',
            level: str = MessageLevel.INFO,
            source: str = '',
            link_url: str = '',
            link_label: str = '',
            template_key: str = '',
            variables: dict | None = None):
        """
        封装消息信息
        recipient 用户列表
        server_groups 服务器群
        permission_id 角色
        email_sms_only 只发送电子邮件 or 短信
        指定其中一个发件方式
        """
        self.title = title
        self.content = content
        self.name = name
        self.email_sms_only = email_sms_only
        self.category = str(category or 'system').strip() or 'system'
        self.level = str(level or MessageLevel.INFO).strip() or MessageLevel.INFO
        self.source = str(source or '').strip()
        self.link_url = str(link_url or '').strip()
        self.link_label = str(link_label or '').strip()
        self.template_key = str(template_key or '').strip()
        self.variables = dict(variables) if isinstance(variables, dict) else {}

        count = sum(1 for arg in [recipient, node_groups, permission] if arg is not None)
        if count != 1:
            raise ValueError("请指定一个发件方式")
        self.recipient = recipient
        self.node_groups = node_groups
        self.permission = permission


class Message(models.Model):
    id = models.AutoField(primary_key=True)
    title = models.CharField('消息标题', max_length=100)
    content = models.TextField('消息内容')
    # 开放式分类标识：由宿主 ModuleManifest 与已启用插件 manifest 动态注册，不做封闭枚举限制
    category = models.CharField('消息分类', max_length=64, default='system', db_index=True)
    level = models.CharField(
        '消息级别',
        max_length=16,
        choices=MessageLevel.choices,
        default=MessageLevel.INFO,
        db_index=True,
    )
    source = models.CharField('消息来源', max_length=64, blank=True, default='')
    template_key = models.CharField('模板标识', max_length=64, blank=True, default='')
    sender = models.ForeignKey(
        'user_manager.User',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='sent_messages',
    )
    # 可选站内跳转：由通知生产方给出系统内相对路径，前端只接受站内路由
    link_url = models.CharField('跳转地址', max_length=500, blank=True, default='')
    link_label = models.CharField('跳转按钮文案', max_length=100, blank=True, default='')
    correlation_key = models.CharField('关联键', max_length=128, blank=True, default='', db_index=True)
    create_time = models.DateTimeField('新建时间', auto_now_add=True)

    class Meta:
        db_table = 'message'
        db_table_comment = '消息'


class UserMessage(models.Model):
    id = models.AutoField(primary_key=True, unique=True)
    user = models.ForeignKey('user_manager.User', on_delete=models.SET_NULL, null=True)
    message = models.ForeignKey('message.Message', on_delete=models.CASCADE)
    read = models.BooleanField('是否已读', default=False)
    read_at = models.DateTimeField('已读时间', null=True, blank=True)
    starred = models.BooleanField('是否星标', default=False)
    resolution_state = models.CharField(
        '处理状态',
        max_length=16,
        choices=(('open', '待处理'), ('resolved', '已处理')),
        default='open',
        db_index=True,
    )
    resolved_at = models.DateTimeField('处理完成时间', null=True, blank=True)
    resolved_by_id = models.IntegerField('处理人用户 ID', null=True, blank=True)

    class Meta:
        db_table = 'user_message'
        db_table_comment = '用户消息'
        indexes = [
            models.Index(fields=['user', 'read'], name='idx_user_message_user_read'),
            models.Index(fields=['user', 'starred'], name='idx_user_message_user_starred'),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=['user', 'message'],
                name='uniq_user_message_user_msg',
            ),
        ]


class MessageChannelDelivery(models.Model):
    """记录外部渠道逐收件人的投递认领和完成结果。"""

    scope_id = models.CharField('投递标识', max_length=128)
    channel_id = models.CharField('渠道标识', max_length=64)
    recipient = models.ForeignKey('user_manager.User', on_delete=models.CASCADE)
    claim_token = models.UUIDField('认领凭证', null=True, unique=True)
    claim_expires_at = models.DateTimeField('认领到期时间', null=True)
    delivered_at = models.DateTimeField('投递完成时间', null=True)

    class Meta:
        db_table = 'message_channel_delivery'
        constraints = [
            models.UniqueConstraint(
                fields=['scope_id', 'channel_id', 'recipient'],
                name='uniq_message_channel_recipient',
            ),
        ]


class MessageTemplateConfig(models.Model):
    """消息模板通用覆写或管理员自定义模板。"""

    template_key = models.CharField('模板标识', max_length=64, unique=True)
    name = models.CharField('模板名称', max_length=100, blank=True, default='')
    description = models.CharField('模板描述', max_length=255, blank=True, default='')
    category = models.CharField('消息分类', max_length=64, default='system')
    level = models.CharField('默认级别', max_length=16, choices=MessageLevel.choices, default=MessageLevel.INFO)
    title_template = models.CharField('标题模板', max_length=200, blank=True, default='')
    content_template = models.TextField('正文模板', blank=True, default='')
    link_label_template = models.CharField('跳转文案模板', max_length=100, blank=True, default='')
    enabled = models.BooleanField('是否启用', default=True)
    # 留空数组表示继承系统全局启用渠道
    channels = models.JSONField('默认分发渠道', default=list, blank=True)
    variables = models.JSONField('自定义变量声明', default=list, blank=True)
    is_custom = models.BooleanField('是否自定义模板', default=False)
    updated_by = models.ForeignKey(
        'user_manager.User',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='updated_message_templates',
    )
    updated_at = models.DateTimeField('更新时间', auto_now=True)

    class Meta:
        db_table = 'message_template_config'
        db_table_comment = '消息模板配置'


class MessageChannelTemplate(models.Model):
    """按渠道的专属模板覆写（支持可视化邮件设计、短信模板ID与变量映射、飞书卡片等）。"""

    template_key = models.CharField('模板标识', max_length=64, db_index=True)
    channel_id = models.CharField('渠道标识', max_length=64, db_index=True)
    enabled = models.BooleanField('是否启用', default=True)
    # text / markdown / card / visual / html
    format = models.CharField('内容格式', max_length=32, default='text')
    title_template = models.CharField('标题/主题模板', max_length=200, blank=True, default='')
    content_template = models.TextField('正文/HTML模板', blank=True, default='')
    # 邮件可视化编辑器的积木块设计 JSON（format='visual' 时生效）
    design_schema = models.JSONField('可视化设计配置', default=dict, blank=True)
    # 短信等第三方平台审核模板 ID（如阿里云 SMS_12345678）
    external_template_code = models.CharField('外部模板编码', max_length=128, blank=True, default='')
    sign_name = models.CharField('短信签名覆写', max_length=64, blank=True, default='')
    # 短信等变量映射：{"sms_var": "{node_name}"}
    param_mapping = models.JSONField('外部变量映射', default=dict, blank=True)
    updated_at = models.DateTimeField('更新时间', auto_now=True)

    class Meta:
        db_table = 'message_channel_template'
        db_table_comment = '消息渠道模板覆写'
        constraints = [
            models.UniqueConstraint(
                fields=['template_key', 'channel_id'],
                name='uniq_message_channel_template_key_channel',
            ),
        ]
