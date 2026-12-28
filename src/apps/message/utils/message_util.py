import smtplib
import html as html_lib
from pathlib import Path
from smtplib import SMTPException, SMTPAuthenticationError
from email.mime.text import MIMEText
from email.header import Header

from django.apps import apps
from django.db import transaction
from django.db.models import QuerySet
from django.utils import timezone

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.message.channels import (
    EMAIL_CHANNEL_ID,
    SITE_CHANNEL_ID,
    MessageChannelDeliveryError,
    deliver_plugin_message_channels,
    selected_message_channel_ids,
)
from src.apps.message.event_stream import schedule_message_notify_event
from src.apps.message.models import Message
from src.apps.message.models import MessageBody, UserMessage
from src.apps.group.manager.models import Group_User_Permission, Node_Group
from src.apps.permission_manager.models import PermissionGroup
from src.apps.user_manager.models import User
from src.util.logger import Log

"""邮件投递方式标识。"""
EMAIL_METHOD = 'email'
"""短信投递方式标识。"""
SMS_METHOD = 'SMS'

config = apps.get_app_config('setting').get_config


def _current_time():
    """返回当前时间戳；若带时区信息则转换为本地时间。

    Returns:
        表示当前时刻的本地或朴素 ``datetime`` 对象。
    """
    now = timezone.now()
    if timezone.is_aware(now):
        return timezone.localtime(now)
    return now


def byUserGetUsername(user: User) -> str:
    """根据用户对象解析展示名称（优先真实姓名，其次用户名，最后邮箱）。

    Args:
        user: ``User`` 模型实例。

    Returns:
        首选展示名称字符串；全部字段为空时返回 ``None``。
    """
    name = None
    if user.realName:
        name = user.realName
    elif user.userName:
        name = user.userName
    else:
        name = user.email
    return name


def _get_week():
    """返回当前本地日期对应的英文小写星期名。

    Returns:
        ``monday`` 至 ``sunday`` 之间的星期名称字符串。
    """
    weekday = _current_time().weekday()
    days = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']
    return days[weekday]


def _get_should_reception(node_group) -> QuerySet[Group_User_Permission]:
    """查询当前星期与时段内应当接收节点组消息的权限排班记录。

    Args:
        node_group: 待查询排班的 ``Node_Group`` 实例。

    Returns:
        去重后的活跃 ``Group_User_Permission`` 查询集。
    """
    now = _current_time()
    hour, minute = now.hour, now.minute
    current_time = f"{hour:02d}:{minute:02d}"
    curr_week = _get_week()
    conditions = {
        f'{curr_week}': True,
        'start_time__lte': current_time,
        'end_time__gte': current_time
    }
    should_receptions = node_group.user_permission.filter(**conditions)
    should_receptions = should_receptions.distinct()
    return should_receptions


def _create_recipient(us: QuerySet[User], config_obj, message_obj=None):
    """在启用站内信渠道时为收件人创建 ``UserMessage`` 回执记录。

    Args:
        us: 收件人 ``User`` 查询集。
        config_obj: 控制 ``email_sms_only`` 的 ``MessageBody`` 对象。
        message_obj: 可选的已持久化 ``Message`` 实例。

    Returns:
        收件人 ``User`` 查询集。
    """
    for u in us:
        # 仅在站内信渠道启用时写入数据库。
        if message_obj is not None and not config_obj.email_sms_only:
            UserMessage.objects.create(user=u, message=message_obj, read=False)
    if message_obj is not None and not config_obj.email_sms_only:
        from src.apps.message.tasks import enqueue_browser_push
        transaction.on_commit(lambda mid=message_obj.pk: enqueue_browser_push(mid), robust=True)
    return us


def _node_group_to_recipient(node_groups: Node_Group, u_list: QuerySet[User]):
    """合并节点组负责人及当前时段排班接收人到用户查询集。

    Args:
        node_groups: 目标 ``Node_Group`` 实例。
        u_list: 用于累积收件人的 ``User`` 查询集。

    Returns:
        合并节点组收件人后的 ``User`` 查询集。
    """
    u_list = u_list | User.objects.filter(id=node_groups.leader.id)
    tsr = _get_should_reception(node_groups)
    for t in tsr:
        recipients = t.user_list.all()
        u_list = u_list | recipients
    return u_list


def _message_to_database(msg: MessageBody, *, create_site_message: bool = True):
    """根据消息对象解析收件人，按需写入站内信并返回用户查询集。

    Args:
        msg: 描述消息内容与目标范围的 ``MessageBody`` 对象。
        create_site_message: 是否创建 ``Message`` 与 ``UserMessage`` 记录。

    Returns:
        解析出的收件人 ``User`` 查询集；未指定目标时返回 ``None``。
    """
    if not msg.node_groups and not msg.permission and not msg.recipient:
        return None

    message_obj = None
    if create_site_message and not msg.email_sms_only:
        message_obj = Message.objects.create(
            title=str(msg.title or "")[:100] or "系统通知",
            content=str(msg.content or ""),
            category=str(getattr(msg, "category", "system") or "system")[:64],
            level=str(getattr(msg, "level", "info") or "info")[:16],
            source=str(getattr(msg, "source", "") or "")[:64],
            link_url=str(getattr(msg, "link_url", "") or "")[:500],
            link_label=str(getattr(msg, "link_label", "") or "")[:100],
            template_key=str(getattr(msg, "template_key", "") or "")[:64],
            create_time=timezone.now(),
        )

    if msg.recipient:
        if isinstance(msg.recipient, User):
            return _create_recipient(us=User.objects.filter(id=msg.recipient.id), config_obj=msg,
                                     message_obj=message_obj)
        else:
            return _create_recipient(us=msg.recipient, config_obj=msg, message_obj=message_obj)
    if msg.node_groups:
        us_list = User.objects.none()
        if isinstance(msg.node_groups, Node_Group):
            us_list = _node_group_to_recipient(msg.node_groups, us_list)
        else:
            for node_group in msg.node_groups:
                us_list = _node_group_to_recipient(node_group, us_list)
        if us_list is None:
            return
        us_list = us_list.distinct()
        return _create_recipient(us=us_list, config_obj=msg, message_obj=message_obj)

    if msg.permission:
        users: QuerySet[User] = User.objects.none()
        if isinstance(msg.permission, PermissionGroup):
            users = User.objects.filter(group_memberships__group=msg.permission).distinct()
        else:
            group_ids = [p.id for p in msg.permission]
            users = User.objects.filter(group_memberships__group_id__in=group_ids).distinct()
        return _create_recipient(us=users, config_obj=msg, message_obj=message_obj)


def get_email_content(msg: MessageBody, on_web_page=False):
    """将 ``MessageBody`` 渲染到旧版 HTML 邮件模板中。

    Args:
        msg: 包含标题、正文和收件人名称的消息对象。
        on_web_page: 是否用于网页展示（控制邮件专属元素隐藏）。

    Returns:
        渲染后的 HTML 字符串。
    """
    safe_content = html_lib.escape(str(msg.content or ''), quote=True)
    content = (safe_content.replace('\n', '<br>')
               .replace('\t', '&nbsp;&nbsp;&nbsp;&nbsp;')
               .replace(' ', '&nbsp;').replace('\r', '')
               .replace('\n\n', '<br><br>')
               .replace('\n\n\n', '<br><br><br>'))
    safe_site_name = html_lib.escape(str(config().base.website_name or ''), quote=True)
    safe_title = html_lib.escape(str(msg.title or ''), quote=True)
    safe_name = html_lib.escape(str(msg.name or ''), quote=True)
    # 模板按模块位置定位：相对 CWD 的路径只在从 src/ 启动时成立，
    # 从仓库根（manage.py、pytest、worker）启动会触发 FileNotFoundError。
    template_path = Path(__file__).resolve().parents[1] / 'emailTemplates' / 'emailTemplates.html'
    with open(template_path, 'r', encoding='utf-8') as f:
        html = f.read()
        html = html.replace('{{site_name}}', safe_site_name)
        html = html.replace('{{title}}', safe_title)
        html = html.replace('{{content}}', content)
        html = html.replace('{{date}}', str(_current_time()))
        html = html.replace('{{name}}', safe_name)
        if on_web_page:
            html = html.replace('{{on_web_page}}', 'none')
        else:
            html = html.replace('{{on_web_page}}', 'block')
        return html


def _send_email(mes_obj: MessageBody, users: QuerySet[User]):
    """通过已配置的 SMTP 服务器向各用户发送 HTML 邮件。

    Args:
        mes_obj: 待渲染并发送的消息对象。
        users: 收件人 ``User`` 查询集。

    Raises:
        smtplib.SMTPAuthenticationError: SMTP 登录失败时抛出（已去除敏感凭据）。
        smtplib.SMTPException: SMTP 发送过程中出现异常时抛出。
    """
    stp = None
    try:
        if config().message.email_ssl:
            stp = smtplib.SMTP_SSL(host=config().message.email_host, port=config().message.email_port, timeout=3)
        else:
            stp = smtplib.SMTP(host=config().message.email_host, port=config().message.email_port, timeout=3)

        # 登录失败时异常文本会带出账号，记日志前必须去掉密码等凭据。
        try:
            stp.login(config().message.email_username, config().message.email_password)
        except smtplib.SMTPAuthenticationError:
            raise smtplib.SMTPAuthenticationError(0, "SMTP 登录失败，请检查用户名和密码配置")

        for u in users:
            mes_obj.recipient = u.email
            mes_obj.name = byUserGetUsername(user=u)
            content = get_email_content(mes_obj)
            email = MIMEText(content, _subtype='html', _charset='utf-8')
            website_name = config().base.website_name
            title = mes_obj.title
            email['Subject'] = f"【{website_name}】{title}"
            from_name = config().message.email_from_name
            address = config().message.email_from_address
            head = None
            if from_name and address:
                head = f"{from_name}<{address}>"
            else:
                head = address
            email['From'] = Header(head, )
            email['To'] = u.email
            try:
                stp.send_message(email)
            except smtplib.SMTPDataError as e:
                Log.error(f"SMTP 数据错误: {e.smtp_code}")
                raise
            except smtplib.SMTPServerDisconnected:
                Log.error("SMTP 服务器断开连接")
                raise
            except smtplib.SMTPResponseException as e:
                Log.error(f"SMTP 响应错误: {e.smtp_code}")
                raise
            except Exception:
                Log.error("邮件发送失败,并且抛出了一个未知异常")
                raise
    finally:
        if stp is not None:
            try:
                stp.quit()
            except Exception:
                pass


def send(mes_obj: MessageBody):
    """按已配置渠道投递 ``MessageBody`` 并返回收件用户列表。

    Args:
        mes_obj: 描述消息内容与目标范围的 ``MessageBody`` 对象。

    Returns:
        站内信投递返回收件人 ``User`` 查询集；纯外发或跳过投递时返回 ``None``。

    Raises:
        smtplib.SMTPDataError: SMTP 拒绝邮件数据时抛出。
        SMTPAuthenticationError: SMTP 认证失败时抛出。
        smtplib.SMTPResponseException: SMTP 返回错误响应码时抛出。
        smtplib.SMTPServerDisconnected: SMTP 连接断开时抛出。
        SMTPException: 发生其他 SMTP 异常时抛出。
        TimeoutError: 邮件投递超时时抛出。
        MessageChannelDeliveryError: 插件渠道投递失败时抛出。
    """
    channel_ids = selected_message_channel_ids(
        external_only=mes_obj.email_sms_only,
        deliverable_only=True,
    )
    if not channel_ids:
        return None

    create_site_message = SITE_CHANNEL_ID in channel_ids and not mes_obj.email_sms_only

    try:
        with transaction.atomic():
            users: QuerySet[User] = _message_to_database(mes_obj, create_site_message=create_site_message)
        if not users:
            return

        if create_site_message:
            send_ws(users)

        if EMAIL_CHANNEL_ID in channel_ids:
            _send_email(mes_obj=mes_obj, users=users)

        plugin_channel_ids = [
            channel_id
            for channel_id in channel_ids
            if channel_id not in (SITE_CHANNEL_ID, EMAIL_CHANNEL_ID)
        ]
        if plugin_channel_ids:
            deliver_plugin_message_channels(plugin_channel_ids, mes_obj, users)

        if mes_obj.email_sms_only:
            return None
        return users

    except smtplib.SMTPDataError:
        raise
    except SMTPAuthenticationError as e:
        Log.error(e)
        raise
    except smtplib.SMTPResponseException as e:
        Log.error(e)
        raise
    except smtplib.SMTPServerDisconnected:
        raise
    except SMTPException as e:
        Log.error(e)
        if str(e).find("timed out") != -1:
            raise TimeoutError("可能由端口错误发送邮件超时") from e
        raise
    except TimeoutError as e:
        Log.error("可能由端口错误发送邮件超时" + str(e))
        raise
    except MessageChannelDeliveryError as e:
        Log.error(e)
        raise


def send_ws(user: QuerySet[User], type='newMessage'):
    """通过站内信 SSE 通道通知客户端未读数变化（单次聚合查询，避免 N+1）。

    Args:
        user: 目标 ``User`` 查询集。
        type: 推送给客户端的通知事件类型。
    """
    if not user or user is None:
        return
    from django.db.models import Count

    user_ids = [u.id for u in user if getattr(u, "id", None)]
    if not user_ids:
        return
    unread_map = {
        row["user_id"]: int(row["cnt"] or 0)
        for row in UserMessage.objects.filter(user_id__in=user_ids, read=False)
        .values("user_id")
        .annotate(cnt=Count("id"))
    }
    for uid in user_ids:
        schedule_message_notify_event(uid, type, unread_map.get(uid, 0))


def send_err_handle(mes: str):
    """记录消息发送错误日志并写入系统审计日志。

    Args:
        mes: 格式化后的错误描述文本。
    """
    Log.error(mes)
    default_audit_publisher.write_system_log(level=3, module='message', content="消息发送错误,可能原因是：”" + mes + "“")
