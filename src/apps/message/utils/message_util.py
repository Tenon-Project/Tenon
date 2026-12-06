import smtplib
import html as html_lib
from pathlib import Path
from smtplib import SMTPException, SMTPAuthenticationError
from email.mime.text import MIMEText
from email.header import Header

from django.apps import apps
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

"""
email 方法
"""
EMAIL_METHOD = 'email'
"""
SMS 方法
"""
SMS_METHOD = 'SMS'

config = apps.get_app_config('setting').get_config


def _current_time():
    now = timezone.now()
    if timezone.is_aware(now):
        return timezone.localtime(now)
    return now


def byUserGetUsername(user: User) -> str:
    """
    根据用户对象获取用户名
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
    weekday = _current_time().weekday()
    days = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']
    return days[weekday]


def _get_should_reception(node_group) -> QuerySet[Group_User_Permission]:
    """
    获取 现在时间段应该接收消息的用户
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
    """
    封装用户列表，或写入数据库
    """
    for u in us:
        # 仅在站内信渠道启用时写入数据库。
        if message_obj is not None and not config_obj.email_sms_only:
            UserMessage.objects.create(user=u, message=message_obj, read=False)
    return us


def _node_group_to_recipient(node_groups: Node_Group, u_list: QuerySet[User]):
    """
    根据节点组获取收件人
    """
    u_list = u_list | User.objects.filter(id=node_groups.leader.id)
    tsr = _get_should_reception(node_groups)
    for t in tsr:
        recipients = t.user_list.all()
        u_list = u_list | recipients
    return u_list


def _message_to_database(msg: MessageBody, *, create_site_message: bool = True):
    """
    根据消息对象解析收件人，按需写入站内信，并返回用户。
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
    """
    封装消息到HTML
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
    # 从仓库根（manage.py、pytest、worker）启动会 FileNotFoundError。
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
    """
    发送邮件
    """
    stp = None
    try:
        if config().message.email_ssl:
            stp = smtplib.SMTP_SSL(host=config().message.email_host, port=config().message.email_port, timeout=3)
        else:
            stp = smtplib.SMTP(host=config().message.email_host, port=config().message.email_port, timeout=3)

        # 登录失败时异常文本会带出账号，记日志前必须去掉密码等凭据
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
    """
    发送消息
    返回用户列表
    """
    channel_ids = selected_message_channel_ids(
        external_only=mes_obj.email_sms_only,
        deliverable_only=True,
    )
    if not channel_ids:
        return None

    create_site_message = SITE_CHANNEL_ID in channel_ids and not mes_obj.email_sms_only

    try:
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
    """
    通过站内信 SSE 通道通知客户端未读数变化（单次聚合查询，避免 N+1）。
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
    """
    发送错误处理
    """
    Log.error(mes)
    default_audit_publisher.write_system_log(level=3, module='message', content="消息发送错误,可能原因是：”" + mes + "“")
