"""消息外部渠道异步分发任务。

使用项目真实的 ``src.apps.workers.task_queue``（``@task_handler`` + ``TaskQueue.enqueue``）
进行注册与入队：
- 每个外部渠道拆分为独立任务，避免多渠道部分成功时重跑重复投递已成功渠道；
- 投递失败时抛出异常，交由 Worker runner 执行标准重试与死信队列管理；
- 邮件投递统一复用 ``render_channel_template_context``（支持 ``message-smtp`` 插件接管或宿主 SMTP 回退）。
"""
from __future__ import annotations

import smtplib
import uuid
from datetime import timedelta
from email.header import Header
from email.mime.text import MIMEText
from types import SimpleNamespace
from typing import Any, Iterable

from django.apps import apps
from django.db.models import Q
from django.utils import timezone

from src.apps.workers.task_queue import TaskQueue, task_handler
from src.util.logger import Log

MESSAGE_DELIVER_CHANNELS_TASK = "message.deliver_external_channels"
MESSAGE_SEND_TEST_EMAIL_TASK = "message.send_test_email"
MESSAGE_WORKER_QUEUE = "default"


class MessageDeliveryEnqueueError(RuntimeError):
    """一个或多个外部消息投递任务未能成功提交至队列时抛出。"""

    def __init__(self, submitted_channels: tuple[str, ...], failed_channels: tuple[str, ...]) -> None:
        """使用各渠道的提交结果初始化入队异常。

        Args:
            submitted_channels: 已成功提交至队列的渠道 ID 元组。
            failed_channels: 提交队列失败的渠道 ID 元组。
        """
        super().__init__('Message delivery queue unavailable')
        self.submitted_channels = submitted_channels
        self.failed_channels = failed_channels


def _delivery_scope_id(message_id: int | None, delivery_id: str = "") -> str:
    """构建外部渠道投递的持久化幂等作用域标识。

    Args:
        message_id: 可选的站内 ``Message`` 主键 ID。
        delivery_id: 纯外发场景下的稳定投递标识。

    Returns:
        作用域标识字符串；两者皆空时返回空字符串。
    """
    if message_id:
        return f"m:{message_id}"
    clean_delivery = str(delivery_id or "").strip()
    if clean_delivery:
        return f"d:{clean_delivery}"
    return ""


def _claim_user_delivery(channel_id: str, scope_id: str, user_id: int) -> uuid.UUID | None:
    """原子认领单个收件人的投递任务，已完成投递则返回 ``None``。

    Args:
        channel_id: 投递渠道标识。
        scope_id: 持久化投递作用域标识。
        user_id: 目标收件人用户 ID。

    Returns:
        获取成功时返回认领 UUID 令牌；已完成投递时返回 ``None``。

    Raises:
        ValueError: ``scope_id`` 为空时抛出。
        RuntimeError: 其他工作进程当前持有有效认领时抛出。
    """
    from src.apps.message.models import MessageChannelDelivery

    if not scope_id:
        raise ValueError('Missing message delivery identifier')
    delivery, _ = MessageChannelDelivery.objects.get_or_create(
        channel_id=channel_id, scope_id=scope_id, recipient_id=user_id,
    )
    if delivery.delivered_at is not None:
        return None
    token = uuid.uuid4()
    now = timezone.now()
    claimed = MessageChannelDelivery.objects.filter(
        pk=delivery.pk, delivered_at__isnull=True,
    ).filter(
        Q(claim_expires_at__isnull=True) | Q(claim_expires_at__lte=now),
    ).update(claim_token=token, claim_expires_at=now + timedelta(minutes=5))
    if claimed:
        return token
    if MessageChannelDelivery.objects.filter(pk=delivery.pk, delivered_at__isnull=False).exists():
        return None
    raise RuntimeError('Message delivery is already in progress')


def _complete_user_delivery(token: uuid.UUID) -> None:
    """持久化与有效认领令牌对应的投递完成记录。

    Args:
        token: 由 ``_claim_user_delivery`` 获取的认领 UUID。

    Raises:
        RuntimeError: 认领已过期或已被其他执行者替换时抛出。
    """
    from src.apps.message.models import MessageChannelDelivery

    updated = MessageChannelDelivery.objects.filter(claim_token=token).update(
        delivered_at=timezone.now(), claim_token=None, claim_expires_at=None,
    )
    if updated != 1:
        raise RuntimeError('Message delivery claim expired')


def _release_user_delivery(token: uuid.UUID) -> None:
    """释放未成功发送的认领令牌，允许后续任务重试。

    Args:
        token: 待释放的认领 UUID。
    """
    from src.apps.message.models import MessageChannelDelivery

    MessageChannelDelivery.objects.filter(claim_token=token).update(
        claim_token=None, claim_expires_at=None,
    )


def _deliver_email_via_plugin_or_host(
    *,
    message_obj,
    users: list,
    template_key: str,
    variables: dict[str, Any],
    delivery_id: str = "",
) -> None:
    """统一邮件渠道投递：优先已启用且已配置的 ``message-smtp`` 插件，否则使用宿主 SMTP 回退。

    站内消息使用 ``message_id``，纯外发使用稳定 ``delivery_id``，重试时跳过已完成的收件人。

    Args:
        message_obj: 消息模型实例或命名空间对象。
        users: 待投递的收件人用户列表。
        template_key: 可选模板标识覆写。
        variables: 模板渲染变量字典。
        delivery_id: 缺少 ``message_obj.id`` 时的稳定投递标识。

    Raises:
        ValueError: 缺少稳定投递作用域标识时抛出。
        MessageChannelDeliveryError: SMTP 未配置或投递失败时抛出。
    """
    from src.apps.message.channels import (
        EMAIL_CHANNEL_ID,
        MESSAGE_CHANNEL_HOOK,
        MessageChannelDeliveryError,
        build_plugin_delivery_payload,
        get_enabled_smtp_plugin_id,
    )

    message_id = getattr(message_obj, "id", None)
    scope_id = _delivery_scope_id(message_id, delivery_id)
    if not scope_id:
        raise ValueError('Missing message delivery identifier')
    from src.apps.message.models import MessageChannelDelivery

    delivered_ids = set(MessageChannelDelivery.objects.filter(
        scope_id=scope_id, channel_id=EMAIL_CHANNEL_ID, delivered_at__isnull=False,
        recipient_id__in=[user.id for user in users],
    ).values_list('recipient_id', flat=True))
    users = [user for user in users if user.id not in delivered_ids]
    if not users:
        return
    smtp_plugin_id = get_enabled_smtp_plugin_id()
    if smtp_plugin_id:
        from src.apps.plugin.core.registry import PluginRegistry

        errors: list[str] = []
        for user in users:
            payload = build_plugin_delivery_payload(
                message_obj,
                [user],
                channel_id=EMAIL_CHANNEL_ID,
                template_key=template_key,
                variables=variables,
            )
            tpl_ctx = payload.get("template") if isinstance(payload.get("template"), dict) else {}
            if tpl_ctx.get("disabled"):
                return
            token = _claim_user_delivery(EMAIL_CHANNEL_ID, scope_id, user.id)
            if token is None:
                continue
            try:
                result = PluginRegistry().trigger_plugin_hook(
                    "system",
                    smtp_plugin_id,
                    MESSAGE_CHANNEL_HOOK,
                    {**payload, "channel_id": EMAIL_CHANNEL_ID},
                )
            except Exception:
                _release_user_delivery(token)
                raise
            if isinstance(result, dict) and result.get("ok") is False:
                _release_user_delivery(token)
                errors.append(f"uid={user.id}:{result.get('error') or 'SMTP 插件发送失败'}")
            else:
                _complete_user_delivery(token)
        if errors:
            raise MessageChannelDeliveryError(f"email: {'; '.join(errors)}")
        return

    payload = build_plugin_delivery_payload(
        message_obj,
        users,
        channel_id=EMAIL_CHANNEL_ID,
        template_key=template_key,
        variables=variables,
    )
    tpl_ctx = payload.get("template") if isinstance(payload.get("template"), dict) else {}
    if tpl_ctx.get("disabled"):
        return

    # 宿主 SMTP 回退路径：同样使用新模板引擎编译后的主题与 HTML。
    cfg = apps.get_app_config("setting").get_config()
    if not cfg.message.email_host:
        raise MessageChannelDeliveryError("email: 尚未配置 SMTP 邮件服务器")

    recipients_with_email = [u for u in users if str(getattr(u, "email", "") or "").strip()]
    if not recipients_with_email:
        return

    subject = str(tpl_ctx.get("rendered_title") or getattr(message_obj, "title", "") or "系统通知")
    html_body = str(tpl_ctx.get("rendered_html") or "")
    stp = None
    try:
        if cfg.message.email_ssl:
            stp = smtplib.SMTP_SSL(host=cfg.message.email_host, port=cfg.message.email_port, timeout=5)
        else:
            stp = smtplib.SMTP(host=cfg.message.email_host, port=cfg.message.email_port, timeout=5)
        stp.login(cfg.message.email_username, cfg.message.email_password)
        from_addr = cfg.message.email_from_address or cfg.message.email_username
        from_name = cfg.message.email_from_name
        from_header = Header(f"{from_name}<{from_addr}>" if from_name else from_addr)
        for user in recipients_with_email:
            mime = MIMEText(html_body, _subtype="html", _charset="utf-8")
            mime["Subject"] = subject
            mime["From"] = from_header
            mime["To"] = str(user.email).strip()
            token = _claim_user_delivery(EMAIL_CHANNEL_ID, scope_id, user.id)
            if token is None:
                continue
            try:
                refused = stp.send_message(mime)
                if refused:
                    raise MessageChannelDeliveryError('SMTP recipient refused')
            except Exception:
                _release_user_delivery(token)
                raise
            _complete_user_delivery(token)
    finally:
        if stp is not None:
            try:
                stp.quit()
            except Exception:
                pass


@task_handler(MESSAGE_DELIVER_CHANNELS_TASK)
def deliver_external_channels_task(payload: dict[str, Any]) -> dict[str, Any]:
    """Worker 入口：投递单个或指定外部渠道；失败直接抛出异常进入重试/死信。

    Args:
        payload: 入队的任务载荷字典。

    Returns:
        描述已投递或跳过渠道的结果字典。
    """
    from src.apps.message.channels import (
        EMAIL_CHANNEL_ID,
        SITE_CHANNEL_ID,
        deliver_plugin_message_channels,
        get_available_message_channel_ids,
    )
    from src.apps.message.models import Message
    from src.apps.user_manager.models import User

    requested = [
        str(cid).strip()
        for cid in (payload.get("channel_ids") or ())
        if str(cid).strip() and str(cid).strip() != SITE_CHANNEL_ID
    ]
    # 渠道在入队后可能已失去可用性（如 SMTP 未配置）：未注册/未配置的渠道按跳过收敛，
    # 避免重放的历史任务因「尚未配置 SMTP」反复失败积压死信。
    available = get_available_message_channel_ids(deliverable_only=True)
    skipped_unconfigured = [cid for cid in requested if cid not in available]
    channel_ids = [cid for cid in requested if cid in available]
    if not channel_ids:
        return {"ok": True, "skipped": True, "skipped_unconfigured": skipped_unconfigured}

    user_ids = [int(uid) for uid in (payload.get("recipient_ids") or ()) if uid]
    users = list(User.objects.filter(id__in=user_ids, disable=False).order_by("id"))
    if not users:
        return {"ok": True, "skipped": True}

    message_id = payload.get("message_id")
    message_obj = Message.objects.filter(id=message_id).first() if message_id else None
    if message_obj is None:
        message_obj = SimpleNamespace(
            id=message_id,
            title=str(payload.get("title") or ""),
            content=str(payload.get("content") or ""),
            category=str(payload.get("category") or "system"),
            level=str(payload.get("level") or "info"),
            source=str(payload.get("source") or ""),
            link_url=str(payload.get("link_url") or ""),
            link_label=str(payload.get("link_label") or ""),
            template_key=str(payload.get("template_key") or ""),
        )

    variables = payload.get("variables") if isinstance(payload.get("variables"), dict) else {}
    template_key = str(payload.get("template_key") or getattr(message_obj, "template_key", "") or "")
    delivery_id = str(payload.get("delivery_id") or "").strip()

    for channel_id in channel_ids:
        if channel_id == EMAIL_CHANNEL_ID:
            _deliver_email_via_plugin_or_host(
                message_obj=message_obj,
                users=users,
                template_key=template_key,
                variables=variables,
                delivery_id=delivery_id,
            )
        else:
            deliver_plugin_message_channels(
                [channel_id],
                message_obj,
                users,
                template_key=template_key,
                variables=variables,
            )
    return {"ok": True, "channels": channel_ids, "recipients": len(users)}


@task_handler(MESSAGE_SEND_TEST_EMAIL_TASK)
def send_test_email_task(payload: dict[str, Any]) -> dict[str, Any]:
    """Worker 入口：异步发送邮件模板测试邮件，避免 HTTP 请求线程阻塞在 SMTP 网络 IO。

    Args:
        payload: 包含收件邮箱、主题、HTML 正文与格式的任务载荷字典。

    Returns:
        包含 ``ok`` 与 ``recipient`` 的结果字典。

    Raises:
        ValueError: ``recipient_email`` 缺失或无效时抛出。
        RuntimeError: SMTP 未配置或插件发送失败时抛出。
    """
    from src.apps.message.channels import EMAIL_CHANNEL_ID, MESSAGE_CHANNEL_HOOK, get_enabled_smtp_plugin_id

    clean_email = str(payload.get("recipient_email") or "").strip()
    subject = str(payload.get("subject") or "邮件模板测试")
    html_body = str(payload.get("html") or "")
    level = str(payload.get("level") or "info")
    format_type = str(payload.get("format") or "visual")
    if not clean_email or "@" not in clean_email:
        raise ValueError("测试收件邮箱无效")

    smtp_plugin_id = get_enabled_smtp_plugin_id()
    if smtp_plugin_id:
        from src.apps.plugin.core.registry import PluginRegistry

        result = PluginRegistry().trigger_plugin_hook(
            "system",
            smtp_plugin_id,
            MESSAGE_CHANNEL_HOOK,
            {
                "action": "send",
                "channel_id": EMAIL_CHANNEL_ID,
                "message": {"title": subject, "content": "", "level": level},
                "template": {
                    "format": format_type,
                    "rendered_title": subject,
                    "rendered_content": "",
                    "rendered_html": html_body,
                },
                "site": {"name": "Tenon", "url": ""},
                "recipients": [{"id": 0, "username": "test", "real_name": "测试用户", "email": clean_email, "phone": "", "display_name": "测试用户"}],
            },
        )
        if isinstance(result, dict) and result.get("ok") is False:
            raise RuntimeError(str(result.get("error") or "SMTP 发送失败"))
        return {"ok": True, "recipient": clean_email}

    cfg = apps.get_app_config("setting").get_config()
    if not cfg.message.email_host:
        raise RuntimeError("尚未配置 SMTP 邮件服务器")
    stp = None
    try:
        if cfg.message.email_ssl:
            stp = smtplib.SMTP_SSL(host=cfg.message.email_host, port=cfg.message.email_port, timeout=5)
        else:
            stp = smtplib.SMTP(host=cfg.message.email_host, port=cfg.message.email_port, timeout=5)
        stp.login(cfg.message.email_username, cfg.message.email_password)
        mime = MIMEText(html_body, _subtype="html", _charset="utf-8")
        mime["Subject"] = subject
        from_addr = cfg.message.email_from_address or cfg.message.email_username
        from_name = cfg.message.email_from_name
        mime["From"] = Header(f"{from_name}<{from_addr}>" if from_name else from_addr)
        mime["To"] = clean_email
        stp.send_message(mime)
    finally:
        if stp is not None:
            try:
                stp.quit()
            except Exception:
                pass
    return {"ok": True, "recipient": clean_email}


def enqueue_external_channel_delivery(
    *,
    channel_ids: Iterable[str],
    recipient_ids: Iterable[int],
    message_id: int | None = None,
    title: str = "",
    content: str = "",
    category: str = "system",
    level: str = "info",
    source: str = "",
    link_url: str = "",
    link_label: str = "",
    template_key: str = "",
    variables: dict[str, Any] | None = None,
) -> list[str]:
    """按渠道拆分为独立 Worker 任务入队，返回 task_id 列表。

    入队失败时记录明确告警；纯外发（无站内信作为事实来源）失败时抛出异常。

    Args:
        channel_ids: 目标外部渠道 ID 可迭代集合。
        recipient_ids: 收件人用户 ID 可迭代集合。
        message_id: 可选站内 ``Message`` 主键 ID。
        title: 消息标题。
        content: 消息正文。
        category: 消息分类标识。
        level: 消息级别。
        source: 来源模块标识。
        link_url: 可选站内相对跳转地址。
        link_label: 可选跳转按钮文案。
        template_key: 可选模板标识覆写。
        variables: 可选模板渲染变量字典。

    Returns:
        已入队的 Worker 任务 ID 列表。

    Raises:
        MessageDeliveryEnqueueError: ``message_id`` 为 ``None`` 且存在渠道入队失败时抛出。
    """
    normalized_channels = list(dict.fromkeys(
        str(cid).strip() for cid in (channel_ids or ()) if str(cid).strip() and str(cid).strip() != "site"
    ))
    normalized_users = [int(uid) for uid in (recipient_ids or ()) if uid]
    if not normalized_channels or not normalized_users:
        return []

    task_ids: list[str] = []
    submitted_channels: list[str] = []
    failed_channels: list[str] = []
    enqueue_error: Exception | None = None
    for channel_id in normalized_channels:
        task_payload = {
            "delivery_id": uuid.uuid4().hex,
            "channel_ids": [channel_id],
            "recipient_ids": normalized_users,
            "message_id": message_id,
            "title": title,
            "content": content,
            "category": category,
            "level": level,
            "source": source,
            "link_url": link_url,
            "link_label": link_label,
            "template_key": template_key,
            "variables": dict(variables or {}),
        }
        try:
            task_id = TaskQueue.enqueue(
                MESSAGE_WORKER_QUEUE,
                MESSAGE_DELIVER_CHANNELS_TASK,
                task_payload,
            )
            task_ids.append(task_id)
            submitted_channels.append(channel_id)
        except Exception as exc:
            failed_channels.append(channel_id)
            enqueue_error = exc
            Log.error(f"[MessageDelivery] 渠道 {channel_id} 入队失败: {exc}")
            try:
                from src.apps.core.audit.publisher import default_audit_publisher

                default_audit_publisher.write_system_log(
                    level=3,
                    module="message",
                    content=f"外部消息渠道 {channel_id} 入队失败(message_id={message_id}, recipients={len(normalized_users)}): {exc}",
                )
            except Exception:
                pass
    if failed_channels and message_id is None:
        raise MessageDeliveryEnqueueError(tuple(submitted_channels), tuple(failed_channels)) from enqueue_error
    return task_ids


def enqueue_test_email_delivery(
    *,
    recipient_email: str,
    subject: str,
    html: str,
    level: str = "info",
    format_type: str = "visual",
) -> str:
    """将测试邮件任务入队至默认 Worker 队列。

    Args:
        recipient_email: 目标收件邮箱地址。
        subject: 编译后的邮件主题。
        html: 编译后的 HTML 正文。
        level: 通知消息级别。
        format_type: 模板格式（``visual`` 或 ``html``）。

    Returns:
        已入队的 Worker 任务 ID。
    """
    return TaskQueue.enqueue(
        MESSAGE_WORKER_QUEUE,
        MESSAGE_SEND_TEST_EMAIL_TASK,
        {
            "recipient_email": recipient_email,
            "subject": subject,
            "html": html,
            "level": level,
            "format": format_type,
        },
    )


def register_message_worker_tasks() -> None:
    """通过导入本模块确保消息 Worker 任务处理器完成注册。"""
    # 导入本模块即通过 @task_handler 完成了向 TaskQueue._handlers 的注册。
    return None


__all__ = [
    "MESSAGE_DELIVER_CHANNELS_TASK",
    "MESSAGE_SEND_TEST_EMAIL_TASK",
    "deliver_external_channels_task",
    "enqueue_external_channel_delivery",
    "enqueue_test_email_delivery",
    "register_message_worker_tasks",
    "send_test_email_task",
]


BROWSER_PUSH_WORKER_QUEUE = "message-browser-push"
BROWSER_PUSH_FANOUT_TASK = "message.browser_push_fanout"
BROWSER_PUSH_DELIVER_TASK = "message.browser_push_deliver"


def _browser_push_int_payload(payload: dict, keys: set[str]) -> dict[str, int]:
    """校验浏览器推送任务载荷仅包含指定的正整数键。

    Args:
        payload: 原始任务载荷字典。
        keys: 必须精确匹配的键名集合。

    Returns:
        校验通过的 ``payload`` 浅拷贝字典。

    Raises:
        ValueError: 载荷结构或值类型非法时抛出。
    """
    if not isinstance(payload, dict) or set(payload) != keys:
        raise ValueError("Invalid browser push payload")
    if any(type(v) is not int or v <= 0 for v in payload.values()):
        raise ValueError("Invalid browser push payload")
    return dict(payload)


def enqueue_browser_push(message_id: int) -> None:
    """事务提交后按消息扇出浏览器推送；无订阅时不向队列增加任务。

    Args:
        message_id: 新建站内 ``Message`` 的主键 ID。
    """
    from src.apps.message.models import BrowserPushSubscription, UserMessage
    recipients = UserMessage.objects.filter(message_id=message_id).values("user_id")
    if not BrowserPushSubscription.objects.filter(user_id__in=recipients).exists():
        return
    try:
        TaskQueue.enqueue(BROWSER_PUSH_WORKER_QUEUE, BROWSER_PUSH_FANOUT_TASK, {"message_id": int(message_id)})
    except Exception:
        # 站内信是事实来源；消息推送队列异常不影响站内信和既有通道。
        Log.warning("[BrowserPush] 推送入队失败")


@task_handler(BROWSER_PUSH_FANOUT_TASK)
def browser_push_fanout_task(payload: dict) -> dict:
    """将单条消息通知扇出为逐订阅的浏览器推送投递任务。

    Args:
        payload: 包含 ``message_id`` 的任务载荷字典。

    Returns:
        包含入队投递任务数量的字典。
    """
    from src.apps.message.services.browser_push import subscribed_ids
    parsed = _browser_push_int_payload(payload, {"message_id"})
    count = 0
    for subscription_id in subscribed_ids(parsed["message_id"]):
        TaskQueue.enqueue(BROWSER_PUSH_WORKER_QUEUE, BROWSER_PUSH_DELIVER_TASK,
                          {"message_id": parsed["message_id"], "subscription_id": subscription_id})
        count += 1
    return {"queued": count}


@task_handler(BROWSER_PUSH_DELIVER_TASK)
def browser_push_deliver_task(payload: dict) -> dict:
    """向单个浏览器订阅投递端到端加密的 Web Push 通知。

    Args:
        payload: 包含 ``message_id`` 与 ``subscription_id`` 的任务载荷字典。

    Returns:
        表示 ``skipped``、``expired``、``sent`` 或 ``rejected`` 状态的结果字典。

    Raises:
        RuntimeError: 推送服务暂时不可用或发生未预期投递错误时抛出。
    """
    from src.apps.message.models import BrowserPushSubscription, UserMessage
    from src.apps.message.services import browser_push
    parsed = _browser_push_int_payload(payload, {"message_id", "subscription_id"})
    message_id, subscription_id = parsed["message_id"], parsed["subscription_id"]
    subscription = BrowserPushSubscription.objects.filter(
        pk=subscription_id, user__disable=False, application_key=browser_push.public_key(),
    ).first()
    if subscription is None:
        return {"skipped": True}
    receipt = UserMessage.objects.filter(
        user_id=subscription.user_id, message_id=message_id, read=False,
        message__create_time__gte=max(timezone.now() - timedelta(minutes=10), subscription.created_at),
    ).first()
    if receipt is None:
        return {"skipped": True}
    token = _claim_user_delivery("browser_push", f"m:{message_id}:push:{subscription_id}", subscription.user_id)
    if token is None:
        return {"skipped": True}
    try:
        # 认领后再核对绑定和未读状态，避免队列中的旧任务在用户取消后继续发送。
        subscription = BrowserPushSubscription.objects.filter(
            pk=subscription_id, user_id=receipt.user_id, user__disable=False,
            application_key=browser_push.public_key(),
        ).first()
        if subscription is None or not UserMessage.objects.filter(pk=receipt.pk, read=False).exists():
            _complete_user_delivery(token)
            return {"skipped": True}
        status = browser_push.push_to_subscription(subscription, message_id)
        if status in (404, 410):
            BrowserPushSubscription.objects.filter(
                pk=subscription_id, user_id=subscription.user_id,
                endpoint_hash=subscription.endpoint_hash, credentials_ciphertext=subscription.credentials_ciphertext,
            ).delete()
            _complete_user_delivery(token)
            return {"expired": True}
        if 200 <= status < 300:
            _complete_user_delivery(token)
            return {"sent": True}
        if status in (400, 401, 403, 413):
            # 不泄露服务返回内容、订阅地址、授权头或密钥。
            _complete_user_delivery(token)
            Log.warning(f"[BrowserPush] 服务拒绝投递（HTTP {status}）")
            return {"rejected": True}
        raise RuntimeError("Browser push service unavailable")
    except Exception:
        _release_user_delivery(token)
        raise RuntimeError("Browser push delivery failed") from None
