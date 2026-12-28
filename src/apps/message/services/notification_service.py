"""站内信与多渠道通知核心服务层。"""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from django.db import transaction
from django.db.models import Case, Count, IntegerField, Q, Sum, When
from django.utils import timezone

from src.apps.core.audit.actions import write_registered_audit
from src.apps.core.contracts.notifications import (
    NotificationDeliveryResult,
    NotificationRequest,
)
from src.apps.message.channels import (
    EMAIL_CHANNEL_ID,
    SITE_CHANNEL_ID,
    get_message_channel_options,
    is_phone_binding_enabled,
    render_channel_template_context,
    selected_message_channel_ids,
)
from src.apps.message.email_builder import (
    GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY,
    compile_visual_email_html,
    default_email_design_schema,
    normalize_email_design_schema,
    render_custom_email_html,
    sanitize_email_html,
)
from src.apps.message.event_stream import schedule_message_notify_event
from src.apps.message.models import (
    Message,
    MessageBody,
    MessageChannelTemplate,
    MessageLevel,
    MessageTemplateConfig,
    UserMessage,
)
from src.apps.message.notice_presentation import decorate_plugin_notice
from src.apps.message.registry import (
    MessageCategoryRegistry,
    MessageTemplateRegistry,
)
from src.apps.message.tasks import enqueue_external_channel_delivery
from src.apps.message.template_engine import render_param_mapping, render_safe_template
from src.apps.message.utils.message_util import send_ws
from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
from src.apps.user_manager.models import User

# 站内跳转只允许单个前导斜杠路径：禁止 //host、协议相对、百分号编码与 .. 段。
_SITE_PATH_RE = re.compile(r"^/(?!/)[A-Za-z0-9\-._~!$&'()*+,;=:@/?]*$")
_VALID_LEVELS = {choice[0] for choice in MessageLevel.choices}
_MAX_BATCH_IDS = 200
_TEMPLATE_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")


def _safe_link_url(value: object) -> str:
    """规范化站内跳转地址，非站内路径一律丢弃为空。

    Args:
        value: 候选相对路径值。

    Returns:
        校验通过的站内相对路径字符串；非法时返回空字符串。
    """
    normalized = str(value or '').strip()
    if not normalized or len(normalized) > 500:
        return ''
    if not _SITE_PATH_RE.fullmatch(normalized):
        return ''
    if any(segment in {'.', '..'} for segment in normalized.split('/')):
        return ''
    return normalized


def _safe_level(value: object) -> str:
    """将消息级别规范化为合法的 ``MessageLevel`` 取值。

    Args:
        value: 候选消息级别。

    Returns:
        合法的消息级别字符串，默认 ``MessageLevel.INFO``。
    """
    candidate = str(value or MessageLevel.INFO).strip().lower()
    return candidate if candidate in _VALID_LEVELS else MessageLevel.INFO


def _user_queryset(user_id: int):
    """构建按 ID 查询单个启用状态用户的查询集。

    Args:
        user_id: 用户主键 ID。

    Returns:
        匹配该启用用户的 Django ``QuerySet``。
    """
    return User.objects.filter(id=user_id, disable=False)


def _user_queryset_bulk(user_ids):
    """构建按 ID 集合批量查询启用状态用户的查询集。

    Args:
        user_ids: 用户主键 ID 可迭代集合。

    Returns:
        匹配启用用户的 Django ``QuerySet``。
    """
    return User.objects.filter(id__in=list(user_ids or ()), disable=False)


def _sender_display_name(sender: User | None) -> str:
    """返回消息发送人的展示名称。

    Args:
        sender: 可选的发送人 ``User`` 实例。

    Returns:
        发送人的真实姓名、用户名或空字符串。
    """
    if sender is None:
        return ""
    return str(sender.realName or sender.userName or "").strip()


def _serialize_user_message(user_message: UserMessage) -> dict[str, Any]:
    """序列化单条站内信（保留向后兼容字段并扩展元数据字段）。

    Args:
        user_message: 已预加载 ``message`` 与 ``message.sender`` 的 ``UserMessage`` 实例。

    Returns:
        供 API 响应使用的序列化消息字典。
    """
    message = user_message.message
    return {
        "id": message.id,
        "title": message.title or "",
        "content": message.content or "",
        "category": message.category or "system",
        "level": message.level or MessageLevel.INFO,
        "source": message.source or "",
        "templateKey": message.template_key or "",
        "senderName": _sender_display_name(message.sender),
        "linkUrl": message.link_url or "",
        "linkLabel": message.link_label or "",
        "correlationKey": message.correlation_key or "",
        "createTime": message.create_time.isoformat() if message.create_time else "",
        "read": bool(user_message.read),
        "readAt": user_message.read_at.isoformat() if user_message.read_at else None,
        "starred": bool(user_message.starred),
        "resolutionState": user_message.resolution_state,
        "resolvedAt": user_message.resolved_at.isoformat() if user_message.resolved_at else None,
        "resolvedBy": user_message.resolved_by_id,
    }


class NotificationService:
    """站内信与多渠道通知核心服务。"""

    @staticmethod
    def send_notification_request(request: NotificationRequest) -> NotificationDeliveryResult:
        """宿主模块统一发送入口：支持模板渲染、站内信落库与异步外部渠道投递。

        Args:
            request: 描述消息内容、收件人与投递选项的 ``NotificationRequest``。

        Returns:
            包含已投递与跳过计数的 ``NotificationDeliveryResult``。
        """
        title = str(request.title or "").strip()
        content = str(request.content or "")
        category = str(request.category or "system").strip() or "system"
        level = _safe_level(request.level)
        link_label = str(request.link_label or "").strip()
        template_key = str(request.template_key or "").strip()
        variables = dict(request.variables or {})
        resolved_channels = list(request.channels) if request.channels is not None else None

        if template_key:
            resolved_tpl = MessageTemplateRegistry.get_template(template_key)
            if resolved_tpl is not None:
                if not resolved_tpl.enabled:
                    return NotificationDeliveryResult(delivered_count=0, skipped_count=len(request.recipient_user_ids))
                # 模板模式：已启用模板始终优先渲染标题/正文，保证管理员模板覆写生效。
                rendered_title = render_safe_template(resolved_tpl.title_template, variables)
                rendered_content = render_safe_template(resolved_tpl.content_template, variables)
                if rendered_title.strip():
                    title = rendered_title
                if rendered_content:
                    content = rendered_content
                if not link_label and resolved_tpl.link_label_template:
                    link_label = render_safe_template(resolved_tpl.link_label_template, variables)
                if resolved_tpl.category:
                    category = resolved_tpl.category
                if resolved_tpl.level:
                    level = _safe_level(resolved_tpl.level)
                if resolved_channels is None and resolved_tpl.channels:
                    resolved_channels = list(resolved_tpl.channels)

        delivered = NotificationService.send_messages_bulk(
            title=title,
            content=content,
            recipient_ids=request.recipient_user_ids,
            category=category,
            level=level,
            source=request.source,
            sender_id=request.sender_id,
            template_key=template_key,
            variables=variables,
            link_url=request.link_url,
            link_label=link_label,
            channels=resolved_channels,
            dispatch_external_channels=request.dispatch_external_channels,
            correlation_key=request.correlation_key,
        )
        total_requested = len({int(uid) for uid in request.recipient_user_ids if uid})
        return NotificationDeliveryResult(
            delivered_count=delivered,
            skipped_count=max(0, total_requested - delivered),
        )

    @staticmethod
    def send_messages_bulk(
        *,
        title: str,
        content: str,
        recipient_ids,
        link_url: str = "",
        link_label: str = "",
        category: str = "system",
        level: str = MessageLevel.INFO,
        source: str = "",
        sender_id: int | None = None,
        template_key: str = "",
        variables: Mapping[str, Any] | None = None,
        channels: Iterable[str] | None = None,
        dispatch_external_channels: bool = False,
        correlation_key: str = "",
    ) -> int:
        """向多个用户发送同一条站内信，事务提交后批量推送 SSE 并按需异步分发外部渠道。

        Args:
            title: 通知标题。
            content: 通知正文。
            recipient_ids: 目标用户 ID 可迭代集合。
            link_url: 可选站内相对跳转地址。
            link_label: 可选跳转按钮文案。
            category: 消息分类标识。
            level: 消息级别。
            source: 消息来源模块或插件标识。
            sender_id: 可选发送人用户 ID。
            template_key: 可选模板标识。
            variables: 可选模板渲染变量字典。
            channels: 可选显式指定渠道 ID 集合。
            dispatch_external_channels: 是否异步分发至非站内信外部渠道。
            correlation_key: 可选业务关联键，用于归组同类待办通知。

        Returns:
            实际覆盖的启用收件人用户数量。
        """
        normalized_ids: set[int] = set()
        for recipient_id in recipient_ids or ():
            try:
                normalized_ids.add(int(recipient_id))
            except (TypeError, ValueError):
                continue
        normalized_ids.discard(0)
        if not normalized_ids:
            return 0

        users = list(
            User.objects.filter(id__in=normalized_ids, disable=False)
            .only("id")
            .order_by("id")
        )
        if not users:
            return 0

        safe_title = str(title or '').strip()[:100] or '系统通知'
        safe_content = str(content or '')
        safe_link_url = _safe_link_url(link_url)
        safe_link_label = str(link_label or '').strip()[:100]
        if not safe_link_url:
            safe_link_label = ''
        safe_category = str(category or 'system').strip()[:64] or 'system'
        safe_level = _safe_level(level)
        safe_source = str(source or '').strip()[:64]
        safe_template_key = str(template_key or '').strip()[:64]
        safe_correlation_key = str(correlation_key or '').strip()[:128]
        user_ids = [user.id for user in users]

        target_channels: list[str]
        if channels is not None:
            target_channels = [str(c).strip() for c in channels if str(c).strip()]
        elif dispatch_external_channels:
            target_channels = selected_message_channel_ids(deliverable_only=True)
        else:
            target_channels = [SITE_CHANNEL_ID]

        create_site = (SITE_CHANNEL_ID in target_channels) or (not dispatch_external_channels and channels is None)
        external_channels = [cid for cid in target_channels if cid != SITE_CHANNEL_ID] if dispatch_external_channels else []

        message_id: int | None = None
        with transaction.atomic():
            if create_site:
                message = Message.objects.create(
                    title=safe_title,
                    content=safe_content,
                    category=safe_category,
                    level=safe_level,
                    source=safe_source,
                    template_key=safe_template_key,
                    sender_id=sender_id,
                    link_url=safe_link_url,
                    link_label=safe_link_label,
                    correlation_key=safe_correlation_key,
                )
                message_id = message.id
                UserMessage.objects.bulk_create(
                    [
                        UserMessage(user_id=user_id, message=message, read=False)
                        for user_id in user_ids
                    ],
                    ignore_conflicts=True,
                )
                transaction.on_commit(
                    lambda uids=user_ids: send_ws(_user_queryset_bulk(uids)),
                    robust=True,
                )
                from src.apps.message.tasks import enqueue_browser_push
                transaction.on_commit(lambda mid=message_id: enqueue_browser_push(mid), robust=True)
            if external_channels:
                vars_copy = dict(variables or {})
                transaction.on_commit(
                    lambda: enqueue_external_channel_delivery(
                        channel_ids=external_channels,
                        recipient_ids=user_ids,
                        message_id=message_id,
                        title=safe_title,
                        content=safe_content,
                        category=safe_category,
                        level=safe_level,
                        source=safe_source,
                        link_url=safe_link_url,
                        link_label=safe_link_label,
                        template_key=safe_template_key,
                        variables=vars_copy,
                    ),
                    robust=message_id is not None,
                )
        return len(user_ids)

    @staticmethod
    def resolve_by_correlation(
        correlation_key: str,
        *,
        except_user_ids: Iterable[int] = (),
        resolved_by_id: int | None = None,
    ) -> int:
        """把同一关联键下其他收件人的待办消息标记为已处理。

        通过 ``UserMessage`` 保留逐收件人状态：处理人自己的消息不置灰，
        其他候选人看到「已由 XXX 处理」。

        Args:
            correlation_key: 归组相关通知的关联键。
            except_user_ids: 保持原状态不标记已处理的用户 ID 集合。
            resolved_by_id: 可选的处理人用户 ID。

        Returns:
            被更新的 ``UserMessage`` 记录数量。
        """
        key = str(correlation_key or "").strip()[:128]
        if not key:
            return 0
        excluded = {int(uid) for uid in except_user_ids if int(uid) > 0}
        queryset = UserMessage.objects.filter(
            message__correlation_key=key,
            resolution_state="open",
        )
        if excluded:
            queryset = queryset.exclude(user_id__in=excluded)
        user_ids = list(
            dict.fromkeys(queryset.values_list("user_id", flat=True))
        )
        now = timezone.now()
        updated = queryset.update(
            resolution_state="resolved",
            resolved_at=now,
            resolved_by_id=resolved_by_id,
        )
        if updated and user_ids:
            unread_map = {
                row["user_id"]: int(row["cnt"] or 0)
                for row in UserMessage.objects.filter(
                    user_id__in=user_ids,
                    read=False,
                )
                .values("user_id")
                .annotate(cnt=Count("id"))
            }
            transaction.on_commit(
                lambda: [
                    schedule_message_notify_event(
                        uid,
                        "resolved",
                        unread_map.get(uid, 0),
                    )
                    for uid in user_ids
                ],
                robust=True,
            )
        return int(updated)

    @staticmethod
    def send_message(
        *,
        title: str,
        content: str,
        recipient_id: int,
        link_url: str = "",
        link_label: str = "",
        category: str = "system",
        level: str = MessageLevel.INFO,
        source: str = "",
        sender_id: int | None = None,
    ) -> bool:
        """发送单个用户站内信并在事务提交后推送未读数。

        Args:
            title: 通知标题。
            content: 通知正文。
            recipient_id: 目标用户 ID。
            link_url: 可选站内相对跳转地址。
            link_label: 可选跳转按钮文案。
            category: 消息分类标识。
            level: 消息级别。
            source: 消息来源模块或插件标识。
            sender_id: 可选发送人用户 ID。

        Returns:
            成功投递返回 ``True``，否则返回 ``False``。
        """
        if not recipient_id:
            return False
        delivered = NotificationService.send_messages_bulk(
            title=title,
            content=content,
            recipient_ids=[int(recipient_id)],
            link_url=link_url,
            link_label=link_label,
            category=category,
            level=level,
            source=source,
            sender_id=sender_id,
        )
        return delivered > 0

    @staticmethod
    def send_email(*, title: str, content: str, recipient_id: int):
        """向单个启用用户发送邮件通知。

        Args:
            title: 邮件主题标题。
            content: 邮件正文内容。
            recipient_id: 目标用户 ID。

        Returns:
            发送成功返回 ``True``，否则返回 ``False``。
        """
        if not recipient_id:
            return False
        user = User.objects.filter(id=int(recipient_id), disable=False).first()
        if user is None:
            return False
        if not (user.email or "").strip():
            return False

        from src.apps.message.api.message import send_email as send_email_message

        message = MessageBody(
            title=str(title or '').strip()[:100] or '系统通知',
            content=str(content or ''),
            recipient=user,
            email_sms_only=True,
        )
        return bool(send_email_message(message))

    @staticmethod
    def get_message_list(
        *,
        user_id: int,
        method: str = 'all',
        page: int = 1,
        page_size: int = 20,
        keyword: str = '',
        category: str = '',
        level: str = '',
    ) -> dict[str, Any]:
        """获取用户消息列表（单次聚合统计 + 多维筛选 + 分页）。

        Args:
            user_id: 目标用户 ID。
            method: 筛选模式（``all``、``unread``、``read`` 或 ``starred``）。
            page: 从 1 开始的页码。
            page_size: 每页最大条数。
            keyword: 不区分大小写的标题/正文搜索词。
            category: 可选消息分类过滤。
            level: 可选消息级别过滤。

        Returns:
            包含分页列表与各维度统计数的响应字典。
        """
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 20), 1)
        base = UserMessage.objects.filter(user_id=user_id).select_related("message", "message__sender")

        counts = base.aggregate(
            _unread=Sum(Case(When(read=False, then=1), default=0, output_field=IntegerField())),
            _read=Sum(Case(When(read=True, then=1), default=0, output_field=IntegerField())),
            _starred=Sum(Case(When(starred=True, then=1), default=0, output_field=IntegerField())),
        )
        unread = int(counts["_unread"] or 0)
        read = int(counts["_read"] or 0)
        starred = int(counts["_starred"] or 0)
        total_all = unread + read

        category_unread = {
            row["message__category"]: int(row["cnt"] or 0)
            for row in UserMessage.objects.filter(user_id=user_id, read=False)
            .values("message__category")
            .annotate(cnt=Count("id"))
        }

        qs = base
        if method == "unread":
            qs = qs.filter(read=False)
        elif method == "read":
            qs = qs.filter(read=True)
        elif method == "starred":
            qs = qs.filter(starred=True)

        clean_category = str(category or "").strip()
        if clean_category:
            qs = qs.filter(message__category=clean_category)

        clean_level = str(level or "").strip().lower()
        if clean_level in _VALID_LEVELS:
            qs = qs.filter(message__level=clean_level)

        clean_keyword = str(keyword or "").strip()
        if clean_keyword:
            qs = qs.filter(
                Q(message__title__icontains=clean_keyword)
                | Q(message__content__icontains=clean_keyword)
            )

        filtered_total = qs.count()
        max_page = max(1, -(-filtered_total // page_size))
        start = (page - 1) * page_size
        items = [
            _serialize_user_message(item)
            for item in qs.order_by("-message__create_time", "-id")[start:start + page_size]
        ]
        return {
            "list": items,
            "maxPage": max_page,
            "totalCount": filtered_total,
            "unread": unread,
            "read": read,
            "starred": starred,
            "total": total_all,
            "categoryUnread": category_unread,
        }

    @staticmethod
    @transaction.atomic
    def get_message_by_id(*, user_id: int, message_id: int) -> dict | None:
        """根据 ID 获取消息详情并自动标记已读。

        Args:
            user_id: 所属用户 ID。
            message_id: 目标消息 ID。

        Returns:
            序列化并经插件规则装饰后的消息字典，不存在时返回 ``None``。
        """
        user_message = (
            UserMessage.objects.select_related("message", "message__sender")
            .filter(user_id=user_id, message_id=message_id)
            .first()
        )
        if user_message is None:
            return None
        if not user_message.read:
            user_message.read = True
            user_message.read_at = timezone.now()
            user_message.save(update_fields=["read", "read_at"])
            transaction.on_commit(
                lambda: send_ws(_user_queryset(user_id), type='unread')
            )
        return decorate_plugin_notice(_serialize_user_message(user_message))

    @staticmethod
    @transaction.atomic
    def update_message_state(
        *,
        user_id: int,
        message_id: int,
        read: bool | None = None,
        starred: bool | None = None,
    ) -> dict | None:
        """单条切换已读/未读或星标状态。

        仅锁 ``UserMessage`` 行，避免 PostgreSQL 外连接 ``FOR UPDATE`` 报错。

        Args:
            user_id: 所属用户 ID。
            message_id: 目标消息 ID。
            read: 可选的新已读状态。
            starred: 可选的新星标状态。

        Returns:
            更新后的序列化消息字典，不存在时返回 ``None``。
        """
        user_message = (
            UserMessage.objects.select_for_update()
            .filter(user_id=user_id, message_id=message_id)
            .first()
        )
        if user_message is None:
            return None
        update_fields: list[str] = []
        read_changed = False
        if read is not None and bool(read) != user_message.read:
            user_message.read = bool(read)
            user_message.read_at = timezone.now() if user_message.read else None
            update_fields.extend(["read", "read_at"])
            read_changed = True
        if starred is not None and bool(starred) != user_message.starred:
            user_message.starred = bool(starred)
            update_fields.append("starred")
        if update_fields:
            user_message.save(update_fields=update_fields)
            if read_changed:
                transaction.on_commit(
                    lambda: send_ws(_user_queryset(user_id), type='unread')
                )
        loaded = (
            UserMessage.objects.select_related("message", "message__sender")
            .get(pk=user_message.pk)
        )
        return decorate_plugin_notice(_serialize_user_message(loaded))

    @staticmethod
    @transaction.atomic
    def batch_operate(*, user_id: int, message_ids: Iterable[int], action: str) -> int:
        """批量操作当前用户的站内信。

        支持的操作：``mark_read``、``mark_unread``、``star``、``unstar``、``delete``。

        Args:
            user_id: 所属用户 ID。
            message_ids: 目标消息 ID 可迭代集合（上限 ``_MAX_BATCH_IDS``）。
            action: 批量操作名称。

        Returns:
            受影响的 ``UserMessage`` 记录数量。

        Raises:
            ValueError: ``action`` 不受支持时抛出。
        """
        clean_ids = list(dict.fromkeys(int(mid) for mid in (message_ids or ()) if int(mid) > 0))[:_MAX_BATCH_IDS]
        if not clean_ids:
            return 0
        qs = UserMessage.objects.filter(user_id=user_id, message_id__in=clean_ids)
        now = timezone.now()
        affected = 0
        push_unread = False
        if action == "mark_read":
            affected = qs.filter(read=False).update(read=True, read_at=now)
            push_unread = affected > 0
        elif action == "mark_unread":
            affected = qs.filter(read=True).update(read=False, read_at=None)
            push_unread = affected > 0
        elif action == "star":
            affected = qs.filter(starred=False).update(starred=True)
        elif action == "unstar":
            affected = qs.filter(starred=True).update(starred=False)
        elif action == "delete":
            had_unread = qs.filter(read=False).exists()
            affected, _ = qs.delete()
            push_unread = had_unread and affected > 0
            if affected:
                transaction.on_commit(lambda: write_registered_audit(
                    action_id="message.delete",
                    actor=user_id,
                    payload={"count": affected, "batch": True},
                ))
        else:
            raise ValueError(f"不支持的批量操作: {action}")

        if push_unread:
            transaction.on_commit(
                lambda: send_ws(_user_queryset(user_id), type='unread')
            )
        return affected

    @staticmethod
    def get_unread_count(*, user_id: int) -> int:
        """获取用户未读消息数量。

        Args:
            user_id: 目标用户 ID。

        Returns:
            未读 ``UserMessage`` 记录数量。
        """
        return UserMessage.objects.filter(user_id=user_id, read=False).count()

    @staticmethod
    @transaction.atomic
    def delete_all_read(*, user_id: int) -> int:
        """删除指定用户的全部已读消息。

        Args:
            user_id: 目标用户 ID。

        Returns:
            已删除的 ``UserMessage`` 记录数量。
        """
        count, _ = UserMessage.objects.filter(user_id=user_id, read=True).delete()
        if count:
            transaction.on_commit(lambda: write_registered_audit(
                action_id="message.delete_read",
                actor=user_id,
                payload={"count": count},
            ))
        return count

    @staticmethod
    @transaction.atomic
    def read_all(*, user_id: int) -> int:
        """将指定用户的全部未读消息标记为已读。

        Args:
            user_id: 目标用户 ID。

        Returns:
            已更新的 ``UserMessage`` 记录数量。
        """
        count = UserMessage.objects.filter(user_id=user_id, read=False).update(
            read=True,
            read_at=timezone.now(),
        )
        if count:
            transaction.on_commit(
                lambda: send_ws(_user_queryset(user_id), type='unread')
            )
        return count

    @staticmethod
    @transaction.atomic
    def delete_by_id(*, user_id: int, message_id: int) -> bool:
        """根据 ID 删除消息；若删除的是未读消息则同步刷新未读数。

        Args:
            user_id: 所属用户 ID。
            message_id: 目标消息 ID。

        Returns:
            消息存在且已删除返回 ``True``，否则返回 ``False``。
        """
        user_message = UserMessage.objects.filter(user_id=user_id, message_id=message_id).first()
        if user_message is None:
            return False
        was_unread = not user_message.read
        user_message.delete()
        if was_unread:
            transaction.on_commit(
                lambda: send_ws(_user_queryset(user_id), type='unread')
            )
        transaction.on_commit(lambda: write_registered_audit(
            action_id="message.delete",
            actor=user_id,
            payload={"message_id": message_id},
        ))
        return True

    @staticmethod
    def list_recipient_options() -> dict[str, Any]:
        """返回管理员发送站内信时的可选收件人（不含邮箱/手机号等敏感信息）与权限组。

        Returns:
            包含 ``users`` 与 ``groups`` 选项列表的字典。
        """
        users = [
            {
                "id": u.id,
                "userName": u.userName or "",
                "realName": u.realName or "",
            }
            for u in User.objects.filter(disable=False).only("id", "userName", "realName").order_by("id")[:500]
        ]
        groups = [
            {
                "id": g.id,
                "key": g.key or "",
                "name": g.name or "",
            }
            for g in PermissionGroup.objects.filter(disable=False).only("id", "key", "name").order_by("-weight", "id")
        ]
        return {"users": users, "groups": groups}

    @staticmethod
    def send_admin_message(
        *,
        sender_id: int,
        target_type: str,
        title: str = "",
        content: str = "",
        category: str = "announcement",
        level: str = MessageLevel.INFO,
        user_ids: Iterable[int] = (),
        group_ids: Iterable[int] = (),
        link_url: str = "",
        link_label: str = "",
        template_key: str = "",
        variables: Mapping[str, Any] | None = None,
        channels: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """管理员主动发送站内信/系统公告（支持全体、权限组或指定用户 + 模板与多渠道）。

        Args:
            sender_id: 发信管理员用户 ID。
            target_type: 发送范围（``all``、``groups`` 或 ``users``）。
            title: 未使用模板时的消息标题。
            content: 消息正文。
            category: 消息分类标识。
            level: 消息级别。
            user_ids: ``target_type == "users"`` 时的目标用户 ID 列表。
            group_ids: ``target_type == "groups"`` 时的目标权限组 ID 列表。
            link_url: 可选站内相对跳转地址。
            link_label: 可选跳转按钮文案。
            template_key: 可选消息模板标识。
            variables: 可选模板渲染变量字典。
            channels: 可选显式目标渠道 ID 列表。

        Returns:
            包含 ``deliveredCount`` 的字典。

        Raises:
            ValueError: 目标范围或必填字段无效时抛出。
        """
        if target_type == "all":
            recipient_ids = list(
                User.objects.filter(disable=False).values_list("id", flat=True)
            )
        elif target_type == "groups":
            clean_gids = [int(gid) for gid in (group_ids or ()) if int(gid) > 0]
            if not clean_gids:
                raise ValueError("请选择至少一个权限组")
            recipient_ids = list(
                UserGroupMembership.objects.filter(
                    group_id__in=clean_gids,
                    group__disable=False,
                    user__disable=False,
                )
                .values_list("user_id", flat=True)
                .distinct()
            )
        elif target_type == "users":
            recipient_ids = [int(uid) for uid in (user_ids or ()) if int(uid) > 0]
            if not recipient_ids:
                raise ValueError("请选择至少一个收件用户")
        else:
            raise ValueError("不支持的发送范围")

        if not recipient_ids:
            return {"deliveredCount": 0}

        if not template_key and not str(title or "").strip():
            raise ValueError("消息标题不能为空")

        resolved_category = str(category or "announcement").strip() or "announcement"
        if MessageCategoryRegistry.get_category(resolved_category) is None:
            resolved_category = "announcement"

        req = NotificationRequest(
            recipient_user_ids=tuple(dict.fromkeys(recipient_ids)),
            title=str(title or "").strip(),
            content=str(content or ""),
            category=resolved_category,
            level=_safe_level(level),
            source="admin",
            link_url=link_url,
            link_label=link_label,
            sender_id=sender_id,
            template_key=str(template_key or "").strip(),
            variables=dict(variables or {}),
            channels=tuple(channels) if channels else (SITE_CHANNEL_ID,),
            dispatch_external_channels=bool(channels and any(c != SITE_CHANNEL_ID for c in channels)),
        )
        result = NotificationService.send_notification_request(req)
        write_registered_audit(
            action_id="message.send",
            actor=sender_id,
            payload={
                "target_type": target_type,
                "category": resolved_category,
                "level": req.level,
                "template_key": req.template_key,
                "delivered_count": result.delivered_count,
            },
        )
        return {"deliveredCount": result.delivered_count}

    @staticmethod
    def get_meta(*, can_send: bool = False, can_manage_templates: bool = False) -> dict[str, Any]:
        """返回前端动态渲染所需的分类、级别、渠道与操作权限元数据。

        Args:
            can_send: 调用方是否具有 ``message.send`` 权限。
            can_manage_templates: 调用方是否具有 ``message.template.manage`` 权限。

        Returns:
            包含分类、级别、渠道及能力标志的元数据字典。
        """
        categories = [cat.to_dict() for cat in MessageCategoryRegistry.list_categories()]
        channels = get_message_channel_options()
        return {
            "categories": categories,
            "levels": [
                {"id": "info", "labelKey": "messages.levels.info", "color": "info", "icon": "mdi-information-outline"},
                {"id": "success", "labelKey": "messages.levels.success", "color": "success", "icon": "mdi-check-circle-outline"},
                {"id": "warning", "labelKey": "messages.levels.warning", "color": "warning", "icon": "mdi-alert-outline"},
                {"id": "error", "labelKey": "messages.levels.error", "color": "error", "icon": "mdi-alert-circle-outline"},
            ],
            "channels": channels,
            "phoneBindingEnabled": is_phone_binding_enabled(),
            "canSend": bool(can_send),
            "canManageTemplates": bool(can_manage_templates),
        }

    # --- 消息模板与可视化邮件模板管理 ---

    @staticmethod
    def list_templates() -> list[dict[str, Any]]:
        """列出所有已解析消息模板的序列化字典。

        Returns:
            序列化模板字典列表。
        """
        return [tpl.to_dict() for tpl in MessageTemplateRegistry.list_templates()]

    @staticmethod
    def get_template_detail(template_key: str) -> dict[str, Any] | None:
        """按模板标识返回序列化模板详情，不存在时返回 ``None``。

        Args:
            template_key: 唯一消息模板标识。

        Returns:
            序列化模板字典或 ``None``。
        """
        tpl = MessageTemplateRegistry.get_template(template_key)
        return tpl.to_dict() if tpl else None

    @staticmethod
    @transaction.atomic
    def upsert_template(
        *,
        actor_id: int,
        template_key: str,
        data: Mapping[str, Any],
        is_create: bool = False,
    ) -> dict[str, Any]:
        """创建自定义消息模板或更新现有模板覆写。

        Args:
            actor_id: 执行操作的管理员用户 ID。
            template_key: 待创建或更新的模板标识。
            data: 已校验的模板字段及可选 ``channelTemplates`` 映射。
            is_create: 是否为新建自定义模板。

        Returns:
            保存后的已解析模板序列化字典。

        Raises:
            ValueError: 标识格式非法、创建时已存在或更新时不存在时抛出。
        """
        clean_key = str(template_key or "").strip()
        if clean_key != GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY and not _TEMPLATE_KEY_RE.match(clean_key):
            raise ValueError("模板标识必须以小写字母开头，仅包含小写字母、数字、点、下划线或连字符")

        existing_resolved = MessageTemplateRegistry.get_template(clean_key)
        if is_create:
            if existing_resolved is not None:
                raise ValueError(f"模板 {clean_key} 已存在")
            is_custom = True
        else:
            if existing_resolved is None:
                raise ValueError(f"模板 {clean_key} 不存在")
            is_custom = existing_resolved.is_custom

        if clean_key != GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY:
            defaults = {
                "name": str(data.get("name") or (existing_resolved.name if existing_resolved else clean_key))[:100],
                "description": str(data.get("description") or (existing_resolved.description if existing_resolved else ""))[:255],
                "category": str(data.get("category") or (existing_resolved.category if existing_resolved else "system"))[:64],
                "level": _safe_level(data.get("level") or (existing_resolved.level if existing_resolved else "info")),
                "title_template": str(data.get("titleTemplate") or "")[:200],
                "content_template": str(data.get("contentTemplate") or ""),
                "link_label_template": str(data.get("linkLabelTemplate") or "")[:100],
                "enabled": bool(data.get("enabled", True)),
                "channels": list(data.get("channels") or []),
                "variables": list(data.get("variables") or []),
                "is_custom": is_custom,
                "updated_by_id": actor_id,
            }
            MessageTemplateConfig.objects.update_or_create(
                template_key=clean_key,
                defaults=defaults,
            )

        raw_channel_templates = data.get("channelTemplates")
        if isinstance(raw_channel_templates, Mapping):
            for cid, ch_data in raw_channel_templates.items():
                clean_cid = str(cid or "").strip()
                if not clean_cid or not isinstance(ch_data, Mapping):
                    continue
                fmt = str(ch_data.get("format") or ("visual" if clean_cid == EMAIL_CHANNEL_ID else "text"))[:32]
                raw_design = ch_data.get("designSchema")
                design_schema = (
                    normalize_email_design_schema(raw_design)
                    if (clean_cid == EMAIL_CHANNEL_ID and isinstance(raw_design, Mapping) and raw_design)
                    else {}
                )
                content_tpl = str(ch_data.get("contentTemplate") or "")
                if clean_cid == EMAIL_CHANNEL_ID and fmt == "html" and content_tpl:
                    content_tpl = sanitize_email_html(content_tpl, allow_placeholders=True)
                raw_mapping = ch_data.get("paramMapping")
                param_mapping = dict(raw_mapping) if isinstance(raw_mapping, Mapping) else {}
                MessageChannelTemplate.objects.update_or_create(
                    template_key=clean_key,
                    channel_id=clean_cid,
                    defaults={
                        "enabled": bool(ch_data.get("enabled", True)),
                        "format": fmt,
                        "title_template": str(ch_data.get("titleTemplate") or "")[:200],
                        "content_template": content_tpl,
                        "design_schema": design_schema,
                        "external_template_code": str(ch_data.get("externalTemplateCode") or "")[:128],
                        "sign_name": str(ch_data.get("signName") or "")[:64],
                        "param_mapping": param_mapping,
                    },
                )

        transaction.on_commit(lambda: write_registered_audit(
            action_id="message.template_update",
            actor=actor_id,
            payload={"template_key": clean_key, "is_create": is_create},
        ))
        resolved = MessageTemplateRegistry.get_template(clean_key)
        return resolved.to_dict() if resolved else {}

    @staticmethod
    @transaction.atomic
    def reset_or_delete_template(*, actor_id: int, template_key: str) -> dict[str, Any]:
        """自定义模板执行删除；宿主/插件/内置模板清除覆写并恢复默认。

        Args:
            actor_id: 执行操作的管理员用户 ID。
            template_key: 目标模板标识。

        Returns:
            包含 ``deleted`` 标志及重置后 ``template`` 数据的字典。

        Raises:
            ValueError: 模板标识不存在时抛出。
        """
        clean_key = str(template_key or "").strip()
        existing = MessageTemplateRegistry.get_template(clean_key)
        if existing is None:
            raise ValueError("模板不存在")
        MessageChannelTemplate.objects.filter(template_key=clean_key).delete()
        MessageTemplateConfig.objects.filter(template_key=clean_key).delete()
        transaction.on_commit(lambda: write_registered_audit(
            action_id="message.template_update",
            actor=actor_id,
            payload={"template_key": clean_key, "action": "delete" if existing.is_custom else "reset"},
        ))
        if existing.is_custom:
            return {"deleted": True}
        restored = MessageTemplateRegistry.get_template(clean_key)
        return {"deleted": False, "template": restored.to_dict() if restored else None}

    @staticmethod
    def preview_template(
        *,
        channel_id: str = "site",
        title_template: str = "",
        content_template: str = "",
        format_type: str = "text",
        design_schema: Mapping[str, Any] | None = None,
        param_mapping: Mapping[str, Any] | None = None,
        level: str = "info",
        variables: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """实时渲染指定渠道模板预览（含可视化邮件 HTML 编译、源码消毒与短信参数映射）。

        Args:
            channel_id: 目标渠道标识。
            title_template: 主题/标题模板字符串。
            content_template: 正文/HTML 模板字符串。
            format_type: 模板格式（``text``、``visual``、``html`` 等）。
            design_schema: 可选可视化邮件设计 JSON。
            param_mapping: 可选外部渠道参数映射字典。
            level: 决定 ``auto`` 视觉强调色的消息级别。
            variables: 可选预览替换变量字典。

        Returns:
            包含渲染后 ``title``、``content``、``html`` 与 ``templateParams`` 的字典。
        """
        from django.apps import apps

        config = apps.get_app_config("setting").get_config()
        site_name = str(config.base.website_name or "Tenon")
        site_url = str(config.base.website_url or "https://panel.example.com")
        now_str = timezone.localtime(timezone.now()).strftime("%Y-%m-%d %H:%M:%S")
        base_vars: dict[str, Any] = {
            "site_name": site_name,
            "site_url": site_url,
            "recipient_name": "管理员",
            "title": "示例通知标题",
            "content": "这是一条用于实时预览的通知正文内容。",
            "link_label": "查看详情",
            "action_url": f"{site_url.rstrip('/')}/message",
            "created_at": now_str,
            "level": _safe_level(level),
            "recipient_count": 1,
        }
        if isinstance(variables, Mapping):
            base_vars.update(variables)

        rendered_title = render_safe_template(title_template or "{title}", base_vars)
        rendered_content = render_safe_template(content_template or "{content}", base_vars)
        base_vars["title"] = rendered_title or base_vars["title"]
        base_vars["content"] = rendered_content or base_vars["content"]

        rendered_html = ""
        if channel_id == EMAIL_CHANNEL_ID:
            if format_type == "html" and content_template:
                rendered_html = render_custom_email_html(content_template, base_vars)
            else:
                schema = design_schema if (isinstance(design_schema, Mapping) and design_schema) else default_email_design_schema()
                rendered_html = compile_visual_email_html(
                    schema,
                    base_vars,
                    level=_safe_level(level),
                    preserve_placeholders=bool(variables == {"__preserve_placeholders__": True}),
                )

        rendered_params = render_param_mapping(param_mapping, base_vars) if param_mapping else {}
        return {
            "title": rendered_title,
            "content": rendered_content,
            "html": rendered_html,
            "templateParams": rendered_params,
        }

    @staticmethod
    def send_test_email(
        *,
        recipient_email: str,
        subject_template: str = "",
        format_type: str = "visual",
        content_template: str = "",
        design_schema: Mapping[str, Any] | None = None,
        level: str = "info",
        variables: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """编译当前邮件模板并提交至 Worker 异步发送测试邮件（避免阻塞 HTTP 请求线程）。

        Args:
            recipient_email: 测试邮件目标邮箱地址。
            subject_template: 邮件主题模板字符串。
            format_type: 模板格式（``visual`` 或 ``html``）。
            content_template: ``format_type == "html"`` 时的 HTML 源码模板。
            design_schema: ``format_type == "visual"`` 时的可视化设计 JSON。
            level: 决定 ``auto`` 视觉强调色的消息级别。
            variables: 可选预览替换变量字典。

        Returns:
            包含 ``ok``、``queued`` 与 ``taskId`` 的字典。

        Raises:
            ValueError: ``recipient_email`` 为空或不含 ``@`` 时抛出。
        """
        from src.apps.message.tasks import enqueue_test_email_delivery

        clean_email = str(recipient_email or "").strip()
        if not clean_email or "@" not in clean_email:
            raise ValueError("请输入有效的测试收件邮箱")
        preview = NotificationService.preview_template(
            channel_id=EMAIL_CHANNEL_ID,
            title_template=subject_template or "【{site_name}】邮件模板测试",
            content_template=content_template,
            format_type=format_type,
            design_schema=design_schema,
            level=level,
            variables=variables,
        )
        task_id = enqueue_test_email_delivery(
            recipient_email=clean_email,
            subject=preview["title"],
            html=preview["html"],
            level=_safe_level(level),
            format_type=format_type,
        )
        return {"ok": True, "queued": True, "taskId": task_id}
