"""NotificationService 单元测试 — 覆盖 6 个服务方法 + 安全边界。"""
from unittest.mock import patch

from django.test import override_settings

from src.tests.base import BaseTestCase

from src.apps.message.models import Message, UserMessage
from src.apps.message.services.notification_service import NotificationService


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    CHANNEL_LAYERS={'default': {'BACKEND': 'channels.layers.InMemoryChannelLayer'}},
)
class NotificationServiceGetMessageListTest(BaseTestCase):
    """get_message_list: 分页、筛选、关键词搜索"""

    def setUp(self):
        """构造 2 未读 + 1 已读的消息夹具。"""
        super().setUp()
        self.user = self.admin_user
        # 创建 3 条消息：2 未读 + 1 已读
        self.msg1 = Message.objects.create(title="标题一", content="内容一")
        self.msg2 = Message.objects.create(title="标题二", content="内容二")
        self.msg3 = Message.objects.create(title="标题三", content="搜索关键词")
        UserMessage.objects.create(user=self.user, message=self.msg1, read=False)
        UserMessage.objects.create(user=self.user, message=self.msg2, read=False)
        UserMessage.objects.create(user=self.user, message=self.msg3, read=True)

    def test_all_filter_returns_all_messages(self):
        """method=all 返回全部消息并给出正确的未读/已读计数。"""
        data = NotificationService.get_message_list(user_id=self.user.id, method='all')
        self.assertEqual(data['total'], 3)
        self.assertEqual(data['unread'], 2)
        self.assertEqual(data['read'], 1)

    def test_unread_filter_returns_only_unread(self):
        """method=unread 仅返回未读消息。"""
        data = NotificationService.get_message_list(user_id=self.user.id, method='unread')
        self.assertEqual(data['totalCount'], 2)
        for item in data['list']:
            self.assertFalse(item['read'])

    def test_read_filter_returns_only_read(self):
        """method=read 仅返回已读消息。"""
        data = NotificationService.get_message_list(user_id=self.user.id, method='read')
        self.assertEqual(data['totalCount'], 1)
        for item in data['list']:
            self.assertTrue(item['read'])

    def test_invalid_method_defaults_to_all(self):
        """非法 method 取值回退为全部消息。"""
        data = NotificationService.get_message_list(user_id=self.user.id, method='invalid')
        self.assertEqual(data['total'], 3)

    def test_keyword_search_filters_by_title_and_content(self):
        """关键词搜索同时匹配标题与内容。"""
        data = NotificationService.get_message_list(user_id=self.user.id, keyword='搜索')
        self.assertEqual(data['totalCount'], 1)
        self.assertIn('搜索关键词', data['list'][0]['content'])

    def test_pagination_page_beyond_max_returns_empty(self):
        """页码超出最大页时返回空列表与正确 maxPage。"""
        data = NotificationService.get_message_list(user_id=self.user.id, page=99, page_size=10)
        self.assertEqual(data['list'], [])
        self.assertEqual(data['maxPage'], 1)

    def test_pagination_page_size_limits_results(self):
        """page_size 限制单页结果数并影响总页数。"""
        data = NotificationService.get_message_list(user_id=self.user.id, page=1, page_size=2)
        self.assertEqual(len(data['list']), 2)
        self.assertEqual(data['maxPage'], 2)

    def test_response_shape_has_required_keys(self):
        """响应结构包含分页、计数与条目必需字段。"""
        data = NotificationService.get_message_list(user_id=self.user.id)
        for key in ('list', 'maxPage', 'totalCount', 'unread', 'read', 'total'):
            self.assertIn(key, data)
        if data['list']:
            for key in ('id', 'title', 'content', 'createTime', 'read'):
                self.assertIn(key, data['list'][0])

    def test_list_returns_raw_text_for_frontend_interpolation(self):
        """列表返回原文文本，转义交由前端插值渲染。"""
        Message.objects.all().delete()
        UserMessage.objects.all().delete()
        msg = Message.objects.create(title="<script>alert(1)</script>", content="&test")
        UserMessage.objects.create(user=self.user, message=msg, read=False)
        data = NotificationService.get_message_list(user_id=self.user.id)
        # 列表与详情统一返回原文，转义交由前端插值渲染（无 v-html 通道）
        self.assertEqual(data['list'][0]['title'], "<script>alert(1)</script>")
        self.assertEqual(data['list'][0]['content'], "&test")


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    CHANNEL_LAYERS={'default': {'BACKEND': 'channels.layers.InMemoryChannelLayer'}},
)
class NotificationServiceGetMessageByIdTest(BaseTestCase):
    """get_message_by_id: 获取详情 + 自动标记已读"""

    def setUp(self):
        """构造一条未读消息夹具。"""
        super().setUp()
        self.user = self.admin_user
        self.msg = Message.objects.create(title="详情测试", content="详情内容")
        self.um = UserMessage.objects.create(user=self.user, message=self.msg, read=False)


    def test_plugin_presentation_is_owner_scoped_and_preserves_raw_message(self):
        """插件通知呈现按 owner 作用域生效，且原文内容保持不变。"""
        from src.apps.plugin.models import Plugin
        owner = "example-reporter"
        body = "Report <img src=x onerror=alert(1)>; complete"
        manifest = {
            "id": owner,
            "notice_presentation": {"icon": "mdi-file-outline", "rules": [{
                "prefix": "Report ",
                "fields": [{"kind": "line", "until": "; ", "labels": {"en": "Name"}}],
            }]},
        }
        plugin = Plugin.objects.create(name=owner, version="1.0", directory_name=owner,
                                       manifest=manifest, status="disabled")
        self.msg.source = "plugin:" + owner
        self.msg.content = body
        self.msg.save(update_fields=["source", "content"])
        result = NotificationService.get_message_by_id(user_id=self.user.id, message_id=self.msg.id)
        self.assertEqual(result["content"], body)
        self.assertEqual(result["noticePresentation"], {"icon": "mdi-file-outline", "body": "complete",
            "facts": [{"labels": {"en": "Name"}, "value": "<img src=x onerror=alert(1)>"}]})
        self.assertIsNone(NotificationService.get_message_by_id(user_id=self.regular_user.id, message_id=self.msg.id))
        changed = NotificationService.update_message_state(user_id=self.user.id, message_id=self.msg.id, starred=True)
        self.assertEqual(changed["noticePresentation"], result["noticePresentation"])
        self.msg.source = "plugin:other"
        self.msg.save(update_fields=["source"])
        fallback = NotificationService.get_message_by_id(user_id=self.user.id, message_id=self.msg.id)
        self.assertNotIn("noticePresentation", fallback)
        self.assertEqual(fallback["content"], body)
        self.msg.source = "plugin:" + owner
        self.msg.save(update_fields=["source"])
        plugin.validation_status = "invalid"
        plugin.save(update_fields=["validation_status"])
        self.assertNotIn("noticePresentation", NotificationService.get_message_by_id(
            user_id=self.user.id, message_id=self.msg.id))

    def test_returns_structured_detail_on_success(self):
        """成功获取详情时返回结构化字段并自动标记已读。"""
        result = NotificationService.get_message_by_id(user_id=self.user.id, message_id=self.msg.id)
        self.assertIsNotNone(result)
        self.assertEqual(result["title"], "详情测试")
        self.assertEqual(result["content"], "详情内容")
        self.assertEqual(result["linkUrl"], "")
        self.assertEqual(result["linkLabel"], "")
        self.assertTrue(result["read"])

    def test_marks_message_as_read(self):
        """获取详情后消息被标记为已读。"""
        NotificationService.get_message_by_id(user_id=self.user.id, message_id=self.msg.id)
        self.um.refresh_from_db()
        self.assertTrue(self.um.read)

    def test_returns_none_for_nonexistent_message(self):
        """消息不存在时返回 None。"""
        result = NotificationService.get_message_by_id(user_id=self.user.id, message_id=99999)
        self.assertIsNone(result)

    @patch('src.apps.message.services.notification_service.send_ws')
    def test_sends_ws_on_commit(self, mock_send_ws):
        """已读状态变更的 WS 推送在事务提交后触发。"""
        with self.captureOnCommitCallbacks(execute=True):
            NotificationService.get_message_by_id(user_id=self.user.id, message_id=self.msg.id)
        mock_send_ws.assert_called_once()


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    CHANNEL_LAYERS={'default': {'BACKEND': 'channels.layers.InMemoryChannelLayer'}},
)
class NotificationServiceSendMessagesBulkTest(BaseTestCase):
    """send_messages_bulk: 一次事件批量落库并提交后推送。"""

    def test_creates_one_message_for_multiple_recipients(self):
        """多收件人批量发送只创建一条 Message 与对应 UserMessage。"""
        user2 = self.create_user('bulkmsg', email='bulkmsg@test.com')

        with self.captureOnCommitCallbacks(execute=True):
            count = NotificationService.send_messages_bulk(
                title='批量通知',
                content='批量内容',
                recipient_ids={self.admin_user.id, user2.id},
            )

        self.assertEqual(count, 2)
        self.assertEqual(Message.objects.filter(title='批量通知').count(), 1)
        message = Message.objects.get(title='批量通知')
        self.assertEqual(
            UserMessage.objects.filter(message=message, read=False).count(),
            2,
        )

    @patch('src.apps.message.services.notification_service.send_ws')
    def test_sends_ws_once_on_commit(self, mock_send_ws):
        """批量发送在事务提交后只推送一次 WS。"""
        user2 = self.create_user('bulkws', email='bulkws@test.com')

        with self.captureOnCommitCallbacks(execute=True):
            NotificationService.send_messages_bulk(
                title='批量通知',
                content='批量内容',
                recipient_ids={self.admin_user.id, user2.id},
            )

        mock_send_ws.assert_called_once()

    def test_ignores_invalid_and_disabled_recipients(self):
        """无效与已禁用收件人被忽略，不计入发送数。"""
        disabled = self.create_user('bulkdisabled', email='bulkdisabled@test.com', disable=True)

        count = NotificationService.send_messages_bulk(
            title='批量通知',
            content='批量内容',
            recipient_ids={self.admin_user.id, disabled.id, 'bad', None},
        )

        self.assertEqual(count, 1)


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    CHANNEL_LAYERS={'default': {'BACKEND': 'channels.layers.InMemoryChannelLayer'}},
)
class NotificationServiceSendEmailTest(BaseTestCase):
    """send_email: 复用现有邮件发送管线并处理无效收件人。"""

    @patch('src.apps.message.api.message.send_email', return_value=True)
    def test_send_email_uses_existing_mail_pipeline(self, mock_send_email):
        """邮件发送复用现有 send_email 管线并设置仅邮件标记。"""
        result = NotificationService.send_email(
            title='邮件标题',
            content='邮件内容',
            recipient_id=self.admin_user.id,
        )

        self.assertTrue(result)
        mock_send_email.assert_called_once()
        message = mock_send_email.call_args.args[0]
        self.assertEqual(message.title, '邮件标题')
        self.assertEqual(message.content, '邮件内容')
        self.assertEqual(message.recipient.id, self.admin_user.id)
        self.assertTrue(message.email_sms_only)

    @patch('src.apps.message.api.message.send_email')
    def test_send_email_returns_false_for_missing_user(self, mock_send_email):
        """收件人不存在时返回 False 且不调用邮件管线。"""
        result = NotificationService.send_email(
            title='邮件标题',
            content='邮件内容',
            recipient_id=999999,
        )

        self.assertFalse(result)
        mock_send_email.assert_not_called()


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    CHANNEL_LAYERS={'default': {'BACKEND': 'channels.layers.InMemoryChannelLayer'}},
)
class NotificationServiceGetUnreadCountTest(BaseTestCase):
    """get_unread_count: 未读消息计数"""

    def setUp(self):
        """构造 1 未读 + 1 已读的消息夹具。"""
        super().setUp()
        self.user = self.admin_user
        msg1 = Message.objects.create(title="t1", content="c1")
        msg2 = Message.objects.create(title="t2", content="c2")
        UserMessage.objects.create(user=self.user, message=msg1, read=False)
        UserMessage.objects.create(user=self.user, message=msg2, read=True)

    def test_returns_unread_count(self):
        """返回当前用户的未读消息计数。"""
        count = NotificationService.get_unread_count(user_id=self.user.id)
        self.assertEqual(count, 1)

    def test_returns_zero_when_all_read(self):
        """全部已读后未读计数为 0。"""
        UserMessage.objects.filter(user=self.user).update(read=True)
        count = NotificationService.get_unread_count(user_id=self.user.id)
        self.assertEqual(count, 0)


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    CHANNEL_LAYERS={'default': {'BACKEND': 'channels.layers.InMemoryChannelLayer'}},
)
class NotificationServiceDeleteAllReadTest(BaseTestCase):
    """delete_all_read: 删除已读消息 + 审计日志 on_commit"""

    def setUp(self):
        """构造 1 已读 + 1 未读的消息夹具。"""
        super().setUp()
        self.user = self.admin_user
        msg1 = Message.objects.create(title="r1", content="c1")
        msg2 = Message.objects.create(title="r2", content="c2")
        UserMessage.objects.create(user=self.user, message=msg1, read=True)
        UserMessage.objects.create(user=self.user, message=msg2, read=False)

    def test_deletes_only_read_messages(self):
        """仅删除已读消息，未读消息保留。"""
        count = NotificationService.delete_all_read(user_id=self.user.id)
        self.assertEqual(count, 1)
        self.assertEqual(UserMessage.objects.filter(user=self.user).count(), 1)
        self.assertFalse(UserMessage.objects.filter(user=self.user).first().read)

    def test_returns_zero_when_no_read_messages(self):
        """无已读消息时删除计数为 0。"""
        UserMessage.objects.filter(user=self.user, read=True).delete()
        count = NotificationService.delete_all_read(user_id=self.user.id)
        self.assertEqual(count, 0)

    @patch('src.apps.message.services.notification_service.write_registered_audit')
    def test_audit_log_on_commit(self, mock_audit):
        """批量删除已读在事务提交后写入一次审计。"""
        with self.captureOnCommitCallbacks(execute=True):
            NotificationService.delete_all_read(user_id=self.user.id)
        mock_audit.assert_called_once()
        call_kwargs = mock_audit.call_args.kwargs
        self.assertEqual(call_kwargs["action_id"], "message.delete_read")
        self.assertEqual(call_kwargs["actor"], self.user.id)
        self.assertEqual(call_kwargs["payload"], {"count": 1})


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    CHANNEL_LAYERS={'default': {'BACKEND': 'channels.layers.InMemoryChannelLayer'}},
)
class NotificationServiceReadAllTest(BaseTestCase):
    """read_all: 标记全部已读 + WS 推送 on_commit"""

    def setUp(self):
        """构造 2 条未读消息夹具。"""
        super().setUp()
        self.user = self.admin_user
        msg1 = Message.objects.create(title="u1", content="c1")
        msg2 = Message.objects.create(title="u2", content="c2")
        UserMessage.objects.create(user=self.user, message=msg1, read=False)
        UserMessage.objects.create(user=self.user, message=msg2, read=False)

    def test_marks_all_as_read(self):
        """全部标记已读并返回处理条数。"""
        count = NotificationService.read_all(user_id=self.user.id)
        self.assertEqual(count, 2)
        self.assertEqual(UserMessage.objects.filter(user=self.user, read=False).count(), 0)

    def test_returns_zero_when_no_unread(self):
        """无未读消息时返回 0。"""
        UserMessage.objects.filter(user=self.user).update(read=True)
        count = NotificationService.read_all(user_id=self.user.id)
        self.assertEqual(count, 0)

    @patch('src.apps.message.services.notification_service.send_ws')
    def test_ws_push_on_commit(self, mock_send_ws):
        """标记全部已读后在事务提交推送一次 WS。"""
        with self.captureOnCommitCallbacks(execute=True):
            NotificationService.read_all(user_id=self.user.id)
        mock_send_ws.assert_called_once()

    @patch('src.apps.message.services.notification_service.send_ws')
    def test_no_ws_push_when_no_unread(self, mock_send_ws):
        """无未读消息时不推送 WS。"""
        UserMessage.objects.filter(user=self.user).update(read=True)
        with self.captureOnCommitCallbacks(execute=True):
            NotificationService.read_all(user_id=self.user.id)
        mock_send_ws.assert_not_called()


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    CHANNEL_LAYERS={'default': {'BACKEND': 'channels.layers.InMemoryChannelLayer'}},
)
class NotificationServiceDeleteByIdTest(BaseTestCase):
    """delete_by_id: 按 ID 删除 + 审计日志 on_commit"""

    def setUp(self):
        """构造一条未读消息夹具。"""
        super().setUp()
        self.user = self.admin_user
        self.msg = Message.objects.create(title="d1", content="c1")
        UserMessage.objects.create(user=self.user, message=self.msg, read=False)

    def test_deletes_existing_message(self):
        """删除存在的消息返回 True 并清理 UserMessage。"""
        result = NotificationService.delete_by_id(user_id=self.user.id, message_id=self.msg.id)
        self.assertTrue(result)
        self.assertEqual(UserMessage.objects.filter(user=self.user, message_id=self.msg.id).count(), 0)

    def test_returns_false_for_nonexistent_message(self):
        """消息不存在时删除返回 False。"""
        result = NotificationService.delete_by_id(user_id=self.user.id, message_id=99999)
        self.assertFalse(result)

    @patch('src.apps.message.services.notification_service.write_registered_audit')
    def test_audit_log_on_commit(self, mock_audit):
        """按 ID 删除在事务提交后写入一次审计。"""
        with self.captureOnCommitCallbacks(execute=True):
            NotificationService.delete_by_id(user_id=self.user.id, message_id=self.msg.id)
        mock_audit.assert_called_once()
        call_kwargs = mock_audit.call_args.kwargs
        self.assertEqual(call_kwargs["action_id"], "message.delete")
        self.assertEqual(call_kwargs["actor"], self.user.id)
        self.assertEqual(call_kwargs["payload"], {"message_id": self.msg.id})

    @patch('src.apps.message.services.notification_service.write_registered_audit')
    def test_no_audit_when_message_not_found(self, mock_audit):
        """消息不存在时不写审计。"""
        with self.captureOnCommitCallbacks(execute=True):
            NotificationService.delete_by_id(user_id=self.user.id, message_id=99999)
        mock_audit.assert_not_called()


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    CHANNEL_LAYERS={'default': {'BACKEND': 'channels.layers.InMemoryChannelLayer'}},
)
class NotificationServiceSecurityTest(BaseTestCase):
    """安全边界：用户 A 不能读取/删除用户 B 的消息"""

    def setUp(self):
        """构造 A/B 两用户各自持有一条消息的夹具。"""
        super().setUp()
        self.user_a = self.admin_user
        self.user_b = self.regular_user
        self.msg_a = Message.objects.create(title="A的消息", content="A的内容")
        self.msg_b = Message.objects.create(title="B的消息", content="B的内容")
        UserMessage.objects.create(user=self.user_a, message=self.msg_a, read=False)
        UserMessage.objects.create(user=self.user_b, message=self.msg_b, read=False)

    def test_user_cannot_see_other_users_messages_in_list(self):
        """列表不泄露其他用户的消息。"""
        data = NotificationService.get_message_list(user_id=self.user_a.id)
        for item in data['list']:
            self.assertNotEqual(item['title'], "B的消息")

    def test_user_cannot_get_other_users_message_by_id(self):
        """按 ID 获取他人消息返回 None。"""
        result = NotificationService.get_message_by_id(user_id=self.user_a.id, message_id=self.msg_b.id)
        self.assertIsNone(result)

    def test_user_cannot_delete_other_users_message(self):
        """删除他人消息被拒绝且原消息保留。"""
        result = NotificationService.delete_by_id(user_id=self.user_a.id, message_id=self.msg_b.id)
        self.assertFalse(result)
        # B 的消息仍然存在
        self.assertTrue(UserMessage.objects.filter(user=self.user_b, message_id=self.msg_b.id).exists())

    def test_user_cannot_delete_other_users_read_messages(self):
        """批量删除已读不影响他人已读消息。"""
        UserMessage.objects.filter(user=self.user_b).update(read=True)
        count = NotificationService.delete_all_read(user_id=self.user_a.id)
        # A 没有已读消息，所以 count=0；B 的已读消息不受影响
        self.assertEqual(count, 0)
        self.assertTrue(UserMessage.objects.filter(user=self.user_b, read=True).exists())

    def test_user_cannot_read_all_other_users_messages(self):
        """标记全部已读只影响本人消息。"""
        count = NotificationService.read_all(user_id=self.user_a.id)
        # A 有 1 条未读，B 的消息不受影响
        self.assertEqual(count, 1)
        self.assertFalse(UserMessage.objects.filter(user=self.user_b).first().read)

    def test_unread_count_scoped_to_user(self):
        """未读计数只统计当前用户的消息。"""
        count = NotificationService.get_unread_count(user_id=self.user_a.id)
        self.assertEqual(count, 1)  # 只有 A 自己的 1 条未读
