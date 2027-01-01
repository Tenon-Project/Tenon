import smtplib
from unittest.mock import patch, MagicMock
from django.test import SimpleTestCase
from src.tests.base import BaseTestCase
from src.apps.message.models import Message, UserMessage


class MessageTests(BaseTestCase):
    """站内信接口与 SSE 通知流集成测试。"""

    def setUp(self):
        """准备 15 条交替已读/未读状态的测试消息。"""
        super().setUp()
        for i in range(15):
            self.create_message(
                title=f'测试消息{i}',
                content=f'消息内容{i}',
                read=(i % 2 == 0),
            )

    def test_list_messages(self):
        """验证获取消息列表接口返回标准分页和统计字段。"""
        self.auth_client()
        from src.apps.audit.models import Access_Log
        before = Access_Log.objects.count()
        resp = self.client.get('/api/messages/')
        self.assertEqual(Access_Log.objects.count(), before)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])
        self.assertIn('maxPage', data['data'])
        self.assertIn('unread', data['data'])
        self.assertIn('read', data['data'])
        self.assertIn('total', data['data'])

    def test_list_messages_pagination(self):
        """验证消息列表分页参数生效。"""
        self.auth_client()
        resp = self.client.get('/api/messages/', {'page': 1, 'pageSize': 5})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertLessEqual(len(data['data']['list']), 5)

    def test_list_messages_rejects_invalid_pagination(self):
        """验证非法分页参数返回 400 错误。"""
        self.auth_client()
        resp = self.client.get('/api/messages/', {'currentPage': 'abc', 'pageSize': 5})
        data = resp.json()

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data['status'], -1)

    def test_list_messages_filter_read(self):
        """验证按已读状态过滤消息列表。"""
        self.auth_client()
        resp = self.client.get('/api/messages/', {'method': 'read'})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        for msg in data['data']['list']:
            self.assertTrue(msg['read'])

    def test_list_messages_filter_unread(self):
        """验证按未读状态过滤消息列表。"""
        self.auth_client()
        resp = self.client.get('/api/messages/', {'method': 'unread'})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        for msg in data['data']['list']:
            self.assertFalse(msg['read'])

    def test_delete_all_read(self):
        """验证删除全部已读消息接口清空已读记录。"""
        self.auth_client()
        resp = self.client.delete('/api/messages/')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        remaining_read = UserMessage.objects.filter(
            user=self.admin_user, read=True
        ).count()
        self.assertEqual(remaining_read, 0)

    def test_read_all(self):
        """验证全部标为已读接口将所有未读消息置为已读。"""
        self.auth_client()
        resp = self.client.put('/api/messages/')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        remaining_unread = UserMessage.objects.filter(
            user=self.admin_user, read=False
        ).count()
        self.assertEqual(remaining_unread, 0)

    def test_get_message_by_id(self):
        """验证消息详情接口返回完整结构化字段而非 HTML 模板。"""
        msg = Message.objects.create(title='单条消息', content='内容')
        UserMessage.objects.create(user=self.admin_user, message=msg, read=False)
        self.auth_client()
        from src.apps.audit.models import Access_Log
        before = Access_Log.objects.count()
        resp = self.client.get(f'/api/messages/{msg.id}')
        self.assertEqual(Access_Log.objects.count(), before)
        self.assertTrue(UserMessage.objects.get(user=self.admin_user, message=msg).read)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        detail = data['data']
        self.assertEqual(detail['title'], '单条消息')
        self.assertEqual(detail['content'], '内容')
        # 详情返回结构化字段，不再套用邮件模板
        self.assertNotIn('<html', detail['content'])
        self.assertNotIn('温馨提醒', detail['content'])
        self.assertEqual(
            sorted(detail),
            [
                'category', 'content', 'correlationKey', 'createTime', 'id',
                'level', 'linkLabel', 'linkUrl', 'read', 'readAt',
                'resolutionState', 'resolvedAt', 'resolvedBy', 'senderName',
                'source', 'starred', 'templateKey', 'title',
            ],
        )
        self.assertEqual(detail['correlationKey'], '')
        self.assertEqual(detail['resolutionState'], 'open')

    def test_get_message_by_id_returns_plain_text_without_email_template(self):
        """验证消息详情直接返回纯文本正文且不含邮件模板。"""
        msg = Message.objects.create(title='指标告警', content='训练任务 abc 指标停滞')
        UserMessage.objects.create(user=self.admin_user, message=msg, read=False)
        self.auth_client()
        resp = self.client.get(f'/api/messages/{msg.id}')
        detail = resp.json()['data']
        self.assertEqual(detail['content'], '训练任务 abc 指标停滞')
        self.assertEqual(detail['linkUrl'], '')
        self.assertEqual(detail['linkLabel'], '')

    def test_get_message_by_id_returns_site_link(self):
        """验证消息详情返回站内跳转地址与按钮文案。"""
        msg = Message.objects.create(
            title='训练任务失败',
            content='训练任务 abc 运行失败',
            link_url='/plugins/sample-plugin/jobs/abc',
            link_label='查看任务',
        )
        UserMessage.objects.create(user=self.admin_user, message=msg, read=False)
        self.auth_client()
        resp = self.client.get(f'/api/messages/{msg.id}')
        detail = resp.json()['data']
        self.assertEqual(detail['linkUrl'], '/plugins/sample-plugin/jobs/abc')
        self.assertEqual(detail['linkLabel'], '查看任务')

    def test_list_messages_exposes_site_link(self):
        """验证消息列表条目包含站内跳转地址与按钮文案。"""
        msg = Message.objects.create(
            title='训练任务失败',
            content='失败',
            link_url='/plugins/sample-plugin/jobs/abc',
            link_label='查看任务',
        )
        UserMessage.objects.create(user=self.admin_user, message=msg, read=False)
        self.auth_client()
        resp = self.client.get('/api/messages/', {'method': 'unread'})
        items = resp.json()['data']['list']
        target = next(item for item in items if item['id'] == msg.id)
        self.assertEqual(target['linkUrl'], '/plugins/sample-plugin/jobs/abc')
        self.assertEqual(target['linkLabel'], '查看任务')

    def test_get_message_by_id_not_found(self):
        """验证查询不存在的消息 ID 时返回未找到状态。"""
        self.auth_client()
        resp = self.client.get('/api/messages/999999')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))

    def test_get_message_by_id_keeps_stored_text_verbatim(self):
        """验证消息详情原样返回存储文本，由前端负责纯文本转义。"""
        # 站内正文按纯文本渲染，存储内容原样返回，由前端转义
        msg = Message.objects.create(
            title='<img src=x onerror=alert(1)>',
            content='<script>alert(1)</script>\nhello',
        )
        UserMessage.objects.create(user=self.admin_user, message=msg, read=False)
        self.auth_client()
        resp = self.client.get(f'/api/messages/{msg.id}')
        self.assertEqual(resp.status_code, 200)
        detail = resp.json()['data']
        self.assertEqual(detail['title'], '<img src=x onerror=alert(1)>')
        self.assertEqual(detail['content'], '<script>alert(1)</script>\nhello')

    def test_get_by_id_marks_read(self):
        """验证访问消息详情后自动将该消息标记为已读。"""
        msg = Message.objects.create(title='标记已读', content='内容')
        UserMessage.objects.create(user=self.admin_user, message=msg, read=False)
        self.auth_client()
        self.client.get(f'/api/messages/{msg.id}')
        um = UserMessage.objects.get(user=self.admin_user, message=msg)
        self.assertTrue(um.read)

    def test_delete_by_id(self):
        """验证按 ID 删除单条消息接口移除对应用户回执。"""
        msg = Message.objects.create(title='删除消息', content='内容')
        UserMessage.objects.create(user=self.admin_user, message=msg, read=False)
        self.auth_client()
        resp = self.client.delete(f'/api/messages/{msg.id}')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertFalse(
            UserMessage.objects.filter(user=self.admin_user, message=msg).exists()
        )

    def test_get_unread_count(self):
        """验证未读消息数量接口返回整型计数。"""
        self.auth_client()
        resp = self.client.get('/api/messages/unread')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIsInstance(data['data'], int)

    def test_message_stream_sse_accepts_path_bound_ticket(self):
        """验证消息 SSE 接口接受路径绑定票据并建立事件流。"""
        from src.util.ticketUtils import issue_ws_ticket
        from src.apps.message.event_stream import (
            MESSAGE_STREAM_PATH,
            MESSAGE_STREAM_PURPOSE,
        )

        self.auth_client()
        ticket = issue_ws_ticket(
            {
                "user_id": self.admin_user.id,
                "username": self.admin_user.userName,
                "is_node": False,
            },
            purpose=MESSAGE_STREAM_PURPOSE,
            path=MESSAGE_STREAM_PATH,
        )

        resp = self.client.get(f'{MESSAGE_STREAM_PATH}?ws_ticket={ticket}')

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.streaming)
        self.assertEqual(resp.headers["Content-Type"], "text/event-stream")
        first_chunk = next(resp.streaming_content).decode()
        self.assertIn("stream-open", first_chunk)
        resp.close()


class ByUserGetUsernameTests(SimpleTestCase):
    """``byUserGetUsername`` 展示名优先级测试。"""

    def _make_user(self, realName=None, userName=None, email=None):
        """构造用于名称解析测试的模拟用户对象。

        Args:
            realName: 模拟的真实姓名。
            userName: 模拟的用户名。
            email: 模拟的邮箱地址。

        Returns:
            模拟的 ``User`` 实例。
        """
        from unittest.mock import MagicMock
        from src.apps.user_manager.models import User
        user = MagicMock(spec=User)
        user.realName = realName
        user.userName = userName
        user.email = email
        return user

    def test_prefers_realName(self):
        """验证优先返回真实姓名。"""
        from src.apps.message.utils.message_util import byUserGetUsername
        user = self._make_user(realName='张三', userName='zhangsan', email='z@test.com')
        self.assertEqual(byUserGetUsername(user), '张三')

    def test_falls_back_to_userName(self):
        """验证真实姓名为空时回退到用户名。"""
        from src.apps.message.utils.message_util import byUserGetUsername
        user = self._make_user(realName=None, userName='zhangsan', email='z@test.com')
        self.assertEqual(byUserGetUsername(user), 'zhangsan')

    def test_falls_back_to_email(self):
        """验证真实姓名和用户名均为空时回退到邮箱。"""
        from src.apps.message.utils.message_util import byUserGetUsername
        user = self._make_user(realName=None, userName=None, email='z@test.com')
        self.assertEqual(byUserGetUsername(user), 'z@test.com')

    def test_empty_realName_treated_as_none(self):
        """验证空字符串真实姓名视作未设置并回退用户名。"""
        from src.apps.message.utils.message_util import byUserGetUsername
        user = self._make_user(realName='', userName='fallback', email='z@test.com')
        self.assertEqual(byUserGetUsername(user), 'fallback')

    def test_all_empty(self):
        """验证所有名称字段均为空时返回 ``None``。"""
        from src.apps.message.utils.message_util import byUserGetUsername
        user = self._make_user(realName=None, userName=None, email=None)
        self.assertIsNone(byUserGetUsername(user))


class GetWeekTests(SimpleTestCase):
    """``_get_week`` 返回值合法性测试。"""

    def test_returns_valid_day(self):
        """验证返回值为合法的英文星期名称之一。"""
        from src.apps.message.utils.message_util import _get_week
        valid_days = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']
        result = _get_week()
        self.assertIn(result, valid_days)


class GetEmailContentTests(BaseTestCase):
    """``get_email_content`` 邮件 HTML 模板渲染测试。"""

    def _make_msg(self, title='Test Title', content='Hello World', name='TestUser'):
        """构造测试用 ``MessageBody`` 对象。

        Args:
            title: 消息标题。
            content: 消息正文。
            name: 收件人展示名称。

        Returns:
            构建完成的 ``MessageBody`` 实例。
        """
        from src.apps.message.models import MessageBody
        from unittest.mock import MagicMock
        from src.apps.user_manager.models import User
        user = MagicMock(spec=User)
        return MessageBody(title=title, content=content, name=name, recipient=user)

    def test_replaces_placeholders(self):
        """验证模板占位符会被正确替换为消息字段。"""
        from src.apps.message.utils.message_util import get_email_content
        msg = self._make_msg()
        html = get_email_content(msg)
        self.assertIn('Test Title', html)
        self.assertIn('Hello', html)
        self.assertIn('World', html)
        self.assertIn('TestUser', html)

    def test_on_web_page_hides_element(self):
        """验证网页展示模式下隐藏邮件专属元素。"""
        from src.apps.message.utils.message_util import get_email_content
        msg = self._make_msg(title='Web Page Test', content='Content here', name='User')
        html = get_email_content(msg, on_web_page=True)
        self.assertIn('display: none', html)

    def test_not_on_web_page_shows_element(self):
        """验证非网页展示模式下显示邮件专属元素。"""
        from src.apps.message.utils.message_util import get_email_content
        msg = self._make_msg(title='Email Test', content='Content here', name='User')
        html = get_email_content(msg, on_web_page=False)
        self.assertIn('display: block', html)

    def test_content_special_chars(self):
        """验证换行、制表符和连续空格被正确转换为 HTML 标记与实体。"""
        from src.apps.message.utils.message_util import get_email_content
        msg = self._make_msg(title='Special', content='Line1\nLine2\tTabbed  Spaced', name='User')
        html = get_email_content(msg)
        self.assertIn('<br>', html)
        self.assertIn('&nbsp;', html)


class SendWsTests(BaseTestCase):
    """``send_ws`` SSE 通知调度测试。"""

    @patch('src.apps.message.utils.message_util.schedule_message_notify_event')
    def test_send_ws_with_users(self, mock_schedule_event):
        """验证传入有效用户查询集时会调度 SSE 通知事件。

        Args:
            mock_schedule_event: ``schedule_message_notify_event`` 的 Mock 对象。
        """
        from src.apps.message.utils.message_util import send_ws
        from src.apps.user_manager.models import User
        users = User.objects.filter(id=self.admin_user.id)
        send_ws(users)
        mock_schedule_event.assert_called_once_with(self.admin_user.id, 'newMessage', 0)

    @patch('src.apps.message.utils.message_util.schedule_message_notify_event')
    def test_send_ws_empty_users(self, mock_schedule_event):
        """验证空用户查询集不会触发通知事件。

        Args:
            mock_schedule_event: ``schedule_message_notify_event`` 的 Mock 对象。
        """
        from src.apps.message.utils.message_util import send_ws
        from src.apps.user_manager.models import User
        users = User.objects.none()
        send_ws(users)
        mock_schedule_event.assert_not_called()

    @patch('src.apps.message.utils.message_util.schedule_message_notify_event')
    def test_send_ws_none_users(self, mock_schedule_event):
        """验证传入 ``None`` 时不会触发通知事件。

        Args:
            mock_schedule_event: ``schedule_message_notify_event`` 的 Mock 对象。
        """
        from src.apps.message.utils.message_util import send_ws
        send_ws(None)
        mock_schedule_event.assert_not_called()

    @patch('src.apps.message.utils.message_util.schedule_message_notify_event')
    def test_send_ws_custom_type(self, mock_schedule_event):
        """验证自定义事件类型参数会被透传至 SSE 调度器。

        Args:
            mock_schedule_event: ``schedule_message_notify_event`` 的 Mock 对象。
        """
        from src.apps.message.utils.message_util import send_ws
        from src.apps.user_manager.models import User
        users = User.objects.filter(id=self.admin_user.id)
        send_ws(users, type='customType')
        self.assertEqual(mock_schedule_event.call_args.args[1], 'customType')


class MessageBodyModelTests(SimpleTestCase):
    """``MessageBody`` 参数校验与默认值测试。"""

    def test_message_body_init_with_recipient(self):
        """验证指定单个收件人时 ``MessageBody`` 正确保存各字段。"""
        from src.apps.message.models import MessageBody
        from unittest.mock import MagicMock
        from src.apps.user_manager.models import User
        user = MagicMock(spec=User)
        msg = MessageBody(
            title='Test',
            content='Content',
            name='Name',
            recipient=user,
        )
        self.assertEqual(msg.title, 'Test')
        self.assertEqual(msg.content, 'Content')
        self.assertEqual(msg.name, 'Name')
        self.assertEqual(msg.recipient, user)

    def test_message_body_with_email_sms_only(self):
        """验证 ``email_sms_only`` 标记可正确设置。"""
        from src.apps.message.models import MessageBody
        from unittest.mock import MagicMock
        from src.apps.user_manager.models import User
        user = MagicMock(spec=User)
        msg = MessageBody(
            title='Test',
            content='Content',
            recipient=user,
            email_sms_only=True,
        )
        self.assertTrue(msg.email_sms_only)

    def test_message_body_defaults(self):
        """验证未显式传入的 ``MessageBody`` 字段保持预期默认值。"""
        from src.apps.message.models import MessageBody
        from unittest.mock import MagicMock
        from src.apps.user_manager.models import User
        user = MagicMock(spec=User)
        msg = MessageBody(title='T', content='C', recipient=user)
        self.assertFalse(msg.email_sms_only)
        self.assertIsNone(msg.node_groups)
        self.assertIsNone(msg.permission)

    def test_message_body_no_recipient_raises(self):
        """验证未指定任何收件范围时抛出 ``ValueError``。"""
        from src.apps.message.models import MessageBody
        with self.assertRaises(ValueError):
            MessageBody(title='T', content='C')

    def test_message_body_multiple_recipients_raises(self):
        """验证同时指定多个收件范围时抛出 ``ValueError``。"""
        from src.apps.message.models import MessageBody
        from unittest.mock import MagicMock
        from src.apps.user_manager.models import User
        user = MagicMock(spec=User)
        with self.assertRaises(ValueError):
            MessageBody(title='T', content='C', recipient=user, node_groups=user)


class GetEmailContentEdgeCaseTests(BaseTestCase):
    """``get_email_content`` 空白与换行边界场景测试。"""

    def _make_msg(self, title='T', content='C', name='N'):
        """构造用于边界测试的 ``MessageBody`` 对象。

        Args:
            title: 消息标题。
            content: 消息正文。
            name: 收件人展示名称。

        Returns:
            构建完成的 ``MessageBody`` 实例。
        """
        from src.apps.message.models import MessageBody
        from unittest.mock import MagicMock
        from src.apps.user_manager.models import User
        user = MagicMock(spec=User)
        return MessageBody(title=title, content=content, name=name, recipient=user)

    def test_tabs_converted_to_nbsp(self):
        """验证制表符被转换为四个不换行空格实体。"""
        from src.apps.message.utils.message_util import get_email_content
        msg = self._make_msg(content='col1\tcol2')
        html = get_email_content(msg)
        self.assertIn('&nbsp;&nbsp;&nbsp;&nbsp;', html)

    def test_spaces_converted_to_nbsp(self):
        """验证空格被转换为不换行空格实体。"""
        from src.apps.message.utils.message_util import get_email_content
        msg = self._make_msg(content='hello  world')
        html = get_email_content(msg)
        self.assertIn('&nbsp;', html)

    def test_carriage_return_removed(self):
        """验证回车符 ``\\r`` 被移除。"""
        from src.apps.message.utils.message_util import get_email_content
        msg = self._make_msg(content='line1\r\nline2')
        html = get_email_content(msg)
        self.assertNotIn('\r', html)

    def test_multiple_newlines(self):
        """验证连续换行被转换为 ``<br>`` 标签。"""
        from src.apps.message.utils.message_util import get_email_content
        msg = self._make_msg(content='a\n\nb\n\nc')
        html = get_email_content(msg)
        self.assertIn('<br>', html)


class SendWsMultipleUsersTests(BaseTestCase):
    """``send_ws`` 多用户派发测试。"""

    @patch('src.apps.message.utils.message_util.schedule_message_notify_event')
    def test_send_ws_multiple_users(self, mock_schedule_event):
        """验证向多个用户发送时为每位用户分别调度事件。

        Args:
            mock_schedule_event: ``schedule_message_notify_event`` 的 Mock 对象。
        """
        from src.apps.message.utils.message_util import send_ws
        from src.apps.user_manager.models import User
        user2 = self.create_user('wsuser2', email='ws2@test.com')
        users = User.objects.filter(id__in=[self.admin_user.id, user2.id])
        send_ws(users)
        self.assertEqual(mock_schedule_event.call_count, 2)

    @patch('src.apps.message.utils.message_util.schedule_message_notify_event')
    def test_send_ws_uses_user_id_for_sse_channel(self, mock_schedule_event):
        """验证调度事件的首个参数为目标用户 ID。

        Args:
            mock_schedule_event: ``schedule_message_notify_event`` 的 Mock 对象。
        """
        from src.apps.message.utils.message_util import send_ws
        from src.apps.user_manager.models import User
        users = User.objects.filter(id=self.admin_user.id)
        send_ws(users)
        self.assertEqual(mock_schedule_event.call_args.args[0], self.admin_user.id)

    @patch('src.apps.message.utils.message_util.schedule_message_notify_event')
    def test_send_ws_message_type_newMessage(self, mock_schedule_event):
        """验证默认通知事件类型为 ``newMessage``。

        Args:
            mock_schedule_event: ``schedule_message_notify_event`` 的 Mock 对象。
        """
        from src.apps.message.utils.message_util import send_ws
        from src.apps.user_manager.models import User
        users = User.objects.filter(id=self.admin_user.id)
        send_ws(users)
        self.assertEqual(mock_schedule_event.call_args.args[1], 'newMessage')


class ByUserGetUsernameEdgeCaseTests(SimpleTestCase):
    """``byUserGetUsername`` 边界场景测试。"""

    def _make_user(self, realName=None, userName=None, email=None):
        """构造用于边界测试的模拟用户对象。

        Args:
            realName: 模拟的真实姓名。
            userName: 模拟的用户名。
            email: 模拟的邮箱地址。

        Returns:
            模拟的 ``User`` 实例。
        """
        from src.apps.user_manager.models import User
        user = MagicMock(spec=User)
        user.realName = realName
        user.userName = userName
        user.email = email
        return user

    def test_realName_and_userName_empty(self):
        """验证真实姓名和用户名均为空字符串时回退邮箱。"""
        from src.apps.message.utils.message_util import byUserGetUsername
        user = self._make_user(realName='', userName='', email='test@test.com')
        self.assertEqual(byUserGetUsername(user), 'test@test.com')

    def test_only_realName(self):
        """验证仅设置真实姓名时直接返回该值。"""
        from src.apps.message.utils.message_util import byUserGetUsername
        user = self._make_user(realName='OnlyName', userName=None, email=None)
        self.assertEqual(byUserGetUsername(user), 'OnlyName')

    def test_realName_whitespace(self):
        """验证纯空白真实姓名在真值判断下仍会被原样返回。"""
        from src.apps.message.utils.message_util import byUserGetUsername
        user = self._make_user(realName='  ', userName='fallback', email='e@e.com')
        # 空白字符串为真值，因此会直接返回。
        self.assertEqual(byUserGetUsername(user), '  ')


class SendEmailTests(BaseTestCase):
    """``_send_email`` 与 ``send`` 邮件发送测试。"""

    def _make_msg(self, title='Test', content='Content', name='User', recipient=None):
        """构造用于 SMTP 发送测试的 ``MessageBody`` 对象。

        Args:
            title: 消息标题。
            content: 消息正文。
            name: 收件人展示名称。
            recipient: 可选收件人用户对象；为空时创建 Mock。

        Returns:
            构建完成的 ``MessageBody`` 实例。
        """
        from src.apps.message.models import MessageBody
        from unittest.mock import MagicMock
        from src.apps.user_manager.models import User
        if recipient is None:
            recipient = MagicMock(spec=User)
        return MessageBody(title=title, content=content, name=name, recipient=recipient)

    @patch('src.apps.message.utils.message_util.config')
    @patch('src.apps.message.utils.message_util.smtplib.SMTP_SSL')
    @patch('src.apps.message.utils.message_util.smtplib.SMTP')
    @patch('src.apps.message.utils.message_util.get_email_content', return_value='<html>test</html>')
    def test_send_email_with_ssl(self, mock_content, mock_smtp, mock_smtp_ssl, mock_config):
        """验证启用 SSL 时通过 ``SMTP_SSL`` 发送并关闭连接。

        Args:
            mock_content: ``get_email_content`` 的 Mock 对象。
            mock_smtp: ``smtplib.SMTP`` 的 Mock 对象。
            mock_smtp_ssl: ``smtplib.SMTP_SSL`` 的 Mock 对象。
            mock_config: 配置读取函数的 Mock 对象。
        """
        from src.apps.message.utils.message_util import _send_email
        from src.apps.user_manager.models import User
        from unittest.mock import MagicMock
        from django.db.models import QuerySet

        mock_config_obj = MagicMock()
        mock_config_obj.message.email_ssl = True
        mock_config_obj.message.email_host = 'smtp.test.com'
        mock_config_obj.message.email_port = 465
        mock_config_obj.message.email_username = 'user@test.com'
        mock_config_obj.message.email_password = 'password'
        mock_config_obj.message.email_from_name = 'Test'
        mock_config_obj.message.email_from_address = 'from@test.com'
        mock_config_obj.base.website_name = 'TestSite'
        mock_config.return_value = mock_config_obj

        mock_server = MagicMock()
        mock_smtp_ssl.return_value = mock_server

        user = MagicMock(spec=User)
        user.email = 'to@test.com'
        user.realName = 'TestUser'
        user.userName = 'testuser'
        users = MagicMock(spec=QuerySet)
        users.__iter__ = MagicMock(return_value=iter([user]))

        msg = self._make_msg()
        _send_email(msg, users)
        mock_smtp_ssl.assert_called_once()
        mock_server.login.assert_called_once()
        mock_server.send_message.assert_called_once()
        mock_server.quit.assert_called_once()

    @patch('src.apps.message.utils.message_util.config')
    @patch('src.apps.message.utils.message_util.smtplib.SMTP')
    @patch('src.apps.message.utils.message_util.get_email_content', return_value='<html>test</html>')
    def test_send_email_without_ssl(self, mock_content, mock_smtp, mock_config):
        """验证未启用 SSL 时通过 ``SMTP`` 发送邮件。

        Args:
            mock_content: ``get_email_content`` 的 Mock 对象。
            mock_smtp: ``smtplib.SMTP`` 的 Mock 对象。
            mock_config: 配置读取函数的 Mock 对象。
        """
        from src.apps.message.utils.message_util import _send_email
        from src.apps.user_manager.models import User
        from unittest.mock import MagicMock
        from django.db.models import QuerySet

        mock_config_obj = MagicMock()
        mock_config_obj.message.email_ssl = False
        mock_config_obj.message.email_host = 'smtp.test.com'
        mock_config_obj.message.email_port = 587
        mock_config_obj.message.email_username = 'user@test.com'
        mock_config_obj.message.email_password = 'password'
        mock_config_obj.message.email_from_name = ''
        mock_config_obj.message.email_from_address = 'from@test.com'
        mock_config_obj.base.website_name = 'TestSite'
        mock_config.return_value = mock_config_obj

        mock_server = MagicMock()
        mock_smtp.return_value = mock_server

        user = MagicMock(spec=User)
        user.email = 'to@test.com'
        user.realName = 'TestUser'
        user.userName = 'testuser'
        users = MagicMock(spec=QuerySet)
        users.__iter__ = MagicMock(return_value=iter([user]))

        msg = self._make_msg()
        _send_email(msg, users)
        mock_smtp.assert_called_once()
        mock_server.send_message.assert_called_once()

    @patch('src.apps.message.utils.message_util.config')
    @patch('src.apps.message.utils.message_util.smtplib.SMTP_SSL')
    @patch('src.apps.message.utils.message_util.get_email_content', return_value='<html>test</html>')
    def test_send_email_smtp_data_error(self, mock_content, mock_smtp_ssl, mock_config):
        """验证 ``SMTPDataError`` 会向外传播。

        Args:
            mock_content: ``get_email_content`` 的 Mock 对象。
            mock_smtp_ssl: ``smtplib.SMTP_SSL`` 的 Mock 对象。
            mock_config: 配置读取函数的 Mock 对象。
        """
        import smtplib
        from src.apps.message.utils.message_util import _send_email
        from src.apps.user_manager.models import User
        from unittest.mock import MagicMock
        from django.db.models import QuerySet

        mock_config_obj = MagicMock()
        mock_config_obj.message.email_ssl = True
        mock_config_obj.message.email_host = 'smtp.test.com'
        mock_config_obj.message.email_port = 465
        mock_config_obj.message.email_username = 'user@test.com'
        mock_config_obj.message.email_password = 'password'
        mock_config_obj.message.email_from_name = 'Test'
        mock_config_obj.message.email_from_address = 'from@test.com'
        mock_config_obj.base.website_name = 'TestSite'
        mock_config.return_value = mock_config_obj

        mock_server = MagicMock()
        mock_server.send_message.side_effect = smtplib.SMTPDataError(550, b'Error')
        mock_smtp_ssl.return_value = mock_server

        user = MagicMock(spec=User)
        user.email = 'to@test.com'
        user.realName = 'TestUser'
        user.userName = 'testuser'
        users = MagicMock(spec=QuerySet)
        users.__iter__ = MagicMock(return_value=iter([user]))

        msg = self._make_msg()
        with self.assertRaises((smtplib.SMTPDataError, TypeError)):
            _send_email(msg, users)

    @patch('src.apps.message.utils.message_util.config')
    def test_send_email_both_name_and_address(self, mock_config):
        """验证同时配置发件人名称与地址时可正常发送。

        Args:
            mock_config: 配置读取函数的 Mock 对象。
        """
        from src.apps.message.utils.message_util import _send_email
        mock_config_obj = MagicMock()
        mock_config_obj.message.email_ssl = True
        mock_config_obj.message.email_host = 'smtp.test.com'
        mock_config_obj.message.email_port = 465
        mock_config_obj.message.email_username = 'user@test.com'
        mock_config_obj.message.email_password = 'password'
        mock_config_obj.message.email_from_name = 'MyApp'
        mock_config_obj.message.email_from_address = 'noreply@test.com'
        mock_config_obj.base.website_name = 'TestSite'
        mock_config.return_value = mock_config_obj

        with patch('src.apps.message.utils.message_util.smtplib.SMTP_SSL') as mock_smtp_ssl:
            mock_server = MagicMock()
            mock_smtp_ssl.return_value = mock_server
            with patch('src.apps.message.utils.message_util.get_email_content', return_value='<html></html>'):
                from src.apps.user_manager.models import User
                from unittest.mock import MagicMock as M
                from django.db.models import QuerySet
                user = M(spec=User)
                user.email = 'to@test.com'
                user.realName = 'U'
                user.userName = 'u'
                users = M(spec=QuerySet)
                users.__iter__ = MagicMock(return_value=iter([user]))

                msg = self._make_msg()
                _send_email(msg, users)
                mock_server.send_message.assert_called_once()

    @patch('src.apps.message.utils.message_util.config')
    @patch('src.apps.message.utils.message_util.smtplib.SMTP')
    def test_send_email_quits_on_login_failure(self, mock_smtp, mock_config):
        """验证登录失败后仍会调用 ``quit`` 关闭 SMTP 连接。

        Args:
            mock_smtp: ``smtplib.SMTP`` 的 Mock 对象。
            mock_config: 配置读取函数的 Mock 对象。
        """
        from src.apps.message.utils.message_util import _send_email
        from django.db.models import QuerySet

        mock_config_obj = MagicMock()
        mock_config_obj.message.email_ssl = False
        mock_config_obj.message.email_host = 'smtp.test.com'
        mock_config_obj.message.email_port = 587
        mock_config_obj.message.email_username = 'user@test.com'
        mock_config_obj.message.email_password = 'password'
        mock_config_obj.message.email_from_name = ''
        mock_config_obj.message.email_from_address = 'from@test.com'
        mock_config_obj.base.website_name = 'TestSite'
        mock_config.return_value = mock_config_obj

        mock_server = MagicMock()
        mock_server.login.side_effect = smtplib.SMTPAuthenticationError(535, b'bad')
        mock_smtp.return_value = mock_server

        user = MagicMock()
        user.email = 'to@test.com'
        user.realName = 'TestUser'
        user.userName = 'testuser'
        users = MagicMock(spec=QuerySet)
        users.__iter__ = MagicMock(return_value=iter([user]))

        with self.assertRaises(smtplib.SMTPAuthenticationError):
            _send_email(self._make_msg(), users)

        mock_server.quit.assert_called_once()

    @patch('src.apps.message.utils.message_util.selected_message_channel_ids')
    @patch('src.apps.message.utils.message_util._message_to_database')
    @patch('src.apps.message.utils.message_util._send_email')
    def test_send_preserves_original_timeout_context(self, mock_send_email, mock_message_to_db, mock_channels):
        """验证超时转换为 ``TimeoutError`` 时保留原始异常链。

        Args:
            mock_send_email: ``_send_email`` 的 Mock 对象。
            mock_message_to_db: ``_message_to_database`` 的 Mock 对象。
            mock_channels: ``selected_message_channel_ids`` 的 Mock 对象。
        """
        from src.apps.message.channels import EMAIL_CHANNEL_ID
        from src.apps.message.models import MessageBody
        from src.apps.message.utils.message_util import send
        from src.apps.user_manager.models import User

        mock_channels.return_value = [EMAIL_CHANNEL_ID]
        mock_message_to_db.return_value = User.objects.filter(id=self.admin_user.id)
        original = smtplib.SMTPException('timed out')
        mock_send_email.side_effect = original

        with self.assertRaises(TimeoutError) as ctx:
            send(MessageBody(title='T', content='C', recipient=self.admin_user))

        self.assertIs(ctx.exception.__cause__, original)


class MessageRealtimeRouteTests(SimpleTestCase):
    """消息实时推送路由回归测试。"""

    def test_message_websocket_route_is_removed(self):
        """验证旧的 ``ws/message`` WebSocket 路由已移除。"""
        from Tenon.routing import websocket_urlpatterns

        paths = {str(pattern.pattern) for pattern in websocket_urlpatterns}

        self.assertNotIn('ws/message', paths)


class GetWeekExtendedTests(SimpleTestCase):
    """``_get_week`` 返回格式扩展测试。"""

    def test_returns_string(self):
        """验证返回类型为字符串。"""
        from src.apps.message.utils.message_util import _get_week
        result = _get_week()
        self.assertIsInstance(result, str)

    def test_lowercase(self):
        """验证返回值全部为小写字母。"""
        from src.apps.message.utils.message_util import _get_week
        result = _get_week()
        self.assertEqual(result, result.lower())


class _TestMessageChannelPlugin:
    """用于测试消息渠道适配器的示例插件实现。"""

    plugin_id = 'message-test-channel'
    plugin_name = '测试消息渠道'
    version = '1.0.0'
    author = 'tests'
    description = '测试消息渠道'

    def __init__(self, channel_id='test_hook_channel', configured=True):
        """初始化测试渠道插件实例。

        Args:
            channel_id: 暴露的测试渠道 ID。
            configured: 渠道是否标记为已完成配置。
        """
        self.channel_id = channel_id
        self.configured = configured
        self.sent_payloads = []
        self.context = None

    def set_context(self, context):
        """注入插件运行时上下文。

        Args:
            context: 插件上下文实例。
        """
        self.context = context

    def plugin_message_channel(self, payload=None):
        """模拟消息渠道 Hook 的描述与发送处理。

        Args:
            payload: 插件 Hook 请求载荷字典。

        Returns:
            渠道描述字典或发送结果字典。
        """
        payload = payload or {}
        if payload.get('action') == 'send':
            self.sent_payloads.append(payload)
            return {'ok': True}
        return {
            'id': self.channel_id,
            'name': '测试 Hook 渠道',
            'plugin_id': self.plugin_id,
            'description': '测试用插件 Hook 渠道',
            'enabled': True,
            'configured': self.configured,
            'order': 99,
        }


class MessageChannelAdapterTests(BaseTestCase):
    """插件消息渠道注册与投递适配测试。"""

    def setUp(self):
        """重置插件注册表并登记测试结束清理。"""
        super().setUp()
        from src.apps.plugin.core.registry import PluginRegistry

        PluginRegistry.reset()
        self.addCleanup(PluginRegistry.reset)

    def _register_channel_plugin(self, status='enabled', channel_id='test_hook_channel', configured=True):
        """创建并向 ``PluginRegistry`` 注册测试消息渠道插件。

        Args:
            status: 插件启用状态。
            channel_id: 注册的测试渠道 ID。
            configured: 渠道是否已配置。

        Returns:
            注册后的 ``_TestMessageChannelPlugin`` 实例。
        """
        from src.apps.plugin.base import PluginContext
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry
        from src.apps.plugin.models import Plugin

        Plugin.objects.update_or_create(
            name='message-test-channel',
            defaults={
                'version': '1.0.0',
                'directory_name': 'message-test-channel',
                'manifest': {'id': 'message-test-channel', 'name': '测试消息渠道', 'version': '1.0.0'},
                'status': status,
                'permissions': ['plugin.hook'],
                'approved_permissions': ['plugin.hook'],
            },
        )
        registry = PluginRegistry()
        plugin = _TestMessageChannelPlugin(channel_id=channel_id, configured=configured)
        context = PluginContext(
            plugin.plugin_id,
            EventBus(),
            registry,
            ['plugin.hook'],
            '/tmp/message-test-channel',
            sandbox_disabled=True,
        )
        plugin.set_context(context)
        registry.register_plugin(plugin, context)
        registry.register_plugin_hook(plugin.plugin_id, 'message_channel', plugin.plugin_message_channel)
        return plugin

    def _set_message_channels(self, channels):
        """更新系统配置中的默认消息发送渠道列表。

        Args:
            channels: 目标渠道 ID 列表。
        """
        from django.apps import apps

        app_setting = apps.get_app_config('setting')
        config = app_setting.get_config_entity()
        config.message.message_send_type.set(channels)
        app_setting.update_config(config)

    def test_setting_schema_includes_registered_plugin_channel(self):
        """验证系统设置 Schema 包含已注册的插件消息渠道选项。"""
        self._register_channel_plugin()
        self.auth_client()

        resp = self.client.get('/api/settings/schema')

        self.assertEqual(resp.status_code, 200)
        field = resp.json()['data']['sections']['message']['message_send_type']
        values = [item['value'] for item in field['ui']['options']]
        self.assertIn('site', values)
        self.assertIn('email', values)
        self.assertIn('test_hook_channel', values)
        self.assertTrue(field['ui']['component_props']['multiple'])

    def test_disabled_plugin_channel_is_not_available(self):
        """验证已禁用插件暴露的消息渠道不会出现在可用选项中。"""
        self._register_channel_plugin(status='disabled')

        from src.apps.message.channels import get_message_channel_options

        values = [item['value'] for item in get_message_channel_options()]
        self.assertNotIn('test_hook_channel', values)

    @patch('src.apps.message.utils.message_util.schedule_message_notify_event')
    def test_send_uses_plugin_channel_without_creating_site_message(self, mock_schedule_event):
        """验证仅选插件渠道时只调用插件 Hook 而不写入站内信。

        Args:
            mock_schedule_event: ``schedule_message_notify_event`` 的 Mock 对象。
        """
        plugin = self._register_channel_plugin()
        self._set_message_channels(['test_hook_channel'])

        from src.apps.message.models import MessageBody, UserMessage
        from src.apps.message.utils.message_util import send

        result = send(MessageBody(title='Hook标题', content='Hook内容', recipient=self.admin_user))

        self.assertEqual(list(result), [self.admin_user])
        self.assertFalse(UserMessage.objects.filter(user=self.admin_user, message__title='Hook标题').exists())
        self.assertEqual(len(plugin.sent_payloads), 1)
        self.assertEqual(plugin.sent_payloads[0]['message']['title'], 'Hook标题')
        mock_schedule_event.assert_not_called()

    def test_unknown_message_channel_rejected_by_config_validation(self):
        """验证配置校验拒绝未注册的未知消息渠道。"""
        from src.apps.setting.util.Config import dictToConfig

        _config, errors = dictToConfig({'message': {'message_send_type': ['missing-channel']}})

        self.assertTrue(errors)
        self.assertEqual(errors[0].field, 'message_send_type')
