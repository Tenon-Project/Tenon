"""管理员外发通知失败反馈和授权边界回归。"""
from unittest.mock import patch

from src.apps.message.models import Message
from src.tests.base import TransactionBaseTestCase


class MessageDeliverySecurityTests(TransactionBaseTestCase):
    """在真实事务提交路径上验证 API 失败和权限隔离。"""

    def test_queue_failure_returns_sanitized_service_unavailable(self) -> None:
        """队列失败不能回报成功或把内部凭据返回客户端。"""
        self.auth_client()
        with patch('src.apps.message.tasks.TaskQueue.enqueue', side_effect=RuntimeError('redis://secret@internal:6379')):
            response = self.client.post('/api/messages/send', {
                'targetType': 'users', 'userIds': [self.admin_user.id],
                'title': '通知', 'content': '正文', 'channels': ['email'],
            }, format='json')
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()['code'], 'MESSAGE_DELIVERY_UNAVAILABLE')
        self.assertNotIn('secret', str(response.json()))
        self.assertNotIn('internal', str(response.json()))
        self.assertFalse(Message.objects.filter(title='通知').exists())

    def test_ordinary_user_cannot_enqueue_admin_notifications(self) -> None:
        """普通用户无权借发送接口触发后台邮件任务。"""
        self.auth_client(self.regular_token)
        with patch('src.apps.message.tasks.TaskQueue.enqueue') as enqueue:
            response = self.client.post('/api/messages/send', {
                'targetType': 'users', 'userIds': [self.admin_user.id],
                'title': '越权通知', 'content': '正文', 'channels': ['email'],
            }, format='json')
        self.assertEqual(response.status_code, 403)
        enqueue.assert_not_called()

    def test_partial_enqueue_reports_submitted_and_failed_channels(self) -> None:
        """部分入队不能当作全部失败，响应指明可重试渠道。"""
        self.auth_client()
        with patch('src.apps.message.tasks.TaskQueue.enqueue', side_effect=['queued-email', RuntimeError('internal failure')]):
            response = self.client.post('/api/messages/send', {
                'targetType': 'users', 'userIds': [self.admin_user.id],
                'title': '通知', 'content': '正文', 'channels': ['email', 'sms'],
            }, format='json')
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()['code'], 'MESSAGE_DELIVERY_PARTIAL')
        self.assertEqual(response.json()['data'], {'submittedChannels': ['email'], 'failedChannels': ['sms']})
