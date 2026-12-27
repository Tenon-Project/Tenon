"""外部邮件投递的持久幂等、认领与失败传播测试。"""
from datetime import timedelta
import uuid
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from django.core.cache import cache
from django.test import TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from src.apps.message.models import MessageChannelDelivery
from src.apps.message.models import Message
from src.apps.message.tasks import (
    _claim_user_delivery,
    _complete_user_delivery,
    _deliver_email_via_plugin_or_host,
    _release_user_delivery,
    deliver_external_channels_task,
    enqueue_external_channel_delivery,
)
from src.apps.user_manager.models import User


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
class MessageDeliveryTests(TestCase):
    """不依赖外部 SMTP 或 Redis 的投递状态测试。"""

    def setUp(self) -> None:
        """准备两个合法收件人。"""
        self.users = [
            User.objects.create(userName='delivery_a', email='a@example.com', passwordSalt=uuid.uuid4().hex),
            User.objects.create(userName='delivery_b', email='b@example.com', passwordSalt=uuid.uuid4().hex),
        ]
        self.message = SimpleNamespace(id=None, title='通知', content='正文')

    def test_host_and_plugin_retry_survive_cache_loss_and_late_replay(self) -> None:
        """两种提供者部分失败后仅重试失败者，完成记录不随缓存丢失。"""
        for provider in (None, 'message-smtp'):
            for message_id in (None, 42):
                with self.subTest(provider=provider, message_id=message_id):
                    MessageChannelDelivery.objects.all().delete()
                    self.message.id = message_id
                    delivered: list[str] = []
                    failed = False

                    def send_to(address: str) -> None:
                        """让第二个收件人仅在首次发送时失败。

                        Args:
                            address: 收件人邮箱地址。

                        Raises:
                            RuntimeError: 模拟第二个收件人的首次临时失败。
                        """
                        nonlocal failed
                        if address == 'b@example.com' and not failed:
                            failed = True
                            raise RuntimeError('temporary failure')
                        delivered.append(address)

                    def plugin_send(_actor: str, _plugin: str, _hook: str, payload: dict) -> dict:
                        """模拟单收件人插件投递。

                        Args:
                            _actor: 触发者标识。
                            _plugin: 插件标识。
                            _hook: Hook 名称。
                            payload: 插件投递载荷字典。

                        Returns:
                            表示投递结果的字典。
                        """
                        try:
                            send_to(payload['recipients'][0]['email'])
                        except RuntimeError:
                            return {'ok': False, 'error': 'temporary failure'}
                        return {'ok': True}

                    smtp = MagicMock()
                    smtp.send_message.side_effect = lambda mime: send_to(str(mime['To']))
                    config = SimpleNamespace(message=SimpleNamespace(
                        email_host='smtp.example', email_port=25, email_ssl=False,
                        email_username='sender', email_password='secret',
                        email_from_address='sender@example.com', email_from_name='',
                    ))

                    def build_payload(_message: object, users: list, **_kwargs: object) -> dict:
                        """保留真实函数使用的模板和收件人结构。

                        Args:
                            _message: 消息对象。
                            users: 收件人用户列表。
                            **_kwargs: 忽略的附加关键字参数。

                        Returns:
                            模拟的插件投递载荷字典。
                        """
                        return {'template': {'rendered_html': '<p>通知</p>'},
                                'recipients': [{'email': user.email} for user in users]}

                    with patch('src.apps.message.channels.get_enabled_smtp_plugin_id', return_value=provider), \
                         patch('src.apps.message.channels.build_plugin_delivery_payload', side_effect=build_payload), \
                         patch('src.apps.plugin.core.registry.PluginRegistry.trigger_plugin_hook', side_effect=plugin_send), \
                         patch('src.apps.message.tasks.apps.get_app_config', return_value=SimpleNamespace(get_config=lambda: config)), \
                         patch('src.apps.message.tasks.smtplib.SMTP', return_value=smtp):
                        kwargs = dict(message_obj=self.message, users=self.users, template_key='', variables={}, delivery_id='stable-delivery')
                        with self.assertRaises(RuntimeError):
                            _deliver_email_via_plugin_or_host(**kwargs)
                        self.assertEqual(MessageChannelDelivery.objects.filter(delivered_at__isnull=False).count(), 1)
                        cache.clear()
                        _deliver_email_via_plugin_or_host(**kwargs)
                        with patch('src.apps.message.tasks.timezone.now', return_value=timezone.now() + timedelta(days=2)):
                            _deliver_email_via_plugin_or_host(**kwargs)
                    self.assertEqual(delivered, ['a@example.com', 'b@example.com'])
                    self.assertEqual(MessageChannelDelivery.objects.filter(delivered_at__isnull=False).count(), 2)

    def test_active_claim_blocks_duplicate_and_expired_claim_recovers(self) -> None:
        """并行认领被拒，过期认领可恢复且旧持有者不能确认完成。"""
        uid = self.users[0].id
        token = _claim_user_delivery('email', 'd:claim', uid)
        with self.assertRaises(RuntimeError):
            _claim_user_delivery('email', 'd:claim', uid)
        MessageChannelDelivery.objects.update(claim_expires_at=timezone.now() - timedelta(seconds=1))
        replacement = _claim_user_delivery('email', 'd:claim', uid)
        with self.assertRaises(RuntimeError):
            _complete_user_delivery(token)
        _complete_user_delivery(replacement)
        self.assertIsNone(_claim_user_delivery('email', 'd:claim', uid))

    def test_release_is_scoped_to_claim_and_recipient(self) -> None:
        """释放一个收件人的认领不会影响另一个。"""
        first = _claim_user_delivery('email', 'd:claim', self.users[0].id)
        second = _claim_user_delivery('email', 'd:claim', self.users[1].id)
        _release_user_delivery(first)
        self.assertIsNotNone(_claim_user_delivery('email', 'd:claim', self.users[0].id))
        self.assertTrue(MessageChannelDelivery.objects.filter(claim_token=second).exists())

    def test_missing_scope_refuses_delivery(self) -> None:
        """没有稳定标识时禁止无幂等保护发送。"""
        with self.assertRaises(ValueError):
            _deliver_email_via_plugin_or_host(message_obj=self.message, users=self.users, template_key='', variables={})

    def test_enqueue_assigns_stable_distinct_delivery_identifiers(self) -> None:
        """任务载荷保留投递 ID，不同通知互不去重。"""
        with patch('src.apps.message.tasks.TaskQueue.enqueue', return_value='task') as enqueue:
            for _ in range(2):
                enqueue_external_channel_delivery(channel_ids=['email'], recipient_ids=[self.users[0].id])
        identifiers = [call.args[2]['delivery_id'] for call in enqueue.call_args_list]
        self.assertEqual(len(set(identifiers)), 2)
        self.assertTrue(all(identifiers))

    def test_deleted_site_message_does_not_change_retry_scope(self) -> None:
        """原站内消息删除后重试继续使用原有回执，已完成回执的收件人不被重复发送。"""
        message = Message.objects.create(title='通知', content='正文')
        scope = f'm:{message.id}'
        token = _claim_user_delivery('email', scope, self.users[0].id)
        _complete_user_delivery(token)
        payload = {'message_id': message.id, 'delivery_id': 'stable', 'recipient_ids': [self.users[0].id], 'channel_ids': ['email']}
        message.delete()
        with patch('src.apps.message.channels.get_enabled_smtp_plugin_id', return_value='message-smtp'), \
                patch('src.apps.plugin.core.registry.PluginRegistry.trigger_plugin_hook') as send_hook:
            self.assertTrue(deliver_external_channels_task(payload)['ok'])
        send_hook.assert_not_called()
        self.assertEqual(
            MessageChannelDelivery.objects.filter(
                scope_id=scope, channel_id='email', delivered_at__isnull=False
            ).count(),
            1,
        )


class MessageDeliveryConcurrencyTests(TransactionTestCase):
    """独立连接同时认领同一收件人的数据库测试。"""

    def test_only_one_connection_claims_recipient(self) -> None:
        """同一未完成回执最多被一个连接认领。"""
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from django.db import OperationalError, close_old_connections

        user = User.objects.create(userName='concurrent_delivery', email='claim@example.com', passwordSalt=uuid.uuid4().hex)
        MessageChannelDelivery.objects.create(scope_id='d:concurrent', channel_id='email', recipient=user)
        barrier = Barrier(2)

        def claim() -> object:
            """在独立数据库连接上同时尝试认领。

            Returns:
                认领成功返回 UUID 令牌，发生竞争冲突或数据库锁错误时返回 ``None``。
            """
            close_old_connections()
            try:
                barrier.wait(timeout=5)
                return _claim_user_delivery('email', 'd:concurrent', user.id)
            except (RuntimeError, OperationalError):
                return None
            finally:
                close_old_connections()

        with ThreadPoolExecutor(max_workers=2) as executor:
            claims = list(executor.map(lambda _index: claim(), range(2)))
        self.assertEqual(sum(token is not None for token in claims), 1)
        self.assertEqual(MessageChannelDelivery.objects.exclude(claim_token=None).count(), 1)
