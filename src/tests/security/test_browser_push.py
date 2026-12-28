"""浏览器推送的账户隔离、网络边界、加密及撤销回归。"""
from base64 import urlsafe_b64encode
from unittest.mock import patch
import json
import socket

import http_ece
import jwt
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.test import SimpleTestCase

from src.apps.message.models import BrowserPushSubscription, Message, MessageChannelDelivery, UserMessage
from src.apps.message.services import browser_push
from src.apps.message.services.notification_service import NotificationService
from src.apps.message.tasks import browser_push_deliver_task, browser_push_fanout_task
from src.tests.base import BaseTestCase


def b64(data):
    """URL 安全 Base64 编码并去掉末尾填充。"""
    return urlsafe_b64encode(data).decode().rstrip("=")


def payload(endpoint="https://fcm.googleapis.com/fcm/send/test-subscription"):
    """生成一对接收密钥与推送订阅载荷。"""
    receiver = ec.generate_private_key(ec.SECP256R1())
    auth = b"0123456789abcdef"
    point = receiver.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    data = {"endpoint": endpoint, "p256dh": b64(point), "auth": b64(auth), "applicationKey": browser_push.public_key()}
    return data, receiver, auth


class BrowserPushNetworkTests(SimpleTestCase):
    """浏览器推送的保留队列、端点校验与网络边界测试。"""

    def test_browser_push_queue_and_host_handlers_are_not_plugin_callable(self):
        """推送保留队列与宿主任务不可被插件调用。"""
        from src.apps.plugin.core.worker_port import require_reserved_worker_queue_access
        for queue, task in [
            ("message-browser-push", "example.some_task"),
            (" message-browser-push:claimed ", "example.some_task"),
            ("default", "message.browser_push_fanout"),
            ("default", " message.browser_push_fanout "),
            ("plugin-scheduler", "message.browser_push_deliver"),
        ]:
            with self.subTest(queue=queue, task=task), self.assertRaises(PermissionError):
                require_reserved_worker_queue_access("example", queue, task)
        require_reserved_worker_queue_access("example", "default", "example.some_task")

    def test_reject_non_provider_and_non_https_endpoints(self):
        """拒绝非官方推送域、非 HTTPS、内网与解析陷阱端点。"""
        for endpoint in [
            "http://fcm.googleapis.com/fcm/send/a", "https://127.0.0.1/a", "https://169.254.169.254/a",
            "https://fcm.googleapis.com.evil.example/a", "https://fcm.googleapis.com@localhost/a",
            "https://fcm.googleapis.com:8443/a", "https://fcm.googleapis.com/a#x",
            "https://fcm.googleapis.com\\@evil.example/a", "https://fcm.googleapis.com\n/a",
            "https://evil.example/a", "https://push.apple.com.evil.net/a",
        ]:
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                browser_push.validate_endpoint(endpoint)

    def test_accept_official_endpoints(self):
        """官方推送服务商端点原样通过校验。"""
        for endpoint in ["https://fcm.googleapis.com/fcm/send/a", "https://updates.push.services.mozilla.com/wpush/v2/a",
                         "https://web.push.apple.com/a", "https://wns2.notify.windows.com/w/?token=a"]:
            self.assertEqual(browser_push.validate_endpoint(endpoint), endpoint)

    def test_requires_valid_p256_and_auth(self):
        """非法长度的 p256dh 或 auth 被拒绝。"""
        data, _, _ = payload()
        browser_push.validate_subscription(data["endpoint"], data["p256dh"], data["auth"])
        for p256, auth in [(b64(b"\4" + b"\0" * 64), data["auth"]), (data["p256dh"], "bad")]:
            with self.assertRaises(ValueError):
                browser_push.validate_subscription(data["endpoint"], p256, auth)

    def test_denies_private_resolution_and_redirects(self):
        """解析到私网地址即拒绝，且禁用重定向与代理环境。"""
        with browser_push._PushSession() as session:
            with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", ("127.0.0.1", 443))]), \
                 patch.object(requests.Session, "post") as post:
                with self.assertRaises(ValueError):
                    session.post("https://fcm.googleapis.com/fcm/send/a")
                post.assert_not_called()
            with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", ("8.8.8.8", 443))]), \
                 patch.object(requests.Session, "post") as post:
                session.post("https://fcm.googleapis.com/fcm/send/a", allow_redirects=True)
                self.assertIs(post.call_args.kwargs["allow_redirects"], False)
                self.assertIs(post.call_args.kwargs["verify"], True)
                self.assertFalse(session.trust_env)

    def test_operator_opt_in_tun_allows_only_benchmark_fake_ip(self):
        """运维显式开启 TUN 后仅放行基准 Fake-IP，其余私网仍拒绝。"""
        with browser_push._PushSession() as session, patch.dict("os.environ", {"TENON_WEB_PUSH_TRUSTED_TUN_FAKE_IP": "1"}):
            with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", ("198.18.2.143", 443))]), patch.object(requests.Session, "post") as post:
                session.post("https://fcm.googleapis.com/fcm/send/a")
                self.assertIs(post.call_args.kwargs["verify"], True)
                self.assertIs(post.call_args.kwargs["allow_redirects"], False)
            for host in ("127.0.0.1", "192.168.1.1", "169.254.169.254", "10.0.0.1"):
                with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", (host, 443))]), patch.object(requests.Session, "post") as post:
                    with self.assertRaises(ValueError):
                        session.post("https://fcm.googleapis.com/fcm/send/a")
                    post.assert_not_called()

    def test_real_encrypted_payload_and_vapid(self):
        """真实加密载荷可被接收方解密，VAPID JWT 声明完整。"""
        data, receiver, auth = payload()
        digest = browser_push.endpoint_hash(data["endpoint"])
        subscription = BrowserPushSubscription(user_id=1, endpoint_hash=digest, application_key=data["applicationKey"],
            credentials_ciphertext=browser_push._encrypt_credentials(1, digest, data["applicationKey"],
                                                                     data["endpoint"], data["p256dh"], data["auth"]))
        response = requests.Response()
        response.status_code = 201
        response._content = b""
        with patch.object(browser_push._PushSession, "post", return_value=response) as post:
            self.assertEqual(browser_push.push_to_subscription(subscription, 123), 201)
        args = post.call_args.kwargs
        headers = args["headers"]
        self.assertEqual(headers["content-encoding"], "aes128gcm")
        token = headers["Authorization"].split("t=", 1)[1].split(",", 1)[0]
        public_key = browser_push._private_key().public_key()
        claims = jwt.decode(token, public_key, algorithms=["ES256"], audience="https://fcm.googleapis.com")
        self.assertIn("exp", claims)
        decrypted = http_ece.decrypt(args["data"], private_key=receiver, auth_secret=auth, version="aes128gcm")
        self.assertEqual(json.loads(decrypted), {"version": 1, "messageId": "123"})


class BrowserPushSecurityTests(BaseTestCase):
    """浏览器推送订阅接口的账户隔离与投递安全测试。"""

    route = "/api/messages/browser-push"

    def setup_subscription(self, user_id, endpoint=None):
        """为指定用户登记一条推送订阅并返回订阅行。"""
        data, _, _ = payload(endpoint or f"https://fcm.googleapis.com/fcm/send/u{user_id}")
        digest = browser_push.subscribe(user_id=user_id, endpoint=data["endpoint"], p256dh=data["p256dh"],
                                        auth=data["auth"], application_key=data["applicationKey"])
        return BrowserPushSubscription.objects.get(endpoint_hash=digest)

    def test_authenticated_current_user_only_and_idempotent(self):
        """订阅仅限当前登录用户，重复提交幂等且凭据加密落库。"""
        self.assertIn(self.client.get(self.route).status_code, (401, 403))
        data, _, _ = payload()
        self.auth_client(self.regular_token)
        for _ in range(2):
            result = self.client.post(self.route, data, format="json")
            self.assertEqual(result.status_code, 200, result.json())
        digest = result.json()["data"]["endpointHash"]
        self.assertEqual(BrowserPushSubscription.objects.count(), 1)
        saved = BrowserPushSubscription.objects.get(endpoint_hash=digest)
        self.assertTrue(saved.credentials_ciphertext.startswith("enc:v2:"))
        self.assertNotIn(data["endpoint"], saved.credentials_ciphertext)
        self.assertEqual(browser_push._decrypt_credentials(saved)["endpoint"], data["endpoint"])
        config = self.client.get(self.route).json()["data"]
        self.assertEqual(config["subscriptionHashes"], [digest])
        self.assertNotIn(data["endpoint"], json.dumps(config))
        self.assertNotIn(data["auth"], json.dumps(config))
        self.auth_client(self.admin_token)
        self.assertEqual(self.client.get(self.route).json()["data"]["subscriptionHashes"], [])
        self.assertEqual(self.client.post(self.route, data, format="json").status_code, 409)
        self.client.delete(self.route, {"endpointHash": digest}, format="json")
        self.assertTrue(BrowserPushSubscription.objects.filter(endpoint_hash=digest, user=self.regular_user).exists())
        self.auth_client(self.regular_token)
        self.assertEqual(self.client.delete(self.route, {"endpointHash": digest}, format="json").status_code, 200)
        self.assertEqual(BrowserPushSubscription.objects.count(), 0)

    def test_opt_in_preview_is_per_browser_and_legacy_subscriptions_remain_private(self):
        """预览开关按浏览器订阅独立，旧订阅保持私密。"""
        sub = self.setup_subscription(self.regular_user.id)
        other = self.setup_subscription(self.admin_user.id)
        self.assertFalse(sub.show_preview)
        self.auth_client(self.regular_token)
        self.assertEqual(self.client.get(self.route).json()["data"]["previewSubscriptionHashes"], [])
        result = self.client.patch(self.route, {"endpointHash": sub.endpoint_hash, "showPreview": True}, format="json")
        self.assertEqual(result.status_code, 200, result.json())
        self.assertEqual(result.json()["data"]["previewSubscriptionHashes"], [sub.endpoint_hash])
        self.assertEqual(self.client.patch(self.route, {"endpointHash": other.endpoint_hash, "showPreview": True}, format="json").status_code, 404)
        other.refresh_from_db()
        self.assertFalse(other.show_preview)
        self.assertEqual(self.client.patch(self.route, {"endpointHash": sub.endpoint_hash, "showPreview": False, "userId": self.admin_user.id}, format="json").status_code, 400)
        self.assertEqual(self.client.patch(self.route, {"endpointHash": sub.endpoint_hash, "showPreview": False}, format="json").status_code, 200)
        sub.refresh_from_db()
        self.assertFalse(sub.show_preview)

    def test_preview_payload_is_encrypted_recipient_scoped_plain_text_and_bounded(self):
        """预览载荷加密、仅收件人可见、去 HTML 且长度受限。"""
        data, receiver, auth = payload()
        self.auth_client(self.regular_token)
        result = self.client.post(self.route, {**data, "showPreview": True}, format="json")
        self.assertEqual(result.status_code, 200)
        sub = BrowserPushSubscription.objects.get(endpoint_hash=result.json()["data"]["endpointHash"])
        self.assertTrue(sub.show_preview)
        message = Message.objects.create(title="<b>训练完成</b>", content="<p>任务成功 &amp; 已保存</p>" + "长" * 500)
        UserMessage.objects.create(user=self.regular_user, message=message)
        response = requests.Response()
        response.status_code = 201
        response._content = b""
        with patch.object(browser_push._PushSession, "post", return_value=response) as post:
            self.assertEqual(browser_push.push_to_subscription(sub, message.id), 201)
        encrypted = post.call_args.kwargs["data"]
        self.assertNotIn("训练完成".encode(), encrypted)
        result = json.loads(http_ece.decrypt(encrypted, private_key=receiver, auth_secret=auth, version="aes128gcm"))
        self.assertEqual(result["version"], 2)
        self.assertEqual(result["title"], "训练完成")
        self.assertTrue(result["body"].startswith("任务成功 & 已保存"))
        self.assertLessEqual(len(result["body"]), 360)
        other = Message.objects.create(title="other secret", content="other account content")
        UserMessage.objects.create(user=self.admin_user, message=other)
        self.assertEqual(json.loads(browser_push.push_payload(sub, other.id)), {"version": 1, "messageId": str(other.id)})
        self.client.patch(self.route, {"endpointHash": sub.endpoint_hash, "showPreview": False}, format="json")
        sub.refresh_from_db()
        self.assertEqual(json.loads(browser_push.push_payload(sub, message.id)), {"version": 1, "messageId": str(message.id)})

    def test_cancel_all_is_scoped_and_unknown_fields_rejected(self):
        """全量取消仅作用于本人，未知字段被拒绝。"""
        self.setup_subscription(self.admin_user.id)
        self.setup_subscription(self.regular_user.id)
        self.auth_client(self.regular_token)
        data, _, _ = payload()
        result = self.client.post(self.route, {**data, "userId": self.admin_user.id}, format="json")
        self.assertEqual(result.status_code, 400)
        result = self.client.post(self.route, {**data, "applicationKey": "非法"}, format="json")
        self.assertEqual(result.status_code, 409)
        result = self.client.delete(self.route, {"all": True, "userId": self.admin_user.id}, format="json")
        self.assertEqual(result.status_code, 400)
        self.assertEqual(self.client.delete(self.route, {"all": True}, format="json").status_code, 200)
        self.assertTrue(BrowserPushSubscription.objects.filter(user=self.admin_user).exists())
        self.assertFalse(BrowserPushSubscription.objects.filter(user=self.regular_user).exists())

    def test_browser_subscription_count_is_bounded(self):
        """每用户订阅数量有上限，超限拒绝且不影响已有订阅。"""
        with patch.object(browser_push, "MAX_SUBSCRIPTIONS", 1):
            existing = self.setup_subscription(self.regular_user.id)
            with self.assertRaises(ValueError):
                self.setup_subscription(self.regular_user.id, "https://fcm.googleapis.com/fcm/send/another")
        self.assertTrue(BrowserPushSubscription.objects.filter(pk=existing.pk).exists())

    def test_site_message_enqueue_after_commit_and_fanout_recipient_scope(self):
        """站内消息提交后才入队，扇出按收件人订阅逐条派发。"""
        first = self.setup_subscription(self.regular_user.id)
        self.setup_subscription(self.admin_user.id)
        with patch("src.apps.message.tasks.TaskQueue.enqueue") as q, \
             patch("src.apps.message.services.notification_service.send_ws"):
            with self.captureOnCommitCallbacks(execute=True):
                NotificationService.send_messages_bulk(title="Secret title", content="Secret content",
                                                       recipient_ids=[self.regular_user.id])
            message = Message.objects.get(title="Secret title")
            q.assert_called_once_with("message-browser-push", "message.browser_push_fanout", {"message_id": message.id})
        with patch("src.apps.message.tasks.TaskQueue.enqueue") as q:
            browser_push_fanout_task({"message_id": message.id})
            q.assert_called_once_with("message-browser-push", "message.browser_push_deliver",
                                      {"message_id": message.id, "subscription_id": first.id})

    def test_no_opt_in_no_queue_and_rollback_no_delivery(self):
        """未开启预览的订阅不入队，事务回滚不产生投递。"""
        with patch("src.apps.message.tasks.TaskQueue.enqueue") as q, \
             patch("src.apps.message.services.notification_service.send_ws"):
            with self.captureOnCommitCallbacks(execute=True):
                NotificationService.send_messages_bulk(title="No opt in", content="", recipient_ids=[self.admin_user.id])
            q.assert_not_called()
        self.setup_subscription(self.regular_user.id)
        from django.db import transaction
        with patch("src.apps.message.tasks.TaskQueue.enqueue") as q:
            with self.captureOnCommitCallbacks(execute=True):
                try:
                    with transaction.atomic():
                        NotificationService.send_messages_bulk(title="Rollback", content="", recipient_ids=[self.regular_user.id])
                        raise RuntimeError("rollback")
                except RuntimeError:
                    pass
            q.assert_not_called()
        self.assertFalse(Message.objects.filter(title="Rollback").exists())

    def test_delivery_idempotent_unsubscribed_read_other_user_and_expired(self):
        """投递幂等；退订、已读、他人订阅与 410 过期均被正确处理。"""
        own = self.setup_subscription(self.regular_user.id)
        other = self.setup_subscription(self.admin_user.id)
        msg = Message.objects.create(title="Private title", content="Private content")
        UserMessage.objects.create(user=self.regular_user, message=msg)
        data = {"message_id": msg.id, "subscription_id": own.id}
        with patch.object(browser_push, "push_to_subscription", return_value=201) as push:
            self.assertEqual(browser_push_deliver_task({**data, "subscription_id": other.id}), {"skipped": True})
            self.assertEqual(browser_push_deliver_task(data), {"sent": True})
            self.assertEqual(browser_push_deliver_task(data), {"skipped": True})
            self.assertEqual(push.call_count, 1)
            msg2 = Message.objects.create(title="Read", content="")
            UserMessage.objects.create(user=self.regular_user, message=msg2, read=True)
            self.assertEqual(browser_push_deliver_task({**data, "message_id": msg2.id}), {"skipped": True})
            browser_push.unsubscribe(user_id=self.regular_user.id, digest=own.endpoint_hash)
            self.assertEqual(browser_push_deliver_task(data), {"skipped": True})
        own = self.setup_subscription(self.regular_user.id)
        msg3 = Message.objects.create(title="Expired", content="")
        UserMessage.objects.create(user=self.regular_user, message=msg3)
        with patch.object(browser_push, "push_to_subscription", return_value=410):
            self.assertEqual(browser_push_deliver_task({"message_id": msg3.id, "subscription_id": own.id}), {"expired": True})
        self.assertFalse(BrowserPushSubscription.objects.filter(pk=own.id).exists())
        self.assertTrue(BrowserPushSubscription.objects.filter(pk=other.id).exists())

    def test_transient_failure_is_retryable_and_error_does_not_leak_endpoint(self):
        """瞬时失败可重试，错误信息不泄漏端点明细。"""
        own = self.setup_subscription(self.regular_user.id)
        msg = Message.objects.create(title="Retry", content="")
        UserMessage.objects.create(user=self.regular_user, message=msg)
        data = {"message_id": msg.id, "subscription_id": own.id}
        with patch.object(browser_push, "push_to_subscription", side_effect=RuntimeError("sensitive-endpoint")):
            with self.assertRaisesRegex(RuntimeError, "^Browser push delivery failed$"):
                browser_push_deliver_task(data)
        self.assertFalse(MessageChannelDelivery.objects.filter(channel_id="browser_push", delivered_at__isnull=False).exists())
        with patch.object(browser_push, "push_to_subscription", return_value=201):
            self.assertEqual(browser_push_deliver_task(data), {"sent": True})
