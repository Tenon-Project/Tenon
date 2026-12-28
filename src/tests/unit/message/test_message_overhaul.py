"""站内信重构、可扩展分类/模板、可视化邮件编译、用户手机号与多渠道插件安全边界测试。"""
from __future__ import annotations

from types import SimpleNamespace

from src.apps.core.contracts.notifications import NotificationRequest
from src.apps.core.modules.registry import default_module_registry
from src.apps.message.email_builder import (
    compile_visual_email_html,
    default_email_design_schema,
    render_custom_email_html,
)
from src.apps.message.models import Message, UserMessage
from src.apps.message.registry import MessageCategoryRegistry, MessageTemplateRegistry
from src.apps.message.services.notification_service import NotificationService
from src.apps.message.template_engine import render_param_mapping, render_safe_template
from src.tests.base import BaseTestCase


class MessageOverhaulTests(BaseTestCase):
    """站内信分类模板、邮件编译与越权防护的行为测试。"""

    def test_module_manifest_registers_message_categories_and_templates_cleanly(self):
        """模块清单注册的消息分类与模板无校验违规，内置分类齐备。"""
        violations = default_module_registry.validate()
        msg_violations = [
            v for v in violations
            if "MESSAGE_CATEGORY" in v.code or "MESSAGE_TEMPLATE" in v.code
        ]
        self.assertEqual(msg_violations, [])
        category_ids = {c.id for c in MessageCategoryRegistry.list_categories()}
        self.assertTrue({"system", "announcement", "node.alert", "cluster.task", "security", "plugin"}.issubset(category_ids))

    def test_plugin_category_namespace_isolation_blocks_host_spoofing(self):
        """插件不得占用宿主保留分类名，留空时回落到通用 plugin 分类。"""
        with self.assertRaises(ValueError):
            MessageCategoryRegistry.resolve_plugin_category("demo-plugin", "system")
        with self.assertRaises(ValueError):
            MessageCategoryRegistry.resolve_plugin_category("demo-plugin", "node.alert")
        self.assertEqual(
            MessageCategoryRegistry.resolve_plugin_category("demo-plugin", ""),
            "plugin",
        )

    def test_safe_template_renderer_blocks_attribute_traversal(self):
        """安全模板渲染器拒绝属性穿越，仅做简单占位符替换。"""
        # Python str.format 风格属性访问不得被解析
        rendered = render_safe_template("hi {name} {name.__class__}", {"name": "Alice"})
        self.assertEqual(rendered, "hi Alice {name.__class__}")
        params = render_param_mapping({"node": "{node_name}", "code": "{{code}}"}, {"node_name": "web-1", "code": "1234"})
        self.assertEqual(params, {"node": "web-1", "code": "1234"})

    def test_visual_email_builder_escapes_variables_and_sanitizes_html(self):
        """可视化邮件构建器转义变量并消毒 HTML，拦截脚本与危险协议。"""
        html = compile_visual_email_html(
            default_email_design_schema(),
            {
                "site_name": "OpsPanel",
                "recipient_name": "<b>Admin</b>",
                "title": "告警<script>alert(1)</script>",
                "content": "第一行\n第二行",
                "link_label": "前往",
                "action_url": "javascript:alert(1)",
                "created_at": "2026-11-28 22:00:00",
            },
            level="error",
        )
        self.assertNotIn("<script>", html)
        self.assertNotIn("javascript:alert", html)
        self.assertIn("&lt;b&gt;Admin&lt;/b&gt;", html)

        sanitized = render_custom_email_html(
            '<div onclick="alert(1)"><script>x()</script><a href="javascript:bad()">x</a>{v}</div>',
            {"v": "<img src=x onerror=alert(1)>"},
        )
        self.assertNotIn("<script>", sanitized)
        self.assertNotIn("onclick=", sanitized)
        self.assertNotIn("javascript:", sanitized)
        self.assertIn("&lt;img", sanitized)

    def test_message_api_keyword_category_patch_batch_and_idor(self):
        """站内信 API 的分类搜索、PATCH、批量操作与 IDOR 防护。"""
        other = self.create_user("other_inbox_user", email="other_inbox@test.com")
        m1 = Message.objects.create(title="数据库告警", content="连接超时", category="node.alert", level="error")
        m2 = Message.objects.create(title="维护公告", content="今晚维护", category="announcement", level="info")
        other_msg = Message.objects.create(title="他人私有消息", content="机密", category="system", level="info")
        UserMessage.objects.create(user=self.admin_user, message=m1, read=False)
        UserMessage.objects.create(user=self.admin_user, message=m2, read=False)
        UserMessage.objects.create(user=other, message=other_msg, read=False)

        self.auth_client()
        # 1. meta 接口返回动态分类与管理员权限
        meta_resp = self.client.get("/api/messages/meta")
        self.assertEqual(meta_resp.status_code, 200)
        self.assertTrue(meta_resp.json()["data"]["canSend"])
        self.assertTrue(meta_resp.json()["data"]["canManageTemplates"])

        # 2. keyword + category 组合搜索生效
        list_resp = self.client.get("/api/messages/", {"keyword": "数据库", "category": "node.alert"})
        self.assertEqual(list_resp.status_code, 200)
        items = list_resp.json()["data"]["list"]
        self.assertEqual([it["id"] for it in items], [m1.id])

        # 3. PATCH 切换星标与已读，并校验未知字段拒绝
        bad_patch = self.client.patch(f"/api/messages/{m1.id}", {"read": True, "unknownField": 1}, format="json")
        self.assertEqual(bad_patch.status_code, 400)

        patch_resp = self.client.patch(f"/api/messages/{m1.id}", {"read": True, "starred": True}, format="json")
        self.assertEqual(patch_resp.status_code, 200)
        self.assertTrue(patch_resp.json()["data"]["starred"])
        self.assertIsNotNone(patch_resp.json()["data"]["readAt"])

        # 4. 批量操作 + IDOR 防护（不能操作他人消息）
        batch_resp = self.client.post(
            "/api/messages/batch",
            {"action": "mark_read", "messageIds": [m2.id, other_msg.id]},
            format="json",
        )
        self.assertEqual(batch_resp.status_code, 200)
        self.assertEqual(batch_resp.json()["data"]["affected"], 1)
        self.assertFalse(UserMessage.objects.get(user=other, message=other_msg).read)

        # 5. 普通用户无权调用管理员发送和模板管理
        from src.util.jwtUtils import generate_access_token
        other_token = generate_access_token(other.id, other.userName)
        self.auth_client(other_token)
        send_denied = self.client.post(
            "/api/messages/send",
            {"targetType": "all", "title": "越权公告", "content": "test"},
            format="json",
        )
        self.assertEqual(send_denied.status_code, 403)
        tpl_denied = self.client.get("/api/messages/templates")
        self.assertEqual(tpl_denied.status_code, 403)

    def test_admin_send_and_template_preview_workflow(self):
        """管理员定向发送与模板列表、可视化邮件预览链路。"""
        target_user = self.create_user("recv_user", email="recv@test.com")
        self.auth_client()

        send_resp = self.client.post(
            "/api/messages/send",
            {
                "targetType": "users",
                "userIds": [target_user.id],
                "category": "announcement",
                "level": "warning",
                "title": "计划维护",
                "content": "将于 23:00 维护",
                "linkUrl": "/dashboard",
                "linkLabel": "前往面板",
            },
            format="json",
        )
        self.assertEqual(send_resp.status_code, 200)
        self.assertEqual(send_resp.json()["data"]["deliveredCount"], 1)
        self.assertTrue(UserMessage.objects.filter(user=target_user, message__title="计划维护").exists())

        # 模板列表与可视化邮件实时预览
        tpl_resp = self.client.get("/api/messages/templates")
        self.assertEqual(tpl_resp.status_code, 200)
        keys = {item["key"] for item in tpl_resp.json()["data"]["list"]}
        self.assertIn("__email_default__", keys)
        self.assertIn("node.offline", keys)

        preview_resp = self.client.post(
            "/api/messages/templates/preview",
            {
                "channelId": "email",
                "format": "visual",
                "titleTemplate": "【{site_name}】{title}",
                "designSchema": default_email_design_schema(),
                "level": "warning",
                "variables": {"title": "节点告警", "content": "CPU 过高"},
            },
            format="json",
        )
        self.assertEqual(preview_resp.status_code, 200)
        self.assertIn("节点告警", preview_resp.json()["data"]["html"])

    def test_user_phone_update_and_validation(self):
        """更新本人手机号时归一化分隔符，非法号码被拒绝。"""
        self.auth_client()
        ok_resp = self.client.put(
            "/api/users/me",
            {"data": {"userName": self.admin_user.userName, "email": self.admin_user.email, "phone": "+86 138-0013-8000"}},
            format="json",
        )
        self.assertEqual(ok_resp.status_code, 200)
        self.admin_user.refresh_from_db()
        self.assertEqual(self.admin_user.phone, "+8613800138000")

        bad_resp = self.client.put(
            "/api/users/me",
            {"data": {"userName": self.admin_user.userName, "phone": "not-a-phone"}},
            format="json",
        )
        self.assertEqual(bad_resp.status_code, 400)

    def test_host_notification_request_renders_registered_template(self):
        """宿主通知请求按已注册模板渲染标题与分类。"""
        result = NotificationService.send_notification_request(
            NotificationRequest(
                recipient_user_ids=(self.admin_user.id,),
                template_key="node.offline",
                variables={"node_name": "gpu-01", "node_uuid": "uuid-1"},
                dispatch_external_channels=False,
            )
        )
        self.assertEqual(result.delivered_count, 1)
        um = UserMessage.objects.select_related("message").filter(user=self.admin_user).order_by("-id").first()
        self.assertIsNotNone(um)
        self.assertEqual(um.message.category, "node.alert")
        self.assertEqual(um.message.level, "error")
        self.assertIn("gpu-01", um.message.title)

    def test_codex_review_regressions_worker_html_digest_override_and_masking(self):
        """评审发现的回归项：handler 注册、HTML 消毒绕过、模板覆写与脱敏。"""
        from src.apps.message.models import MessageTemplateConfig
        from src.apps.message.tasks import MESSAGE_DELIVER_CHANNELS_TASK, MESSAGE_SEND_TEST_EMAIL_TASK
        from src.apps.plugin.core.port_adapters import NotificationPortAdapter
        from src.apps.plugin.ports.notifications import NotificationSendRequest
        from src.apps.user_manager.util.userUtils import mask_phone
        from src.apps.workers.task_queue import get_handler

        # P0-01: 真实 Worker handler 已注册
        self.assertIsNotNone(get_handler(MESSAGE_DELIVER_CHANNELS_TASK))
        self.assertIsNotNone(get_handler(MESSAGE_SEND_TEST_EMAIL_TASK))

        # P1-03: 白名单 HTMLParser 消毒器拦截无引号/实体编码/斜杠分隔绕过
        tricky = (
            '<a href=javascript:alert(1)>X</a>'
            '<a href="java&#x73;cript:alert(1)">Y</a>'
            '<img/onerror=alert(1) src=https://ok.example/a.png>'
        )
        cleaned = render_custom_email_html(tricky, {})
        self.assertNotIn("javascript:", cleaned.lower())
        self.assertNotIn("onerror", cleaned.lower())

        # P2-05: 非法嵌套标量不崩溃
        html_ok = compile_visual_email_html(
            {"blocks": [{"type": "heading", "level": [], "text": "ok"}, {"type": "text", "align": {}, "text": "hi"}]},
            {},
        )
        self.assertIn("ok", html_ok)

        # P1-05: 管理员覆写模板后，即便上游传入旧固定标题/正文，仍采用覆写模板
        MessageTemplateConfig.objects.update_or_create(
            template_key="node.offline",
            defaults={
                "category": "node.alert",
                "level": "error",
                "title_template": "OVERRIDE {node_name}",
                "content_template": "CUSTOM BODY {node_uuid}",
                "enabled": True,
            },
        )
        NotificationService.send_notification_request(
            NotificationRequest(
                recipient_user_ids=(self.admin_user.id,),
                title="旧固定标题",
                content="旧固定正文",
                template_key="node.offline",
                variables={"node_name": "node-x", "node_uuid": "uuid-x"},
                dispatch_external_channels=False,
            )
        )
        latest = UserMessage.objects.select_related("message").filter(user=self.admin_user).order_by("-id").first()
        self.assertEqual(latest.message.title, "OVERRIDE node-x")
        self.assertEqual(latest.message.content, "CUSTOM BODY uuid-x")

        # P1-06: 插件模板/变量（含嵌套 dict）不同，幂等摘要必须不同且不抛序列化异常
        r1 = NotificationSendRequest(
            plugin_id="demo-plugin", user_ids=[1], template_key="demo-plugin.a", variables={"code": "111", "nested": {"k": 1}},
        )
        r2 = NotificationSendRequest(
            plugin_id="demo-plugin", user_ids=[1], template_key="demo-plugin.a", variables={"code": "999", "nested": {"k": 2}},
        )
        self.assertNotEqual(
            NotificationPortAdapter._payload_digest(r1),
            NotificationPortAdapter._payload_digest(r2),
        )
        self.assertEqual(NotificationPortAdapter._legacy_payload_digest(r1), "")

        # 保存 HTML 模板时保留 {action_url} 占位符，渲染发送时严格拒绝非法协议
        from src.apps.message.email_builder import sanitize_email_html
        saved_html = sanitize_email_html('<a href="{action_url}">Go</a>', allow_placeholders=True)
        self.assertIn('href="{action_url}"', saved_html)
        rendered_bad = render_custom_email_html(saved_html, {"action_url": "javascript:alert(1)"})
        self.assertIn('href="#"', rendered_bad)

        # P1-10: 手机号审计脱敏
        self.assertEqual(mask_phone("+8613800138000"), "+86****8000")
        self.assertNotIn("13800138000", mask_phone("13800138000"))

    def test_ephemeral_email_retry_dedupe_and_enqueue_failure_propagation(self):
        """纯外发重试去重，且入队失败必须传播给调用方而非被吞掉。"""
        from unittest.mock import patch
        from django.core.cache import cache
        from src.apps.message.channels import MessageChannelDeliveryError
        from src.apps.message.tasks import deliver_external_channels_task

        cache.clear()
        user_a = self.create_user("email_a", email="a@example.com")
        user_b = self.create_user("email_b", email="b@example.com")

        delivered_log: list[str] = []
        fail_b_once = {"flag": True}

        def fake_trigger(_actor, _plugin_id, _hook, payload):
            """模拟插件 Hook 投递；user_b 首次故意失败以触发重试。"""
            target = payload["recipients"][0]["email"]
            if target == "b@example.com" and fail_b_once["flag"]:
                fail_b_once["flag"] = False
                return {"ok": False, "error": "temp smtp error"}
            delivered_log.append(target)
            return {"ok": True}

        task_payload = {
            "delivery_id": "ephemeral-delivery-001",
            "channel_ids": ["email"],
            "recipient_ids": [user_a.id, user_b.id],
            "message_id": None,
            "title": "纯外发测试",
            "content": "内容",
            "category": "system",
            "level": "info",
        }
        with patch("src.apps.message.channels.get_enabled_smtp_plugin_id", return_value="message-smtp"), \
             patch("src.apps.plugin.core.registry.PluginRegistry.trigger_plugin_hook", side_effect=fake_trigger):
            with self.assertRaises(MessageChannelDeliveryError):
                deliver_external_channels_task(task_payload)
            # 第二次重试只发 user_b，不再重复发送 user_a
            deliver_external_channels_task(task_payload)

        self.assertEqual(delivered_log, ["a@example.com", "b@example.com"])

        # 纯外发（不含 site 站内信）入队失败时，错误必须传播给调用方而非被 on_commit(robust=True) 吞掉
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue", side_effect=RuntimeError("redis down")):
            with self.assertRaises(RuntimeError):
                with self.captureOnCommitCallbacks(execute=True):
                    NotificationService.send_messages_bulk(
                        title="仅邮件告警",
                        content="正文",
                        recipient_ids=[user_a.id],
                        channels=["email"],
                        dispatch_external_channels=True,
                    )

    def test_phone_binding_and_external_channels_disabled_by_default(self):
        """无外部插件时不暴露对应渠道；仅在需要手机号的插件启用后才开绑定。"""
        from unittest.mock import patch
        from src.apps.message.channels import MessageChannelDefinition

        # 未启用短信/飞书/企业微信等外部插件时，默认不暴露对应渠道且 phoneBindingEnabled=False
        with patch("src.apps.message.channels._discover_plugin_message_channels", return_value=[]):
            meta = NotificationService.get_meta(can_send=True, can_manage_templates=True)
            channel_ids = {c["value"] for c in meta["channels"]}
            self.assertEqual(channel_ids, {"site", "email"})
            self.assertFalse(meta["phoneBindingEnabled"])

        # 仅当启用了声明需要手机号的插件（如短信/企业微信）时，才启用 phoneBindingEnabled
        sms_channel = MessageChannelDefinition(
            id="aliyun_sms",
            name="阿里云短信",
            plugin_id="message-aliyun-sms",
            enabled=True,
            configured=True,
            requires_phone=True,
        )
        with patch("src.apps.message.channels._discover_plugin_message_channels", return_value=[sms_channel]):
            meta = NotificationService.get_meta(can_send=True, can_manage_templates=True)
            self.assertTrue(meta["phoneBindingEnabled"])
            self.assertIn("aliyun_sms", {c["value"] for c in meta["channels"]})

    def test_email_channel_configured_reflects_real_availability(self):
        """内置邮件渠道的 configured 必须反映真实链路：无已配置插件且 SMTP 未配置时
        不可投递（生产曾因此每条通知入队即失败、重放即再失败，死信反复积压）。"""
        from unittest.mock import patch
        from src.apps.message.channels import (
            get_enabled_smtp_plugin_id,
            selected_message_channel_ids,
        )

        with patch("src.apps.message.channels.get_enabled_smtp_plugin_id", return_value=None), \
                patch("src.apps.message.channels._discover_plugin_message_channels", return_value=[]):
            self.assertIsNone(get_enabled_smtp_plugin_id())
            self.assertEqual(selected_message_channel_ids(deliverable_only=True), ["site"])
            self.assertEqual(selected_message_channel_ids(), ["site", "email"])

        with patch("src.apps.message.channels.get_enabled_smtp_plugin_id", return_value="message-smtp"):
            self.assertEqual(selected_message_channel_ids(deliverable_only=True), ["site", "email"])

    def test_deliver_task_skips_channel_that_lost_availability(self):
        """入队后才失去可用性的渠道（如 SMTP 从未配置）必须按跳过收敛，
        不得让重放的历史任务反复失败进死信。"""
        from unittest.mock import patch
        from src.apps.message.tasks import deliver_external_channels_task

        with patch("src.apps.message.channels.get_enabled_smtp_plugin_id", return_value=None), \
                patch("src.apps.message.channels._discover_plugin_message_channels", return_value=[]):
            result = deliver_external_channels_task({
                "delivery_id": "lost-availability-001",
                "channel_ids": ["email"],
                "recipient_ids": [],
                "message_id": None,
                "title": "历史外发",
                "content": "内容",
            })
        self.assertTrue(result["ok"])
        self.assertTrue(result["skipped"])
        self.assertEqual(result["skipped_unconfigured"], ["email"])
