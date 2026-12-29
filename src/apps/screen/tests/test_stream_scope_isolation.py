"""大屏数据按查看者可见范围隔离（HTTP 快照与 SSE 生产者同口径）。

回归目标：共享 ``screen`` 频道曾把全局聚合结果广播给所有连接，导致低权用户看到
其他节点、集群与审计数据，且撤权后仍持续收到推送。修复后共享频道只发送中性刷新
信号，数据由每条连接自己的生产者按该连接用户的当前权限生成。

本文件锁定：
- 不同可见范围的用户不会互相看到对方的节点与集群
- 匿名或缺少 ``screen.read`` 的查看者得到空数据集，不回落到全局统计
- 撤权后生产者不再产出任何数据
- SSE 视图改为按票据用户绑定生产者，而不是订阅全局广播
"""
from __future__ import annotations

import uuid
from unittest.mock import patch

from django.core.cache import cache
from django.http import StreamingHttpResponse
from django.test import override_settings

from src.apps.core.authz.resource import invalidate_resource_authz_cache
from src.apps.group.manager.models import NodeGroupMembership, Node_Group
from src.apps.permission_manager.models import ResourceGrant, ResourceRoleTemplate
from src.apps.screen.api.screen import aggregate_screen_data
from src.apps.screen.sse import build_screen_stream_producer
from src.apps.screen.utils.screenUtil import keys as screen_cache_keys
from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ScreenScopeIsolationTest(BaseTestCase):
    """大屏数据隔离回归测试。"""

    def setUp(self):
        """构造两个互不相交的集群，并分别授权给两个大屏查看者。"""
        super().setUp()
        suffix = uuid.uuid4().hex[:8]

        self.group_alpha = Node_Group.objects.create(name=f"alpha-{suffix}", leader=self.admin_user)
        self.group_beta = Node_Group.objects.create(name=f"beta-{suffix}", leader=self.admin_user)

        self.node_alpha = self.create_node(name=f"alpha-node-{suffix}")
        self.node_beta = self.create_node(name=f"beta-node-{suffix}")
        NodeGroupMembership.objects.create(node=self.node_alpha, group=self.group_alpha, primary=True)
        NodeGroupMembership.objects.create(node=self.node_beta, group=self.group_beta, primary=True)

        node_viewer = ResourceRoleTemplate.objects.get(key="node_viewer")
        cluster_viewer = ResourceRoleTemplate.objects.get(key="cluster_viewer")

        self.viewer_alpha = self.create_user(
            f"screen-alpha-{suffix}",
            permission_group=self.create_role(f"screen-alpha-{suffix}", permissions=["screen.read"]),
        )
        self.viewer_beta = self.create_user(
            f"screen-beta-{suffix}",
            permission_group=self.create_role(f"screen-beta-{suffix}", permissions=["screen.read"]),
        )
        for viewer, node, group in (
            (self.viewer_alpha, self.node_alpha, self.group_alpha),
            (self.viewer_beta, self.node_beta, self.group_beta),
        ):
            ResourceGrant.objects.create(
                principal_type="user",
                principal_id=viewer.id,
                scope_type="node",
                scope_id=str(node.uuid),
                effect="allow",
                role_template=node_viewer,
                created_by=self.admin_user,
            )
            ResourceGrant.objects.create(
                principal_type="user",
                principal_id=viewer.id,
                scope_type="node_group",
                scope_id=str(group.id),
                effect="allow",
                role_template=cluster_viewer,
                created_by=self.admin_user,
            )

        cache.set(screen_cache_keys.on_line_count, {
            str(self.node_alpha.uuid): {"name": self.node_alpha.name, "ip": "10.0.0.1"},
            str(self.node_beta.uuid): {"name": self.node_beta.name, "ip": "10.0.0.2"},
        })
        cache.set(screen_cache_keys.alarm_count, [str(self.node_alpha.uuid), str(self.node_beta.uuid)])
        cache.set(screen_cache_keys.tasking_count, {str(self.node_alpha.uuid): 1, str(self.node_beta.uuid): 1})
        invalidate_resource_authz_cache(immediate=True)
        self.addCleanup(cache.clear)

    def test_two_viewers_do_not_see_each_others_nodes(self):
        """两个可见范围不同的用户各自只看到自己授权范围内的节点。"""
        alpha_snapshot = aggregate_screen_data(self.viewer_alpha.id)
        beta_snapshot = aggregate_screen_data(self.viewer_beta.id)

        self.assertTrue(alpha_snapshot.authorized)
        self.assertTrue(beta_snapshot.authorized)
        self.assertEqual(alpha_snapshot.data["top"]["on_line_count"], 1)
        self.assertEqual(beta_snapshot.data["top"]["on_line_count"], 1)
        alpha_groups = {str(item["name"]) for item in alpha_snapshot.data["cluster_distribution"]}
        beta_groups = {str(item["name"]) for item in beta_snapshot.data["cluster_distribution"]}
        self.assertEqual(alpha_groups, {self.group_alpha.name})
        self.assertEqual(beta_groups, {self.group_beta.name})

    def test_producers_are_scoped_per_viewer(self):
        """同一频道上两条连接的生产者互不串数据。"""
        alpha_payload = build_screen_stream_producer(self.viewer_alpha.id)()
        beta_payload = build_screen_stream_producer(self.viewer_beta.id)()

        self.assertEqual(len(alpha_payload), 1)
        self.assertEqual(len(beta_payload), 1)
        alpha_data = alpha_payload[0][1]
        beta_data = beta_payload[0][1]
        # 缓存里两个节点都在线、都在告警；过滤后每个查看者只应看到自己那一个。
        self.assertEqual(alpha_data["top"]["on_line_count"], 1)
        self.assertEqual(beta_data["top"]["on_line_count"], 1)
        self.assertEqual(alpha_data["body"]["alarm_trend"]["data"], 1)
        self.assertEqual(beta_data["body"]["alarm_trend"]["data"], 1)
        self.assertEqual(
            {str(item["name"]) for item in alpha_data["cluster_distribution"]},
            {self.group_alpha.name},
        )
        self.assertEqual(
            {str(item["name"]) for item in beta_data["cluster_distribution"]},
            {self.group_beta.name},
        )

    def test_alarm_history_preloaded_and_scoped_to_active_events(self):
        """告警历史按激活事件预载，且只统计查看者有权访问的节点。"""
        from datetime import timedelta
        from django.utils import timezone
        from src.apps.node_manager.models import Node_Event

        now = timezone.now().replace(second=0, microsecond=0)
        def event(node, start, end=None, level="Warning"):
            """创建指定起止时间与级别的节点告警事件。"""
            obj = Node_Event.objects.create(node=node, type="cpu", level=level)
            Node_Event.objects.filter(pk=obj.pk).update(
                start_time=now - timedelta(minutes=start),
                end_time=now - timedelta(minutes=end) if end is not None else None,
            )

        event(self.node_alpha, 10, 5)
        event(self.node_alpha, 8, 6, "Error")
        event(self.node_alpha, 10, None, "Info")
        event(self.node_beta, 10, None)
        with patch("src.apps.screen.utils.screen_data._current_time", return_value=now):
            alpha = aggregate_screen_data(self.viewer_alpha.id).data["body"]["alarm_trend"]
            beta = build_screen_stream_producer(self.viewer_beta.id)()[0][1]["body"]["alarm_trend"]
        self.assertEqual([p["data"] for p in alpha["history"]], [1, 1, 1, 1, 0, 0, 0, 0, 0])
        self.assertEqual([p["data"] for p in beta["history"]], [1] * 9)
        self.assertEqual(len({p["time"] for p in alpha["history"]}), 9)
        ResourceGrant.objects.filter(principal_id=self.viewer_alpha.id).delete()
        invalidate_resource_authz_cache(immediate=True)
        self.assertEqual(aggregate_screen_data(self.viewer_alpha.id).data["body"]["alarm_trend"]["history"], [])

    def test_anonymous_viewer_gets_empty_dataset(self):
        """匿名查看者不会拿到任何全局统计计数。"""
        snapshot = aggregate_screen_data(None)

        self.assertFalse(snapshot.authorized)
        self.assertEqual(snapshot.data["top"]["on_line_count"], 0)
        self.assertEqual(snapshot.data["top"]["cluster_count"], 0)
        self.assertEqual(snapshot.data["top"]["account_count"], 0)
        self.assertEqual(snapshot.data["cluster_distribution"], [])
        self.assertEqual(snapshot.data["recent_audit"], [])

    def test_viewer_without_screen_read_gets_empty_dataset(self):
        """缺少 ``screen.read`` 的用户得到空数据集而不是全局数据。"""
        outsider = self.create_user(
            f"screen-outsider-{uuid.uuid4().hex[:8]}",
            permission_group=self.create_role(f"screen-outsider-{uuid.uuid4().hex[:8]}", permissions=[]),
        )
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=outsider.id,
            scope_type="node",
            scope_id=str(self.node_alpha.uuid),
            effect="allow",
            role_template=ResourceRoleTemplate.objects.get(key="node_viewer"),
            created_by=self.admin_user,
        )
        invalidate_resource_authz_cache(immediate=True)

        snapshot = aggregate_screen_data(outsider.id)

        self.assertFalse(snapshot.authorized)
        self.assertEqual(snapshot.data["top"]["on_line_count"], 0)
        self.assertEqual(build_screen_stream_producer(outsider.id)(), [])

    def test_resource_revocation_clears_stream_scope(self):
        """收回资源授权后，长连接下一轮快照里不再包含被收回的节点与集群。"""
        before = build_screen_stream_producer(self.viewer_alpha.id)()
        self.assertEqual(before[0][1]["top"]["on_line_count"], 1)

        ResourceGrant.objects.filter(principal_id=self.viewer_alpha.id).delete()
        invalidate_resource_authz_cache(immediate=True)

        after = build_screen_stream_producer(self.viewer_alpha.id)()
        self.assertEqual(after[0][1]["top"]["on_line_count"], 0)
        self.assertEqual(after[0][1]["top"]["warning_count"], 0)
        self.assertEqual(after[0][1]["cluster_distribution"], [])
        self.assertEqual(after[0][1]["body"]["alarm_trend"]["data"], 0)

    def test_permission_revocation_stops_stream_data(self):
        """收回 ``screen.read`` 后生产者不再产出任何数据。"""
        from src.apps.auth.service import invalidate
        from src.apps.permission_manager.models import UserGroupMembership

        self.assertTrue(build_screen_stream_producer(self.viewer_alpha.id)())

        UserGroupMembership.objects.filter(user=self.viewer_alpha).delete()
        invalidate(self.viewer_alpha.id)

        self.assertEqual(build_screen_stream_producer(self.viewer_alpha.id)(), [])

    def test_stream_view_binds_producer_to_ticket_user(self):
        """SSE 视图按票据用户绑定生产者，不再订阅全局广播数据。"""
        from src.apps.screen.sse import (
            SCREEN_STREAM_CHANNEL,
            SCREEN_STREAM_PATH,
            SCREEN_STREAM_PURPOSE,
        )

        token = generate_access_token(self.viewer_alpha.id, self.viewer_alpha.userName)
        with (
            patch(
                "src.apps.screen.sse.consume_ws_ticket",
                return_value={
                    "user_id": self.viewer_alpha.id,
                    "path": SCREEN_STREAM_PATH,
                    "purpose": SCREEN_STREAM_PURPOSE,
                },
            ) as mock_ticket,
            patch("src.apps.screen.sse.streaming_sse_producer_response") as mock_stream,
        ):
            mock_stream.return_value = StreamingHttpResponse(
                iter([": stream-open\n\n"]), content_type="text/event-stream"
            )
            self.auth_client(token)
            response = self.client.get(f"{SCREEN_STREAM_PATH}?ws_ticket=test-ticket")

        self.assertEqual(response.status_code, 200)
        mock_ticket.assert_called_once()
        mock_stream.assert_called_once()
        self.assertEqual(mock_stream.call_args.args[0], SCREEN_STREAM_CHANNEL)
        producer = mock_stream.call_args.args[1]
        produced = producer()
        self.assertEqual(len(produced), 1)
        self.assertEqual(produced[0][1]["top"]["on_line_count"], 1)
        self.assertEqual(
            {str(item["name"]) for item in produced[0][1]["cluster_distribution"]},
            {self.group_alpha.name},
        )

    def test_stream_view_denies_ticket_without_permission(self):
        """票据合法但用户缺少 ``screen.read`` 时拒绝建立流连接。"""
        from src.apps.screen.sse import SCREEN_STREAM_PATH

        outsider = self.create_user(
            f"screen-no-ticket-{uuid.uuid4().hex[:8]}",
            permission_group=self.create_role(f"screen-no-ticket-{uuid.uuid4().hex[:8]}", permissions=[]),
        )
        self.auth_client(generate_access_token(outsider.id, outsider.userName))
        with patch(
            "src.apps.screen.sse.consume_ws_ticket",
            return_value={"user_id": outsider.id},
        ):
            response = self.client.get(f"{SCREEN_STREAM_PATH}?ws_ticket=test-ticket")

        self.assertEqual(response.status_code, 403)
