"""节点事件可见性测试：无权节点不得触发事件查询。"""

from unittest.mock import patch

from src.tests.base import BaseTestCase


class NodeEventVisibilityTests(BaseTestCase):
    """验证节点事件接口在权限判定失败时直接拒绝，不加载任何事件数据。"""

    def test_denied_node_does_not_load_filtered_events(self):
        """节点对当前用户不可用时返回 403 且不调用事件查询。"""
        self.auth_client()
        node = self.create_node(name="restricted-events")
        with (
            patch("src.apps.node_manager.api.node_event.is_node_available_for_user", return_value=False),
            patch("src.apps.node_manager.api.node_event.getNodeEvents") as events,
        ):
            response = self.client.get(f"/api/nodes/{node.uuid}/events", {"level": '["Warning"]'})
        self.assertEqual(response.status_code, 403)
        events.assert_not_called()
