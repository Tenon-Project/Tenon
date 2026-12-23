from unittest.mock import patch

from src.tests.base import BaseTestCase


class NodeEventVisibilityTests(BaseTestCase):
    def test_denied_node_does_not_load_filtered_events(self):
        self.auth_client()
        node = self.create_node(name="restricted-events")
        with (
            patch("src.apps.node_manager.api.node_event.is_node_available_for_user", return_value=False),
            patch("src.apps.node_manager.api.node_event.getNodeEvents") as events,
        ):
            response = self.client.get(f"/api/nodes/{node.uuid}/events", {"level": '["Warning"]'})
        self.assertEqual(response.status_code, 403)
        events.assert_not_called()
