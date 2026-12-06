import pytest

from src.apps.dashboard.models import DashboardConfig
from src.apps.node_manager.models import Node_BaseInfo
from src.tests.base import BaseTestCase


@pytest.mark.security
class DashboardNodeScopeTests(BaseTestCase):
    def _config(self, user):
        return DashboardConfig.objects.create(user=user, name='scope-check', is_active=True, layout={'modules': [
            {'id': 'events', 'moduleType': 'builtin.recent_events', 'x': 0, 'y': 0, 'w': 6, 'h': 4, 'dataConfig': {'limit': 8}},
            {'id': 'arch', 'moduleType': 'builtin.arch_distribution', 'x': 6, 'y': 0, 'w': 6, 'h': 4, 'dataConfig': {}},
        ]})

    def _node(self, name, user, architecture):
        node = self.create_node(name, creator=user)
        Node_BaseInfo.objects.update_or_create(node=node, defaults={'architecture': architecture})
        return node

    def _read(self, config, token):
        self.auth_client(token)
        response = self.client.get(f'/api/dashboard/configs/{config.id}/data')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['status'], 1)
        return response.json()['data']['modules']

    def test_regular_user_scope_applies_before_event_limit_and_arch_aggregation(self):
        own = self._node('visible-node', self.regular_user, 'scope-architecture')
        foreign = self._node('hidden-node', self.admin_user, 'hidden-architecture')
        self.create_node_event(own, description='visible event')
        for index in range(25):
            self.create_node_event(foreign, description=f'hidden event {index}')
        config = self._config(self.regular_user)
        original = config.layout
        data = self._read(config, self.regular_token)
        self.assertEqual([row['node_name'] for row in data['events']['items']], ['visible-node'])
        self.assertEqual(data['arch']['items'], [{'name': 'scope-architecture', 'count': 1}])
        self.assertEqual(data['arch']['summary']['total'], 1)
        self.assertNotIn('hidden-node', str(data))
        self.assertNotIn('hidden-architecture', str(data))
        config.refresh_from_db()
        self.assertEqual(config.layout, original)

    def test_user_without_node_scope_has_unavailable_sources_not_global_values(self):
        node = self._node('private-node', self.admin_user, 'private-architecture')
        self.create_node_event(node)
        data = self._read(self._config(self.regular_user), self.regular_token)
        for key in ('events', 'arch'):
            self.assertEqual(data[key]['items'], [])
            self.assertEqual(data[key]['summary'], {})
            self.assertTrue(data[key]['unavailable'])

    def test_administrator_reads_real_events_and_architectures(self):
        first = self._node('first-node', self.regular_user, 'architecture-a')
        second = self._node('second-node', self.admin_user, 'architecture-b')
        self.create_node_event(first)
        self.create_node_event(second)
        data = self._read(self._config(self.admin_user), self.admin_token)
        self.assertEqual({row['node_name'] for row in data['events']['items']}, {'first-node', 'second-node'})
        self.assertEqual({row['name'] for row in data['arch']['items']}, {'architecture-a', 'architecture-b'})
        self.assertEqual(data['arch']['summary']['total'], 2)

    def test_administrator_empty_sources_remain_available(self):
        data = self._read(self._config(self.admin_user), self.admin_token)
        self.assertEqual(data['events']['items'], [])
        self.assertEqual(data['arch']['items'], [])
        self.assertEqual(data['arch']['summary']['total'], 0)
        self.assertFalse(data['events'].get('unavailable', False))
        self.assertFalse(data['arch'].get('unavailable', False))

    def test_scope_loss_invalidates_both_sources_without_modifying_layout(self):
        node = self._node('previously-visible', self.regular_user, 'architecture')
        self.create_node_event(node)
        config = self._config(self.regular_user)
        self.assertEqual(len(self._read(config, self.regular_token)['events']['items']), 1)
        node.creator = self.admin_user
        node.save(update_fields=['creator'])
        data = self._read(config, self.regular_token)
        self.assertTrue(data['events']['unavailable'])
        self.assertTrue(data['arch']['unavailable'])
        config.refresh_from_db()
        self.assertEqual(len(config.layout['modules']), 2)

    def test_arch_total_counts_all_visible_nodes_beyond_the_display_limit(self):
        for index in range(12):
            self._node(f'node-{index}', self.regular_user, f'architecture-{index}')
        data = self._read(self._config(self.regular_user), self.regular_token)
        self.assertEqual(len(data['arch']['items']), 10)
        self.assertEqual(data['arch']['summary']['total'], 12)
