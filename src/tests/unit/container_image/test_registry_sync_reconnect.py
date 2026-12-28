"""节点上线事件触发镜像仓库账户重同步的单元测试。"""
from unittest.mock import patch

from src.apps.container_image.node_events import register_node_online_registry_sync
from src.apps.plugin.core.event_bus import EventBus


def test_node_online_event_resynchronizes_registry_accounts():
    """节点上线事件应触发对应节点的仓库账户同步。"""
    EventBus.reset()
    with patch('src.apps.container_image.node_events.sync_registry_accounts_to_node') as sync:
        register_node_online_registry_sync()
        EventBus().publish_sync('node.online', {'uuid': 'node-1', 'name': 'node-1'})

    sync.assert_called_once_with('node-1')
