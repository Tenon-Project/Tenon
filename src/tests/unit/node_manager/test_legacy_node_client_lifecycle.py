from pathlib import Path


def test_legacy_node_client_initializes_session_before_joining_command_group():
    source = (Path(__file__).resolve().parents[4] / 'src/apps/node_manager/node_client/lifecycle.py').read_text(encoding='utf-8')

    assert source.index('consumer._node_client__session = NodeSession') < source.index('await consumer.channel_layer.group_add')
