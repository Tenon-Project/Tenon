from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.util.logger import Log

@Log.catch
def init_tty(sender, **kwargs):
    node_uuid = kwargs['node_uuid']
    default_node_command_bus.send_channel_message_sync(
        NodeChannelMessage(
            node_uuid=str(node_uuid),
            event_type='init_tty',
            payload={'sender': sender},
            payload_key='inline',
        )
    )
