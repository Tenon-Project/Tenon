"""节点信号接收器：已弃用 WS 终端信号的空操作占位。"""
from src.util.logger import Log


@Log.catch
def init_tty(sender, **kwargs):
    """终端会话现已由 Go Gateway gRPC 隧道接管，此旧信号钩子为空操作。"""
    Log.debug(f"[Terminal] 跳过已弃用 WS init_tty 信号 node={kwargs.get('node_uuid')}")
