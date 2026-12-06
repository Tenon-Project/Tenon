"""宿主管理的通用 TCP relay 子进程入口。"""

from __future__ import annotations

import argparse
import select
import socket
import socketserver
from collections.abc import Sequence


BUFFER_SIZE = 64 * 1024
CONNECT_TIMEOUT_SECONDS = 10.0
IDLE_SELECT_SECONDS = 30.0


class _RelayServer(socketserver.ThreadingTCPServer):
    """保存固定上游目标的有界线程 TCP 服务。"""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        target_address: tuple[str, int],
    ) -> None:
        """初始化监听地址与固定上游地址。"""
        self.target_address = target_address
        super().__init__(server_address, _RelayHandler)


class _RelayHandler(socketserver.BaseRequestHandler):
    """在单个 SSH 客户端与节点服务间转发字节流。"""

    server: _RelayServer

    def handle(self) -> None:
        """连接固定上游并双向转发，任一侧关闭即结束。"""
        try:
            upstream = socket.create_connection(
                self.server.target_address,
                timeout=CONNECT_TIMEOUT_SECONDS,
            )
        except OSError:
            return
        with upstream:
            client = self.request
            client.settimeout(None)
            upstream.settimeout(None)
            sockets = (client, upstream)
            while True:
                readable, _, exceptional = select.select(
                    sockets,
                    (),
                    sockets,
                    IDLE_SELECT_SECONDS,
                )
                if exceptional:
                    return
                for source in readable:
                    try:
                        payload = source.recv(BUFFER_SIZE)
                    except OSError:
                        return
                    if not payload:
                        return
                    destination = upstream if source is client else client
                    try:
                        destination.sendall(payload)
                    except OSError:
                        return


def _build_parser() -> argparse.ArgumentParser:
    """构造严格的 relay 命令行参数解析器。"""
    parser = argparse.ArgumentParser(description='Tenon node TCP relay')
    parser.add_argument('--bind-host', required=True)
    parser.add_argument('--bind-port', required=True, type=int)
    parser.add_argument('--target-host', required=True)
    parser.add_argument('--target-port', required=True, type=int)
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """启动 TCP relay 并持续服务直到宿主终止进程。"""
    options = _build_parser().parse_args(arguments)
    if not 1 <= int(options.bind_port) <= 65535:
        raise ValueError('bind-port 必须在 1 到 65535 之间')
    if not 1 <= int(options.target_port) <= 65535:
        raise ValueError('target-port 必须在 1 到 65535 之间')
    with _RelayServer(
        (str(options.bind_host), int(options.bind_port)),
        (str(options.target_host), int(options.target_port)),
    ) as server:
        server.serve_forever(poll_interval=0.5)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
