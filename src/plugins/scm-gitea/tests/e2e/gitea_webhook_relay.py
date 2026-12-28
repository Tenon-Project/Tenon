"""Webhook 投递 E2E 的本地中继服务器，捕获并转发请求到上游。

监听本地端口，把收到的 Webhook 请求转发到 scm-gitea 路由，同时将
请求体、请求头与上游响应落盘到捕获文件，供测试断言使用。
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


def _required(name: str) -> str:
    """读取必需的环境变量，缺失时报错。

    Args:
        name: 环境变量名称。

    Returns:
        去除首尾空白后的非空环境变量值。

    Raises:
        RuntimeError: 环境变量缺失或为空时抛出。
    """
    value = str(os.environ.get(name) or "").strip()
    if not value:
        raise RuntimeError(f"missing {name}")
    return value


class _RelayHandler(BaseHTTPRequestHandler):
    """处理单次 Webhook 转发并落盘捕获记录的请求处理器。"""

    upstream: str
    capture_path: Path

    def do_POST(self) -> None:  # noqa: N802
        """转发 POST 请求到上游并回写响应，同时保存捕获记录。"""
        body = self.rfile.read(int(self.headers.get("Content-Length") or "0"))
        headers = {
            str(key): str(value)
            for key, value in self.headers.items()
            if str(key).lower() not in _HOP_BY_HOP_HEADERS
            and str(key).lower() != "content-length"
        }
        headers["Content-Length"] = str(len(body))
        parsed = urlsplit(self.upstream)
        connection = http.client.HTTPConnection(
            parsed.hostname,
            parsed.port or 80,
            timeout=20,
        )
        try:
            connection.request("POST", parsed.path, body=body, headers=headers)
            response = connection.getresponse()
            response_body = response.read()
            response_headers = {
                str(key): str(value)
                for key, value in response.getheaders()
                if str(key).lower() not in _HOP_BY_HOP_HEADERS
            }
            status = response.status
        finally:
            connection.close()

        self._store_capture(body, headers, status, response_body)
        self.send_response(status)
        for key, value in response_headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(response_body)

    def _store_capture(
        self,
        body: bytes,
        headers: dict[str, str],
        status: int,
        response_body: bytes,
    ) -> None:
        """将请求与响应信息原子写入捕获文件。

        Args:
            body: 原始请求体字节。
            headers: 转发使用的请求头字典。
            status: 上游响应状态码。
            response_body: 上游响应体字节。
        """
        payload = json.dumps(
            {
                "body_base64": base64.b64encode(body).decode("ascii"),
                "headers": headers,
                "response_status": status,
                "response_body": response_body.decode("utf-8", errors="replace"),
            },
            sort_keys=True,
        )
        self.capture_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=self.capture_path.parent,
            delete=False,
        ) as temporary:
            temporary.write(payload)
            temporary_path = Path(temporary.name)
        temporary_path.replace(self.capture_path)

    def log_message(self, _format: str, *_args: object) -> None:
        """静默处理器的默认日志输出，避免污染测试输出。"""
        return


def main() -> None:
    """启动中继服务器，绑定端口并持续转发请求。

    Raises:
        RuntimeError: 必需环境变量缺失、上游 URL 非法或路径不指向
            scm-gitea 路由时抛出。
    """
    bind_port = int(_required("SCM_GITEA_WEBHOOK_RELAY_PORT"))
    parsed = urlsplit(_required("SCM_GITEA_WEBHOOK_RELAY_UPSTREAM"))
    if parsed.scheme != "http" or not parsed.hostname or parsed.query or parsed.fragment:
        raise RuntimeError("SCM_GITEA_WEBHOOK_RELAY_UPSTREAM is invalid")
    if parsed.path != "/api/plugins/scm-gitea/webhooks/repository":
        raise RuntimeError("SCM_GITEA_WEBHOOK_RELAY_UPSTREAM must target the scm-gitea route")

    _RelayHandler.upstream = parsed.geturl()
    _RelayHandler.capture_path = Path(_required("SCM_GITEA_WEBHOOK_RELAY_CAPTURE"))
    server = ThreadingHTTPServer(("0.0.0.0", bind_port), _RelayHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
