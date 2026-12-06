"""NetworkPort — HTTP 网络请求接口"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass
class HttpResponse:
    status_code: int
    headers: dict
    text: str
    content: bytes

    def json(self):
        import json
        return json.loads(self.text)


class NetworkPort(Protocol):
    """HTTP 网络请求接口（受 SSRF 防护约束）"""

    def request(self, method: str, url: str, **kwargs) -> HttpResponse:
        """发起 HTTP 请求"""
        ...

    def get(self, url: str, **kwargs) -> HttpResponse:
        """GET 请求"""
        ...

    def post(self, url: str, **kwargs) -> HttpResponse:
        """POST 请求"""
        ...
