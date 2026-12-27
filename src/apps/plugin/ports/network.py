"""网络端口协议模块：定义 HTTP 网络请求接口与响应数据结构"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass
class HttpResponse:
    """响应数据结构（HTTP），封装状态码、响应头与响应体。"""

    status_code: int
    headers: dict
    text: str
    content: bytes

    def json(self):
        """将响应文本解析为 JSON 对象。"""
        import json
        return json.loads(self.text)


class NetworkPort(Protocol):
    """网络端口协议：受 SSRF 防护约束的 HTTP 请求接口"""

    def request(self, method: str, url: str, **kwargs) -> HttpResponse:
        """发起 HTTP 请求"""
        ...

    def get(self, url: str, **kwargs) -> HttpResponse:
        """发送 GET 请求"""
        ...

    def post(self, url: str, **kwargs) -> HttpResponse:
        """发送 POST 请求"""
        ...
