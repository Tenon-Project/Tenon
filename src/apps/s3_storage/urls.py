"""S3 存储降级层的 URL 路由。

票据代理端点采用 capability URL 模型（免登录头，票据即凭证），与预签名 URL
语义对齐，仅在本地或降级模式下使用。GET 与 PUT 由同一视图按 HTTP 方法分派。
"""

from django.urls import path

from src.apps.s3_storage.api import proxy

urlpatterns = [
    path('object/<str:ticket>', proxy.object_proxy, name='s3-object-proxy'),
]
