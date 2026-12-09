"""SFTPGo 内部 Hook 路由。"""
from __future__ import annotations

from django.urls import path

from .hook import sftp_auth_hook

urlpatterns = [
    path("auth/", sftp_auth_hook, name="sftp-auth-hook"),
]
