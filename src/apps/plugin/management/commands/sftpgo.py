"""SFTPGo 托管能力运维命令：状态、二进制安装与配置预览。"""
from __future__ import annotations

import json
from typing import Any

from django.core.management.base import BaseCommand, CommandError

from src.apps.plugin.core.sftp_gateway.provisioning import (
    SftpGoUnavailable,
    resolve_binary,
)
from src.apps.plugin.core.sftp_gateway.supervisor import (
    build_config,
    status_snapshot,
)


class Command(BaseCommand):
    """提供 SFTPGo 的只读状态、离线安装与脱敏配置预览。"""

    help = "SFTPGo 托管能力运维：status / provision / config"

    def add_arguments(self, parser) -> None:
        """注册子命令参数。"""
        parser.add_argument(
            "action",
            choices=("status", "provision", "config"),
            help="status=查看能力状态；provision=下载并安装固定版本；config=预览脱敏配置",
        )

    def handle(self, *args: Any, **options: Any) -> str:
        """执行指定子命令并以 JSON 输出结果。"""
        action = str(options["action"])
        if action == "status":
            snapshot = status_snapshot()
            try:
                binary = resolve_binary(allow_download=False)
                snapshot["binary"] = str(binary)
            except SftpGoUnavailable as exc:
                snapshot["binary_reason"] = exc.reason
            self.stdout.write(json.dumps(snapshot, ensure_ascii=False, indent=2))
            return ""
        if action == "provision":
            try:
                binary = resolve_binary(allow_download=True)
            except SftpGoUnavailable as exc:
                raise CommandError(f"SFTPGo 安装失败：{exc.reason}") from exc
            self.stdout.write(json.dumps({"binary": str(binary)}, ensure_ascii=False))
            return ""
        config = _redacted_config(build_config())
        self.stdout.write(json.dumps(config, ensure_ascii=False, indent=2))
        return ""


def _redacted_config(config: dict[str, object]) -> dict[str, object]:
    """复制配置并把 Hook 共享密钥替换为掩码。"""
    sanitized = json.loads(json.dumps(config))
    http = sanitized.get("http")
    if isinstance(http, dict):
        headers = http.get("headers")
        if isinstance(headers, list):
            for header in headers:
                if isinstance(header, dict) and "value" in header:
                    header["value"] = "***"
    return sanitized
