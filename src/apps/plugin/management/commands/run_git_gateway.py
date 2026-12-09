"""管理命令：运行独立 Git Smart HTTP 数据面。"""
from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from src.apps.core.preflight import run_preflight


class Command(BaseCommand):
    """启动 Git 推送数据面进程（uvicorn 流式 ASGI）。"""

    help = "运行独立 Git Smart HTTP 数据面（需要 Redis + S3）"

    def add_arguments(self, parser) -> None:
        """允许本地覆盖监听地址与端口。"""
        parser.add_argument("--host", default="", help="监听地址（默认取 GIT_GATEWAY_HOST）")
        parser.add_argument("--port", type=int, default=0, help="监听端口（默认取 GIT_GATEWAY_PORT）")

    def handle(self, *args, **options) -> None:
        """执行 preflight 后启动 uvicorn。"""
        report = run_preflight(required=frozenset({"redis", "s3"}))
        if not report.passed:
            failures = ", ".join(
                f"{item.name}: {item.detail}" for item in report.blocking_failures
            )
            raise CommandError(f"Git 数据面启动前检查失败: {failures}")

        from src.apps.s3_storage.state import is_s3_configured

        if not is_s3_configured():
            raise CommandError("Git 直推需要 S3 对象存储（当前为本地存储模式）")

        from src.apps.plugin.core.git_push_gateway.main import run_gateway

        run_gateway(host=str(options.get("host") or ""), port=int(options.get("port") or 0))
