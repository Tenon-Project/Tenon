import asyncio

from django.core.management.base import BaseCommand

from src.apps.tdengine.client import tdengine_client
from src.apps.tdengine.schema import ensure_stables


class Command(BaseCommand):
    """显式确保 TDengine 数据库和超级表已就绪的管理命令。"""

    help = "Ensure TDengine database and supertables exist. This is explicit and never runs from AppConfig.ready()."

    def handle(self, *args, **options):
        """执行 schema 初始化命令并输出就绪提示。

        Args:
            *args: 位置参数。
            **options: 命令选项字典。
        """
        asyncio.run(self._ensure())
        self.stdout.write(self.style.SUCCESS("TDengine schema is ready"))

    async def _ensure(self):
        """探测 TDengine 健康状态并创建数据库与超级表。

        Raises:
            RuntimeError: TDengine 健康检查失败。
        """
        healthy = await tdengine_client.health_check()
        if not healthy:
            raise RuntimeError("TDengine health check failed")
        await tdengine_client.ensure_database()
        await ensure_stables()
