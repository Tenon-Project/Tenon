import asyncio

from django.core.management.base import BaseCommand

from src.apps.tdengine.client import tdengine_client
from src.apps.tdengine.schema import ensure_stables


class Command(BaseCommand):
    help = "Ensure TDengine database and supertables exist. This is explicit and never runs from AppConfig.ready()."

    def handle(self, *args, **options):
        asyncio.run(self._ensure())
        self.stdout.write(self.style.SUCCESS("TDengine schema is ready"))

    async def _ensure(self):
        healthy = await tdengine_client.health_check()
        if not healthy:
            raise RuntimeError("TDengine health check failed")
        await tdengine_client.ensure_database()
        await ensure_stables()
