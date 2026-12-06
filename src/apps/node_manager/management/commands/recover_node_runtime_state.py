from django.core.management.base import BaseCommand

from src.apps.node_manager.runtime_recovery import recover_node_runtime_state


class Command(BaseCommand):
    help = "Reset volatile node online/cache/event state. Run this from deployment or scheduler startup."

    def handle(self, *args, **options):
        result = recover_node_runtime_state()
        self.stdout.write(self.style.SUCCESS(
            "Node runtime state recovered: "
            f"offline={result.nodes_marked_offline}, "
            f"cache_deleted={result.cache_keys_deleted}, "
            f"events_closed={result.events_closed}"
        ))
