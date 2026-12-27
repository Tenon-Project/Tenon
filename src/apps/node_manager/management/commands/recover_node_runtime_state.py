"""节点运行时易变状态（在线标记 / 缓存 / 未关闭事件）恢复管理命令。"""
from django.core.management.base import BaseCommand

from src.apps.node_manager.runtime_recovery import recover_node_runtime_state


class Command(BaseCommand):
    """把节点易变运行时状态复位为一致基线；供部署或调度器启动时调用。"""

    help = "Reset volatile node online/cache/event state. Run this from deployment or scheduler startup."

    def handle(self, *args, **options):
        """执行恢复并输出各项统计（离线节点数、删除缓存键数、关闭事件数）。"""
        result = recover_node_runtime_state()
        self.stdout.write(self.style.SUCCESS(
            "Node runtime state recovered: "
            f"offline={result.nodes_marked_offline}, "
            f"cache_deleted={result.cache_keys_deleted}, "
            f"events_closed={result.events_closed}"
        ))
