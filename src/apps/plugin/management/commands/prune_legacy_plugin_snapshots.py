"""有界清理旧版本无真实路径的运行态快照标记（默认预览）。"""
from django.core.management.base import BaseCommand

from src.apps.plugin.services.install_snapshots import (
    MAX_DELETE_PER_RUN,
    legacy_runtime_marker_candidates,
    prune_legacy_runtime_markers,
)


class Command(BaseCommand):
    help = "每次最多清理50条旧 runtime-snapshot 标记；每插件保留最新一条。执行前需完整备份数据库。"

    def add_arguments(self, parser):
        parser.add_argument("--limit", type=int, default=MAX_DELETE_PER_RUN)
        parser.add_argument("--apply", action="store_true", help="确认已完成数据库备份，执行一批清理")

    def handle(self, *args, **options):
        limit = options["limit"]
        if options["apply"]:
            removed = prune_legacy_runtime_markers(limit=limit)
            self.stdout.write(f"removed={removed}")
        else:
            candidates = legacy_runtime_marker_candidates(limit=limit)
            self.stdout.write(f"candidates={len(candidates)} (dry-run, bounded)")
