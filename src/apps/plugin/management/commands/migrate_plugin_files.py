"""管理命令：检查并执行插件数据目录的自动迁移。"""

from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from src.apps.plugin.core.file_paths import check_data_dir
from src.apps.plugin.core.data_migration import migrate_plugin_data
from src.apps.plugin.core.manager import plugin_manager


class Command(BaseCommand):
    """插件数据迁移管理命令：列出待迁移插件，--apply 时实际执行迁移。"""

    help = "检查插件自动迁移状态，可用 --apply 提前执行迁移。"

    def add_arguments(self, parser):
        """注册命令行参数：可选的插件 ID 与 --apply 执行开关。"""
        parser.add_argument("plugin_id", nargs="?")
        parser.add_argument("--apply", action="store_true")

    def handle(self, *args, **options):
        """检查插件数据迁移状态，--apply 时对每个待迁移插件执行迁移。

        Raises:
            CommandError: 插件目录重复或为链接、目录名与插件标识不一致、
                未找到指定插件或迁移过程失败。
        """
        requested = options["plugin_id"]
        found = False
        pending = {}
        seen = set()
        for directory, name, _ in plugin_manager.discover_all_plugin_dirs():
            if requested and requested != name:
                continue
            found = True
            if name in seen or Path(directory).is_symlink():
                raise CommandError(f"{name} 插件目录重复或为链接")
            seen.add(name)
            source = Path(directory) / "data"
            try:
                if not migrate_plugin_data(directory, name, dry_run=True):
                    continue
                if name != plugin_manager._loader.load_manifest(directory)["id"]:
                    raise CommandError(f"{name} 目录与插件标识不一致")
            except (ValueError, OSError) as exc:
                raise CommandError(f"{name} 无法迁移: {exc}") from exc
            pending[name] = source, check_data_dir(name)
        if requested and not found:
            raise CommandError("未找到指定插件")
        for name, (source, target) in pending.items():
            self.stdout.write(f"{name}  {source} → {target}")
            if options["apply"]:
                try:
                    migrate_plugin_data(str(source.parent), name)
                except (ValueError, OSError) as exc:
                    raise CommandError(f"{name} 无法迁移: {exc}") from exc
        self.stdout.write(f"{'已迁移' if options['apply'] else '待迁移'} {len(pending)} 个插件")
