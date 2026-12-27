"""验证已安装插件的 manifest 与严格沙箱迁移状态。"""
import json
import os
from django.core.management.base import BaseCommand
from src.apps.plugin.core.manager import plugin_manager


class Command(BaseCommand):
    """校验已安装插件的 v1 manifest 或严格沙箱规则。"""

    help = "验证已安装插件的 v1 manifest；可用 --strict-sandbox 输出 0 信任沙箱迁移清单"

    def add_arguments(self, parser):
        """注册报告输出路径、插件目录与严格沙箱选项。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument("--output", default=None, help="输出 JSON 报告路径")
        parser.add_argument("--plugins-dir", default=None, help="插件目录，默认使用系统 PLUGINS_DIR")
        parser.add_argument("--strict-sandbox", action="store_true", help="执行 0 信任严格沙箱静态校验")
        parser.add_argument("--fail-on-issues", action="store_true", help="strict-sandbox 发现 error 时返回非 0")

    def handle(self, *args, **options):
        """验证已安装插件的 v1 manifest，或分发执行严格沙箱静态校验。

        Args:
            *args: 未使用的位置参数。
            **options: 控制输出路径与校验模式的已解析选项。
        """
        if options["strict_sandbox"]:
            return self._handle_strict_sandbox(options)

        results = []
        from src.apps.plugin.models import Plugin
        plugins = Plugin.objects.all().order_by("name")

        for plugin in plugins:
            plugin_id = plugin.name
            manifest = plugin.manifest or {}
            errors = []

            manifest_version = manifest.get('manifest_version')
            api_version = manifest.get('api_version')
            if manifest_version != 1:
                errors.append(f"manifest_version={manifest_version}, expected 1")
            if api_version != 1:
                errors.append(f"api_version={api_version}, expected 1")

            results.append({
                "plugin_id": plugin_id,
                "manifest_version": manifest_version,
                "api_version": api_version,
                "valid": len(errors) == 0,
                "errors": errors,
            })

        report = {
            "total": len(results),
            "valid": sum(1 for r in results if r["valid"]),
            "invalid": sum(1 for r in results if not r["valid"]),
            "plugins": results,
        }

        if options["output"]:
            with open(options["output"], "w") as f:
                json.dump(report, f, indent=2)
            self.stdout.write(f"报告已写入 {options['output']}")
        else:
            self.stdout.write(json.dumps(report, indent=2))

        invalid = report["invalid"]
        if invalid:
            self.stdout.write(self.style.ERROR(f"{invalid} 个插件不符合 v1 规范"))
        else:
            self.stdout.write(self.style.SUCCESS("所有插件符合 v1 规范"))

    def _handle_strict_sandbox(self, options):
        """对插件目录执行零信任严格沙箱静态校验。

        Args:
            options: 包含 ``plugins_dir``、``output`` 与 ``fail_on_issues`` 的已解析选项。

        Raises:
            SystemExit: 当发现错误且设置了 ``--fail-on-issues`` 时以退出码 1 退出。
        """
        from src.apps.plugin.core.strict_sandbox import build_strict_sandbox_summary, validate_plugins_directory

        plugins_dir = options["plugins_dir"] or plugin_manager.get_plugins_dir()
        reports = validate_plugins_directory(plugins_dir)
        report = build_strict_sandbox_summary(reports)
        report["plugins_dir"] = os.path.realpath(plugins_dir)

        if options["output"]:
            with open(options["output"], "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            self.stdout.write(f"严格沙箱报告已写入 {options['output']}")
        else:
            self.stdout.write(json.dumps(report, indent=2, ensure_ascii=False))

        if report["errors"]:
            self.stdout.write(self.style.WARNING(
                f"严格沙箱发现 {report['errors']} 个 error、{report['warnings']} 个 warning；现有插件仍可按兼容层运行。"
            ))
            if options["fail_on_issues"]:
                raise SystemExit(1)
        else:
            self.stdout.write(self.style.SUCCESS("严格沙箱未发现 error"))
