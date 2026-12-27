"""Tenon 插件开发者工具链。"""

from __future__ import annotations

import json
import os

from django.core.management.base import BaseCommand, CommandError

from src.plugin_sdk.tools.manifest import KNOWN_PLUGIN_PERMISSIONS, validate_plugin_directory
from src.plugin_sdk.tools.packager import package_plugin
from src.plugin_sdk.tools.scaffold import scaffold_plugin


class Command(BaseCommand):
    """用于创建脚手架、校验和打包插件的 SDK 工具链命令。"""

    help = "插件 SDK 工具链：创建、校验、打包插件"

    def add_arguments(self, parser):
        """注册 ``new``、``validate``、``package`` 和 ``permissions`` 子命令。

        Args:
            parser: Django 管理命令参数解析器。
        """
        subparsers = parser.add_subparsers(dest="subcommand", required=True)

        new_parser = subparsers.add_parser("new", help="创建 SDK 插件脚手架")
        new_parser.add_argument("plugin_id")
        new_parser.add_argument("--target-dir", default="plugins")
        new_parser.add_argument("--name", default="")
        new_parser.add_argument("--author", default="")
        new_parser.add_argument("--description", default="")
        new_parser.add_argument("--with-frontend", action="store_true")
        new_parser.add_argument("--no-tests", action="store_true")
        new_parser.add_argument("--force", action="store_true")

        validate_parser = subparsers.add_parser("validate", help="校验插件 manifest 和 SDK 边界")
        validate_parser.add_argument("plugin_dir")
        validate_parser.add_argument("--no-source", action="store_true")
        validate_parser.add_argument("--fail-on-warnings", action="store_true")

        package_parser = subparsers.add_parser("package", help="校验并打包插件 zip")
        package_parser.add_argument("plugin_dir")
        package_parser.add_argument("--output", default="")
        package_parser.add_argument("--filename", default="")
        package_parser.add_argument("--no-validate", action="store_true")
        package_parser.add_argument("--fail-on-warnings", action="store_true")

        subparsers.add_parser("permissions", help="列出 SDK 工具已知插件权限")

    def handle(self, *args, **options):
        """分发请求的插件 SDK 子命令并输出 JSON 结果。

        Args:
            *args: 未使用的位置参数。
            **options: 已解析的子命令选项。

        Raises:
            CommandError: 当子命令未知或校验/打包失败时抛出。
        """
        subcommand = options["subcommand"]
        if subcommand == "new":
            payload = self._new(options)
        elif subcommand == "validate":
            payload = self._validate(options)
        elif subcommand == "package":
            payload = self._package(options)
        elif subcommand == "permissions":
            payload = {"permissions": sorted(KNOWN_PLUGIN_PERMISSIONS)}
        else:
            raise CommandError(f"未知子命令: {subcommand}")

        self.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2))

    def _new(self, options):
        """基于 SDK 模板创建新插件目录脚手架。

        Args:
            options: ``new`` 子命令的已解析 CLI 选项。

        Returns:
            序列化后的脚手架创建结果字典。
        """
        result = scaffold_plugin(
            options["plugin_id"],
            options["target_dir"],
            name=options["name"],
            author=options["author"],
            description=options["description"],
            force=options["force"],
            with_frontend=options["with_frontend"],
            with_tests=not options["no_tests"],
        )
        return result.to_dict()

    def _validate(self, options):
        """校验插件目录清单及 SDK 边界规范。

        Args:
            options: ``validate`` 子命令的已解析 CLI 选项。

        Returns:
            序列化后的校验报告字典。

        Raises:
            CommandError: 当校验失败，或启用 ``--fail-on-warnings`` 且存在告警时抛出。
        """
        report = validate_plugin_directory(
            options["plugin_dir"],
            check_source=not options["no_source"],
        )
        warnings = [issue for issue in report.issues if issue.severity == "warning"]
        payload = report.to_dict()
        if not report.valid or (warnings and options["fail_on_warnings"]):
            raise CommandError(json.dumps(payload, ensure_ascii=False, indent=2))
        return payload

    def _package(self, options):
        """校验并将插件目录打包为 zip 压缩包。

        Args:
            options: ``package`` 子命令的已解析 CLI 选项。

        Returns:
            序列化后的打包结果字典。

        Raises:
            CommandError: 当打包过程失败时抛出。
        """
        try:
            result = package_plugin(
                options["plugin_dir"],
                output_dir=options["output"] or os.path.join(options["plugin_dir"], "dist"),
                filename=options["filename"],
                validate=not options["no_validate"],
                allow_warnings=not options["fail_on_warnings"],
            )
        except Exception as exc:
            raise CommandError(str(exc)) from exc
        return result.to_dict()
