"""Tenon plugin developer toolchain."""

from __future__ import annotations

import json
import os

from django.core.management.base import BaseCommand, CommandError

from src.plugin_sdk.tools.manifest import KNOWN_PLUGIN_PERMISSIONS, validate_plugin_directory
from src.plugin_sdk.tools.packager import package_plugin
from src.plugin_sdk.tools.scaffold import scaffold_plugin


class Command(BaseCommand):
    help = "插件 SDK 工具链：创建、校验、打包插件"

    def add_arguments(self, parser):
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
