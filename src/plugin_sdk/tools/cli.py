"""Tenon 插件 SDK 命令行入口。

提供以下命令：

- ``new``       : 生成新插件脚手架。
- ``validate``  : 校验 ``plugin.yaml`` 与后端源码合规性。
- ``package``   : 校验后打包成可分发的插件 zip。
- ``migrate``   : 将旧版 ``pluginsdk`` 导入批量改写为现代 SDK 导入。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from src.plugin_sdk.tools.devtools import (
    analyze_plugin,
    build_dev_report,
    debug_plugin,
    doctor_plugin,
    install_local_plugin,
    profile_plugin,
    release_plugin,
    run_hmr_dev_server,
    run_test,
    _read_json,
    typegen_plugin,
    watch_dev_plugin,
)
from src.plugin_sdk.tools.manifest import validate_plugin_directory
from src.plugin_sdk.tools.migrator import migrate_directory
from src.plugin_sdk.tools.packager import package_plugin
from src.plugin_sdk.tools.scaffold import scaffold_plugin

TEST_TARGETS = {"all", "unit", "component", "contract", "e2e", "security", "a11y"}


def _print_json(payload: dict):
    """以缩进 JSON 形式打印结果载荷。"""
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _cmd_new(args) -> int:
    """执行 ``new`` 命令：生成新插件脚手架。"""
    result = scaffold_plugin(
        args.plugin_id,
        args.target_dir,
        name=args.name,
        author=args.author,
        description=args.description,
        force=args.force,
        with_frontend=args.with_frontend,
        with_tests=not args.no_tests,
    )
    _print_json(result.to_dict())
    return 0


def _cmd_validate(args) -> int:
    """执行 ``validate`` 命令：校验插件目录合规性。"""
    report = validate_plugin_directory(args.plugin_dir, check_source=not args.no_source)
    _print_json(report.to_dict())
    return 0 if report.valid else 1


def _cmd_package(args) -> int:
    """执行 ``package`` 命令：校验后打包插件 zip。"""
    result = package_plugin(
        args.plugin_dir,
        output_dir=args.output,
        filename=args.filename,
        validate=not args.no_validate,
        allow_warnings=args.allow_warnings,
    )
    _print_json(result.to_dict())
    return 0


def _cmd_migrate(args) -> int:
    """执行 ``migrate`` 命令：批量改写旧版 ``pluginsdk`` 导入。"""
    report = migrate_directory(args.target, dry_run=args.dry_run)
    _print_json(report.to_dict())
    # 退出码：当存在未改写的残留 pluginsdk 引用时返回 1。
    has_residual = any("residual" in note for f in report.files for note in f.notes)
    return 1 if has_residual else 0


def _cmd_dev(args) -> int:
    """执行 ``dev`` 命令：HMR dev server、watch 校验或 dev 报告。"""
    if args.hmr:
        report = run_hmr_dev_server(
            args.plugin_dir,
            bind=args.hmr_bind,
            port=args.hmr_port,
            dry_run=args.hmr_dry_run,
            timeout_seconds=args.hmr_timeout,
        )
        _print_json(report.to_dict())
        return 0 if report.to_dict()["ok"] else 1
    if args.watch:
        report = watch_dev_plugin(
            args.plugin_dir,
            host=args.host,
            token=args.token,
            interval=args.interval,
            write_types=args.typegen,
            reload_plugin=not args.no_reload,
            max_events=args.max_events,
        )
        _print_json(report.to_dict())
        return 0 if report.to_dict()["ok"] else 1
    report = build_dev_report(args.plugin_dir)
    _print_json(report.to_dict())
    return 0 if report.to_dict()["ok"] else 1


def _cmd_doctor(args) -> int:
    """执行 ``doctor`` 命令：检查插件开发环境与边界。"""
    report = doctor_plugin(args.plugin_dir)
    _print_json(report.to_dict())
    return 0 if report.to_dict()["ok"] else 1


def _cmd_test(args) -> int:
    """执行 ``test`` 命令：解析目标与目录参数后运行测试计划。"""
    first = str(args.target_or_plugin_dir or "all")
    second = str(args.plugin_dir_or_target or "")
    if first in TEST_TARGETS:
        target = first
        plugin_dir = second or "."
    elif second in TEST_TARGETS:
        plugin_dir = first
        target = second
    else:
        plugin_dir = first
        target = "all"
    report = run_test(plugin_dir, target, passthrough=args.run)
    _print_json(report.to_dict())
    if not report.to_dict()["ok"]:
        return 1
    for result in report.data.get("results", []):
        if isinstance(result, dict) and result.get("returncode", 0) != 0:
            return int(result.get("returncode") or 1)
    return 0


def _cmd_analyze(args) -> int:
    """执行 ``analyze`` 命令：分析前端包体积与构建预算。"""
    report = analyze_plugin(args.plugin_dir)
    _print_json(report.to_dict())
    return 0 if report.to_dict()["ok"] else 1


def _cmd_profile(args) -> int:
    """执行 ``profile`` 命令：检查性能与资源释放风险。"""
    report = profile_plugin(args.plugin_dir)
    _print_json(report.to_dict())
    return 0 if report.to_dict()["ok"] else 1


def _cmd_typegen(args) -> int:
    """执行 ``typegen`` 命令：生成编辑器类型声明建议。"""
    report = typegen_plugin(args.plugin_dir, write=args.write)
    _print_json(report.to_dict())
    return 0 if report.to_dict()["ok"] else 1


def _cmd_debug(args) -> int:
    """执行 ``debug`` 命令：调用或生成宿主 debug/devtools 请求。"""
    report = debug_plugin(
        args.plugin_dir,
        args.debug_action,
        host=args.host,
        token=args.token,
        route_path=args.route_path,
        method=args.method,
        payload=_read_json(args.payload_json, default={}),
        query=_read_json(args.query_json, default={}),
        stream_id=args.stream_id,
        storage_key=args.storage_key,
        session_id=args.session_id,
        limit=args.limit,
    )
    _print_json(report.to_dict())
    return 0 if report.to_dict()["ok"] else 1


def _cmd_install_local(args) -> int:
    """执行 ``install-local`` 命令：本地打包并可选上传安装。"""
    report = install_local_plugin(
        args.plugin_dir,
        host=args.host,
        token=args.token,
        output=args.output,
        confirm_sandbox_disable=args.confirm_sandbox_disable,
    )
    _print_json(report.to_dict())
    return 0 if report.to_dict()["ok"] else 1


def _cmd_release(args) -> int:
    """执行 ``release`` 命令：生成发布包、SHA-256、SBOM 与构建元数据。"""
    report = release_plugin(
        args.plugin_dir,
        output=args.output,
        filename=args.filename,
        allow_warnings=args.allow_warnings,
        write_metadata=args.write_metadata,
    )
    _print_json(report.to_dict())
    return 0 if report.to_dict()["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    """构建命令行参数解析器并注册全部子命令。"""
    parser = argparse.ArgumentParser(prog="tenon-plugin", description="Tenon 插件 SDK 工具链")
    subparsers = parser.add_subparsers(dest="command", required=True)

    new_parser = subparsers.add_parser("new", help="创建 SDK 插件脚手架")
    new_parser.add_argument("plugin_id")
    new_parser.add_argument("--target-dir", default="plugins")
    new_parser.add_argument("--name", default="")
    new_parser.add_argument("--author", default="")
    new_parser.add_argument("--description", default="")
    new_parser.add_argument("--with-frontend", action="store_true")
    new_parser.add_argument("--no-tests", action="store_true")
    new_parser.add_argument("--force", action="store_true")
    new_parser.set_defaults(func=_cmd_new)

    validate_parser = subparsers.add_parser("validate", help="校验插件 manifest 和 SDK 边界")
    validate_parser.add_argument("plugin_dir", nargs="?", default=".")
    validate_parser.add_argument("--no-source", action="store_true", help="只校验 plugin.yaml，不扫描后端源码")
    validate_parser.set_defaults(func=_cmd_validate)

    package_parser = subparsers.add_parser("package", help="打包插件 zip")
    package_parser.add_argument("plugin_dir", nargs="?", default=".")
    package_parser.add_argument("--output", default="")
    package_parser.add_argument("--filename", default="")
    package_parser.add_argument("--no-validate", action="store_true")
    package_parser.add_argument("--allow-warnings", action="store_true")
    package_parser.set_defaults(func=_cmd_package)

    migrate_parser = subparsers.add_parser(
        "migrate",
        help="将旧版 pluginsdk 导入批量改写为 src.plugin_sdk",
    )
    migrate_parser.add_argument(
        "target",
        nargs="?",
        default="plugins",
        help="单个插件目录或包含多个插件的父目录",
    )
    migrate_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="只打印变更而不写回文件",
    )
    migrate_parser.set_defaults(func=_cmd_migrate)

    dev_parser = subparsers.add_parser("dev", help="检查本地插件 dev/HMR 工程配置")
    dev_parser.add_argument("plugin_dir", nargs="?", default=".")
    dev_parser.add_argument("--host", default="", help="宿主开发地址；配合 --watch 时用于触发插件 reload")
    dev_parser.add_argument("--token", default="", help="Bearer token；配合 --host 调用宿主 reload")
    dev_parser.add_argument("--watch", action="store_true", help="监听 manifest/backend/frontend 变化并执行快速校验")
    dev_parser.add_argument("--interval", type=float, default=1.0, help="watch 轮询间隔秒数")
    dev_parser.add_argument("--typegen", action="store_true", help="watch 变化时同步刷新编辑器类型声明")
    dev_parser.add_argument("--no-reload", action="store_true", help="watch 变化时不调用宿主插件 reload")
    dev_parser.add_argument("--max-events", type=int, default=0, help="watch 处理指定次数后退出；默认持续运行")
    dev_parser.add_argument("--hmr", action="store_true", help="启动插件 frontend dev server，提供 Vue/Vite HMR")
    dev_parser.add_argument("--hmr-bind", default="127.0.0.1", help="HMR dev server 绑定地址")
    dev_parser.add_argument("--hmr-port", type=int, default=5173, help="HMR dev server 端口")
    dev_parser.add_argument("--hmr-timeout", type=int, default=0, help="HMR dev server 最多运行秒数；默认持续运行")
    dev_parser.add_argument("--hmr-dry-run", action="store_true", help="只输出 HMR 启动命令，不启动长期进程")
    dev_parser.set_defaults(func=_cmd_dev)

    doctor_parser = subparsers.add_parser("doctor", help="检查插件开发环境、manifest、类型补全和安全边界")
    doctor_parser.add_argument("plugin_dir", nargs="?", default=".")
    doctor_parser.set_defaults(func=_cmd_doctor)

    test_parser = subparsers.add_parser("test", help="运行或计划插件 unit/component/contract/e2e/security/a11y 测试")
    test_parser.add_argument("target_or_plugin_dir", nargs="?", default="all")
    test_parser.add_argument("plugin_dir_or_target", nargs="?", default="")
    test_parser.add_argument("--run", action="store_true", help="实际执行发现到的 pytest/npm 脚本；默认只做计划和契约校验")
    test_parser.set_defaults(func=_cmd_test)

    analyze_parser = subparsers.add_parser("analyze", help="分析插件前端包体积和构建预算")
    analyze_parser.add_argument("plugin_dir", nargs="?", default=".")
    analyze_parser.set_defaults(func=_cmd_analyze)

    profile_parser = subparsers.add_parser("profile", help="检查插件性能和资源释放风险")
    profile_parser.add_argument("plugin_dir", nargs="?", default=".")
    profile_parser.set_defaults(func=_cmd_profile)

    typegen_parser = subparsers.add_parser("typegen", help="生成插件编辑器类型声明建议")
    typegen_parser.add_argument("plugin_dir", nargs="?", default=".")
    typegen_parser.add_argument("--write", action="store_true", help="写入 tenon-plugin-env.d.ts、tsconfig.plugin.json、pyrightconfig.json 和 VS Code 设置")
    typegen_parser.set_defaults(func=_cmd_typegen)

    debug_parser = subparsers.add_parser("debug", help="调用或生成宿主插件 debug/devtools 请求")
    debug_parser.add_argument(
        "debug_action",
        choices=["diagnostics", "start-trace", "stop-trace", "tail-traces", "api-probe", "stream-probe", "storage-probe"],
    )
    debug_parser.add_argument("plugin_dir", nargs="?", default=".")
    debug_parser.add_argument("--host", default="", help="宿主地址，例如 http://127.0.0.1:8000")
    debug_parser.add_argument("--token", default="", help="Bearer token；传入后实际调用宿主 API")
    debug_parser.add_argument("--route-path", default="", help="api-probe 路由路径，或 stream/storage probe 的目标")
    debug_parser.add_argument("--method", default="GET", choices=["GET", "POST", "PUT", "PATCH", "DELETE"])
    debug_parser.add_argument("--payload-json", default="", help="JSON 请求体")
    debug_parser.add_argument("--query-json", default="", help="JSON 查询参数")
    debug_parser.add_argument("--stream-id", default="", help="stream-probe 的 stream id")
    debug_parser.add_argument("--storage-key", default="", help="storage-probe 的对象 key")
    debug_parser.add_argument("--session-id", default="", help="stop-trace 的 trace session id")
    debug_parser.add_argument("--limit", type=int, default=200, help="tail-traces 返回数量")
    debug_parser.set_defaults(func=_cmd_debug)

    install_local_parser = subparsers.add_parser("install-local", help="本地打包并可选上传安装到宿主")
    install_local_parser.add_argument("plugin_dir", nargs="?", default=".")
    install_local_parser.add_argument("--output", default="")
    install_local_parser.add_argument("--host", default="", help="宿主地址；不传时只打包并给出安装端点")
    install_local_parser.add_argument("--token", default="")
    install_local_parser.add_argument("--confirm-sandbox-disable", action="store_true")
    install_local_parser.set_defaults(func=_cmd_install_local)

    release_parser = subparsers.add_parser("release", help="生成发布包、SHA-256、SBOM 和 build metadata")
    release_parser.add_argument("plugin_dir", nargs="?", default=".")
    release_parser.add_argument("--output", default="")
    release_parser.add_argument("--filename", default="")
    release_parser.add_argument("--allow-warnings", action="store_true")
    release_parser.add_argument("--write-metadata", action="store_true", help="写入 .build.json 和 .sbom.json")
    release_parser.set_defaults(func=_cmd_release)

    return parser


def main(argv: list[str] | None = None) -> int:
    """命令行主入口：解析参数、分发子命令并输出 JSON 结果。

    Args:
        argv: 命令行参数列表；缺省时读取 ``sys.argv``。

    Returns:
        进程退出码：成功为 0，校验失败为 1，异常为 2。
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        _print_json({
            "valid": False,
            "error": str(exc),
            "cwd": str(Path.cwd()),
        })
        return 2


if __name__ == "__main__":
    sys.exit(main())
