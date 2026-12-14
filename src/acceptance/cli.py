"""验收框架命令行入口。

用法::

    python3 -m src.acceptance env [--param k=v ...]
    python3 -m src.acceptance discover [--param k=v ...]
    python3 -m src.acceptance stack up|down|status [--param k=v ...]
    python3 -m src.acceptance node attach|purge|status [--param k=v ...]
    python3 -m src.acceptance run [--suite <id>] [--suite-file <path>]
                                [--steps a,b] [--param k=v ...]
    python3 -m src.acceptance report <run_dir>

``run`` 的完整序列（test-stack profile）：
解析参数 → 栈启动/无头安装/插件启用 → 带探测的再解析 → 节点接线 →
执行套件阶段（浏览器/运维）→ 统一报告 → 按台账回收（keep_on_failure 时保留）。

退出码：0=无失败阶段，1=存在失败阶段，2=参数/环境错误。
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from src.acceptance.discover import build_probes
from src.acceptance.evidence import RunContext
from src.acceptance.params import (
    ResolvedParams, ParamError, parse_cli_params, resolve,
    run_state_snapshot,
)
from src.acceptance.profiles import build_default_registry, build_sources
from src.acceptance.runner import Runner, Suite


def _resolve(cli_params: Mapping[str, str], profile_path: str | None,
             run_state: Mapping[str, Any] | None = None,
             probes: Mapping[str, Any] | None = None,
             require_discovery: tuple[str, ...] = (),
             suite_params: Mapping[str, Any] | None = None) -> ResolvedParams:
    """组装来源并解析（env 变量恒参与；suite 层为最低优先级默认值）。"""
    registry = build_default_registry()
    sources = build_sources(registry, profile_path=profile_path,
                            cli_params=cli_params, run_state=run_state,
                            env=os.environ, suite_params=suite_params)
    return resolve(registry, sources, probes=probes,
                   require_discovery=require_discovery)


def _mask_display(params: ResolvedParams) -> None:
    registry = build_default_registry()
    masked = params.masked(registry)
    for name in sorted(masked):
        provenance = params.provenance.get(name, '')
        print(f'{name:32s} = {masked[name]}   [{provenance}]')
    if params.warnings:
        print('─ 告警 ─')
        for warning in params.warnings:
            print(f'  {warning}')
    if params.missing:
        print('─ 缺失 ─')
        for name in params.missing:
            print(f'  {name}')


def cmd_env(args: argparse.Namespace) -> int:
    try:
        cli_params = parse_cli_params(args.param)
        params = _resolve(cli_params, args.profile)
    except ParamError as exc:
        print(f'参数解析失败：{exc}', file=sys.stderr)
        return 2
    _mask_display(params)
    return 0


def cmd_discover(args: argparse.Namespace) -> int:
    """执行全部探测并把结果回写运行态文件（供后续 run 复用）。"""
    try:
        cli_params = parse_cli_params(args.param)
        params = _resolve(cli_params, args.profile,
                          probes=build_probes())
    except ParamError as exc:
        print(f'探测失败：{exc}', file=sys.stderr)
        return 2
    _mask_display(params)
    state_file = Path(str(params.get('state_file', '')))
    if state_file:
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(
            json.dumps(params.to_dict(include_secrets=True),
                       ensure_ascii=False, indent=2), encoding='utf-8')
        os.chmod(state_file, 0o600)
        print(f'运行态已写入：{state_file}（0600）')
    return 0


def _work_dir(params: ResolvedParams) -> Path:
    """运行目录：相对路径锚定仓库根（不随调用方 CWD 漂移——
    Playwright 子进程 cwd 是 web_develop，相对路径会解析错位）。"""
    work = Path(str(params.get('work_dir', 'work')))
    if not work.is_absolute():
        work = Path(str(params.get('repo_root', '.'))).resolve() / work
    return work


def _make_ctx(params: ResolvedParams, report_dir: str | None) -> RunContext:
    work_dir = _work_dir(params)
    if report_dir:
        report = Path(report_dir)
        if not report.is_absolute():
            report = Path(str(params.get('repo_root', '.'))).resolve() / report
    else:
        report = work_dir / 'reports' / time.strftime('%Y%m%d-%H%M%S')
    registry = build_default_registry()
    return RunContext(work_dir, report, params, registry)


def cmd_stack(args: argparse.Namespace) -> int:
    from src.acceptance import stack
    try:
        params = _resolve(parse_cli_params(args.param), args.profile)
    except ParamError as exc:
        print(f'参数解析失败：{exc}', file=sys.stderr)
        return 2
    if str(params.get('profile', '')) != 'test-stack':
        print('栈生命周期仅适用于 profile=test-stack（dev 为只读探测）',
              file=sys.stderr)
        return 2
    ctx = _make_ctx(params, args.report_dir)
    try:
        if args.stack_command == 'up':
            params = stack.start_stack(ctx, params)
            if params.get_bool('do_install'):
                print(stack.install_panel(ctx, params))
            if params.get_bool('do_enable_plugins'):
                print(stack.enable_plugins(ctx, params))
        elif args.stack_command == 'down':
            print(stack.teardown_stack(ctx, params,
                                       with_volumes=not args.no_volumes,
                                       with_images=args.images))
        else:
            print(json.dumps(stack.stack_status(_work_dir(params)),
                             ensure_ascii=False, indent=2))
    except (stack.StackError, ParamError) as exc:
        print(f'栈操作失败：{exc}', file=sys.stderr)
        return 1
    return 0


def cmd_node(args: argparse.Namespace) -> int:
    from src.acceptance import nodeops
    try:
        params = _resolve(parse_cli_params(args.param), args.profile)
    except ParamError as exc:
        print(f'参数解析失败：{exc}', file=sys.stderr)
        return 2
    ctx = _make_ctx(params, args.report_dir)
    try:
        if args.node_command == 'attach':
            print(nodeops.attach_nodes(ctx, params))
        elif args.node_command == 'purge':
            print(nodeops.purge_nodes(ctx, params))
        else:
            print(json.dumps(nodeops.node_status(ctx, params),
                             ensure_ascii=False, indent=2))
    except (nodeops.NodeOpsError, ParamError) as exc:
        print(f'节点操作失败：{exc}', file=sys.stderr)
        return 1
    return 0


def _load_suite(args: argparse.Namespace) -> Suite:
    """套件来源：内置宿主域套件 或 --suite-file YAML（插件域套件放插件目录）。"""
    from src.acceptance.suites import load_suite
    if args.suite_file:
        return load_suite(Path(args.suite_file))
    suite_id = args.suite or 'host'
    return load_suite(None, suite_id=suite_id)


def cmd_run(args: argparse.Namespace) -> int:
    from src.acceptance import nodeops, stack
    started_at = time.strftime('%Y-%m-%d %H:%M:%S%z')
    # 套件先于参数解析载入：套件级 params: 默认值（最低优先级）
    # 必须进入第一遍解析——plugins_to_enable 等在栈准备期消费
    try:
        suite = _load_suite(args)
    except ValueError as exc:
        print(f'套件加载失败：{exc}', file=sys.stderr)
        return 2
    try:
        cli_params = parse_cli_params(args.param)
        # 第一遍：仅本机探测（external_ip），栈未启动不依赖面板
        params = _resolve(cli_params, args.profile,
                          probes={'external_ip':
                                  build_probes()['external_ip']},
                          suite_params=suite.params)
    except ParamError as exc:
        print(f'参数解析失败：{exc}', file=sys.stderr)
        return 2
    # --steps 先于栈操作校验：全未知 ID 时 fail-fast，不产生任何栈副作用
    wanted: tuple[str, ...] = ()
    if args.steps:
        wanted = tuple(item.strip() for item in args.steps.split(',')
                       if item.strip())
        known = {phase.id for phase in suite.phases}
        unknown = [item for item in wanted if item not in known]
        if len(unknown) == len(wanted):
            print(f'--steps 全部为未知阶段 ID：{", ".join(unknown)}'
                  f'（可用：{", ".join(sorted(known))}）', file=sys.stderr)
            return 2
        if unknown:
            print(f'--steps 含未知阶段 ID（已忽略）：{", ".join(unknown)}',
                  file=sys.stderr)
            wanted = tuple(item for item in wanted if item in known)
        suite = Suite(suite.id, suite.title,
                      tuple(p for p in suite.phases if p.id in wanted),
                      suite.description, params=suite.params)
    ctx = _make_ctx(params, args.report_dir)
    ctx.log(f'═══ 验收运行 {params.get("run_name", "")} / '
            f'{params.get("profile", "")} ═══')
    environment = {
        'platform': platform.platform(),
        'python': platform.python_version(),
        'work_dir': str(ctx.work_dir),
    }
    is_stack_profile = str(params.get('profile', '')) == 'test-stack'
    try:
        if is_stack_profile:
            params = stack.start_stack(ctx, params)
            if params.get_bool('do_install'):
                ctx.log('无头安装')
                ctx.log(stack.install_panel(ctx, params))
            if params.get_bool('do_enable_plugins'):
                ctx.log('插件启用审批闭环')
                ctx.log(stack.enable_plugins(ctx, params))
        # 节点接线先于全量探测：节点 UUID 只有节点在面板存在后才可探测
        nodeops.attach_nodes(ctx, params)
        # 第二遍：栈与节点就绪后全量探测（安装状态/节点 UUID/TOTP 等）
        # run_state 剔除派生值：run 层优先级高于 derive，回灌旧派生结果
        # 会把联动钉死（端口改绑后 URL 类派生参数不跟随）
        run_state = run_state_snapshot(params)
        params = _resolve(cli_params, args.profile, run_state=run_state,
                          probes=build_probes(), suite_params=suite.params)
        ctx.params = params
        for warning in params.warnings:
            ctx.log(f'参数告警：{warning}')
        ctx.write_params_files()
    except (stack.StackError, nodeops.NodeOpsError, ParamError) as exc:
        ctx.log(f'前置失败：{exc}')
        # 已接线的宿主侧节点进程/容器尽力回收（面板节点行与栈保留供排查）
        try:
            ctx.log(f'清理本轮节点资源：{nodeops.purge_nodes(ctx, params)}')
        except (nodeops.NodeOpsError, ParamError) as cleanup_exc:
            ctx.log(f'节点资源清理失败（残留清单见台账）：{cleanup_exc}')
        ctx.write_report([], started_at, environment)
        print(f'验收前置失败：{exc}', file=sys.stderr)
        return 1

    runner = Runner(Path(str(params.get('repo_root', '.'))))
    phases = runner.run_suite(ctx, params, suite)
    report_path = ctx.write_report(phases, started_at, environment)
    failed = [p for p in phases if p.status in {'failed', 'error'}]
    if wanted:
        # 显式点名的阶段：跳过也按失败计（要求的验收未执行），
        # 让 keep_on_failure 保留现场排查，避免「全跳过」空壳放行
        failed += [p for p in phases if p.status == 'skipped']

    keep = params.get_bool('keep_on_failure') and bool(failed)
    if is_stack_profile and not keep:
        try:
            ctx.log('回收本轮资源（节点→栈）')
            ctx.log(nodeops.purge_nodes(ctx, params))
            ctx.log(stack.teardown_stack(ctx, params, with_volumes=True,
                                         with_images=False))
        except (stack.StackError, nodeops.NodeOpsError) as exc:
            ctx.log(f'回收失败（资源可能残留，见报告台账）：{exc}')
    elif keep:
        ctx.log('存在失败且 keep_on_failure=true：保留运行现场')
    print(f'报告：{report_path}')
    return 1 if failed else 0


def cmd_report(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir)
    report = run_dir / 'report.json'
    if not report.is_file():
        # 兼容直接给 report 目录
        report = (run_dir / 'report.json') if run_dir.is_dir() else run_dir
    if not report.is_file():
        print(f'未找到 report.json：{args.run_dir}', file=sys.stderr)
        return 2
    payload = json.loads(report.read_text(encoding='utf-8'))
    summary = payload.get('summary', {})
    print(json.dumps({'run_name': payload.get('run_name'),
                      'profile': payload.get('profile'),
                      'started_at': payload.get('started_at'),
                      'summary': summary}, ensure_ascii=False, indent=2))
    for phase in payload.get('phases', []):
        mark = {'passed': 'PASS', 'failed': 'FAIL', 'error': 'ERROR',
                'skipped': 'SKIP'}.get(phase.get('status'), phase.get('status'))
        print(f"[{mark}] {phase.get('title')}: {phase.get('detail')}")
    return 1 if summary.get('failed') else 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--profile', default=None, help='profile YAML 路径')
    common.add_argument('--param', action='append', default=[],
                        help='k=v 参数（可重复，优先级最高）')
    common.add_argument('--report-dir', default=None,
                        help='报告目录（缺省 work_dir/reports/<时间戳>）')
    parser = argparse.ArgumentParser(
        prog='acceptance', description='Tenon 验收框架（浏览器验收 + 统一参数/环境适配）')
    sub = parser.add_subparsers(dest='command', required=True)

    sub.add_parser('env', parents=[common], help='展示解析后的参数（敏感值掩码）')
    sub.add_parser('discover', parents=[common], help='执行探测并回写运行态')

    stack_p = sub.add_parser('stack', parents=[common], help='测试栈生命周期')
    stack_p.add_argument('stack_command', choices=['up', 'down', 'status'])
    stack_p.add_argument('--no-volumes', action='store_true',
                         help='down 时保留卷')
    stack_p.add_argument('--images', action='store_true',
                         help='down 时删除本轮构建镜像')

    node_p = sub.add_parser('node', parents=[common], help='节点接线')
    node_p.add_argument('node_command', choices=['attach', 'purge', 'status'])

    run_p = sub.add_parser('run', parents=[common], help='完整验收运行')
    run_p.add_argument('--suite', default=None, help='内置套件 ID（缺省 host）')
    run_p.add_argument('--suite-file', default=None,
                       help='套件 YAML（插件域套件随插件目录提供）')
    run_p.add_argument('--steps', default=None, help='逗号分隔步骤 ID（覆盖套件）')

    report_p = sub.add_parser('report', parents=[common], help='展示既有运行报告')
    report_p.add_argument('run_dir')
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        'env': cmd_env, 'discover': cmd_discover, 'stack': cmd_stack,
        'node': cmd_node, 'run': cmd_run, 'report': cmd_report,
    }
    try:
        return handlers[args.command](args)
    except KeyboardInterrupt:
        print('\n已中断', file=sys.stderr)
        return 130


if __name__ == '__main__':
    raise SystemExit(main())
