"""验收框架命令行入口。

用法::

    python3 -m src.acceptance env [--param k=v ...]
    python3 -m src.acceptance discover [--param k=v ...]
    python3 -m src.acceptance stack up|down|status [--param k=v ...]
    python3 -m src.acceptance node attach|purge|status [--param k=v ...]
    python3 -m src.acceptance suites
    python3 -m src.acceptance run [--suite <id>] [--suite-file <path>]
                                [--points a,b] [--param k=v ...]
    python3 -m src.acceptance report <run_dir>
    python3 -m src.acceptance history list [--limit N] [--suite id]
    python3 -m src.acceptance history diff <run_a> <run_b>

``run`` 的完整序列（test-stack profile）：
注册表载入（双根发现）→ 解析参数 → 栈启动/无头安装/插件启用 →
带探测的再解析 → 节点接线 → 独立执行集扩展（--points 前置闭包）→
按测试点调度（依赖/传递跳过/失败策略/按点超时/produced 注入）→
统一报告（verdict）→ 历史索引追加 → 按台账回收（keep_on_failure 时保留）。

退出码：0=无失败/中止且显式点名点未被跳过，1=存在失败/中止（或点名点
被跳过/中止），2=参数/环境/注册表错误。判定以报告 ``verdict`` 为权威：
跳过/失败/中止永不计通过。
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
    ParamError, ParamRegistry, ResolvedParams, parse_cli_params, resolve,
    run_state_snapshot,
)
from src.acceptance.profiles import build_default_registry, build_sources
from src.acceptance.registry import build_suite_registry
from src.acceptance.runner import Runner
from src.acceptance.suites import Suite, load_suite_yaml
from src.acceptance.graph import expand_selection


def _resolve(cli_params: Mapping[str, str], profile_path: str | None,
             registry: ParamRegistry, run_state: Mapping[str, Any] | None = None,
             probes: Mapping[str, Any] | None = None,
             require_discovery: tuple[str, ...] = (),
             suite_params: Mapping[str, Any] | None = None) -> ResolvedParams:
    """组装来源并解析（env 变量恒参与；suite 层为最低优先级默认值）。"""
    sources = build_sources(registry, profile_path=profile_path,
                            cli_params=cli_params, run_state=run_state,
                            env=os.environ, suite_params=suite_params)
    return resolve(registry, sources, probes=probes,
                   require_discovery=require_discovery)


def _mask_display(params: ResolvedParams, registry: ParamRegistry) -> None:
    """以掩码形式打印解析后的参数、告警与缺失项。

    Args:
        params: 已解析参数。
        registry: 参数注册表，用于识别敏感字段。
    """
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
    """env 子命令：仅展示解析后的参数，不执行探测。

    Args:
        args: 命令行参数命名空间。

    Returns:
        进程退出码，参数解析失败返回 2。
    """
    try:
        registry = build_default_registry()
        params = _resolve(parse_cli_params(args.param), args.profile, registry)
    except ParamError as exc:
        print(f'参数解析失败：{exc}', file=sys.stderr)
        return 2
    _mask_display(params, registry)
    return 0


def cmd_discover(args: argparse.Namespace) -> int:
    """执行全部探测并把结果回写运行态文件（供后续 run 复用）。"""
    try:
        registry = build_default_registry()
        params = _resolve(parse_cli_params(args.param), args.profile, registry,
                          probes=build_probes())
    except ParamError as exc:
        print(f'探测失败：{exc}', file=sys.stderr)
        return 2
    _mask_display(params, registry)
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


def _records_dir(params: ResolvedParams) -> Path:
    """持久记录层根（缺省 .acceptance，相对路径锚定仓库根）：每轮运行
    证据与历史索引落此处，与可清理的 work/ 工作层分离。"""
    records = Path(str(params.get('records_root', '.acceptance')))
    if not records.is_absolute():
        records = Path(str(params.get('repo_root', '.'))).resolve() / records
    return records


def _make_ctx(params: ResolvedParams, report_dir: str | None,
              registry: ParamRegistry) -> RunContext:
    """构造运行上下文，并决定报告落盘目录。

    Args:
        params: 已解析参数。
        report_dir: 显式报告目录，可为 None。
        registry: 参数注册表。

    Returns:
        运行上下文对象。
    """
    work_dir = _work_dir(params)
    if report_dir:
        report = Path(report_dir)
        if not report.is_absolute():
            report = Path(str(params.get('repo_root', '.'))).resolve() / report
    else:
        # 缺省落持久记录层（runs/<run_name>/<时间戳>）：截图/trace/日志
        # 是不可再生证据，不得落在会被清理的 work/ 工作层下
        report = (_records_dir(params) / 'runs'
                  / str(params.get('run_name', 'smtest'))
                  / time.strftime('%Y%m%d-%H%M%S'))
    return RunContext(work_dir, report, params, registry)


def cmd_stack(args: argparse.Namespace) -> int:
    """stack 子命令：测试栈 up/down/status 生命周期操作。

    Args:
        args: 命令行参数命名空间。

    Returns:
        进程退出码，参数错误或栈操作失败返回非 0。
    """
    from src.acceptance import stack
    try:
        registry = build_default_registry()
        params = _resolve(parse_cli_params(args.param), args.profile, registry)
    except ParamError as exc:
        print(f'参数解析失败：{exc}', file=sys.stderr)
        return 2
    if str(params.get('profile', '')) != 'test-stack':
        print('栈生命周期仅适用于 profile=test-stack（dev 为只读探测）',
              file=sys.stderr)
        return 2
    ctx = _make_ctx(params, args.report_dir, registry)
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
    """node 子命令：节点接线、清理与状态查询。

    Args:
        args: 命令行参数命名空间。

    Returns:
        进程退出码，参数错误或节点操作失败返回非 0。
    """
    from src.acceptance import nodeops
    try:
        registry = build_default_registry()
        params = _resolve(parse_cli_params(args.param), args.profile, registry)
    except ParamError as exc:
        print(f'参数解析失败：{exc}', file=sys.stderr)
        return 2
    ctx = _make_ctx(params, args.report_dir, registry)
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


def cmd_suites(args: argparse.Namespace) -> int:
    """列出全部已注册套件与测试点（双根发现 + 校验结果）。"""
    repo_root = Path(str(args.repo_root or '.')).resolve()
    try:
        base = build_default_registry()
        registry = build_suite_registry(repo_root, base)
    except (ValueError, ParamError) as exc:
        print(f'套件注册表构建失败：{exc}', file=sys.stderr)
        return 2
    for suite_id, (suite, merged) in sorted(registry.items()):
        print(f'══ {suite_id}（{suite.title}，{len(suite.points)} 点）══')
        if suite.description:
            print(f'   {suite.description}')
        for point in suite.points:
            extras: list[str] = []
            if point.requires:
                extras.append(f'requires={",".join(point.requires)}')
            if point.produces:
                extras.append(f'produces={",".join(point.produces)}')
            if point.depends:
                extras.append(f'depends={",".join(point.depends)}')
            if point.timeout_ms:
                extras.append(f'timeout={point.timeout_ms}ms')
            if point.on_failure != 'continue':
                extras.append(f'on_failure={point.on_failure}')
            kind = f'op:{point.op}' if point.kind == 'op' else 'browser'
            suffix = f'（{", ".join(extras)}）' if extras else ''
            print(f'   - {point.id} [{kind}] {point.title}{suffix}')
        if suite.param_declarations:
            declared = ', '.join(sorted(suite.param_declarations))
            print(f'   套件参数：{declared}')
    return 0


def _wanted_points(args: argparse.Namespace) -> tuple[str, ...]:
    """--points（首选）与 --steps（兼容别名）合并去重，保持声明序无关。"""
    raw = args.points or args.steps
    if not raw:
        return ()
    return tuple(dict.fromkeys(item.strip() for item in raw.split(',')
                               if item.strip()))


def cmd_run(args: argparse.Namespace) -> int:
    """run 子命令：完整验收运行（套件解析、依赖调度与报告落盘）。

    Args:
        args: 命令行参数命名空间。

    Returns:
        进程退出码，存在失败或中止测试点时返回 1。
    """
    from src.acceptance import nodeops, stack
    started_at = time.strftime('%Y-%m-%d %H:%M:%S%z')
    repo_root = Path(str(args.repo_root or '.')).resolve()
    base_registry = build_default_registry()
    # 套件先于参数解析载入：套件级 params: 默认值（最低优先级）
    # 必须进入第一遍解析——plugins_to_enable 等在栈准备期消费
    try:
        if args.suite_file:
            suite_path = Path(args.suite_file)
            suite = load_suite_yaml(suite_path, base_registry)
            from src.acceptance.suites import registry_with_suite
            registry = registry_with_suite(base_registry, suite.param_declarations)
        else:
            table = build_suite_registry(repo_root, base_registry)
            suite_id = args.suite or 'host'
            if suite_id not in table:
                print(f'未知套件 ID：{suite_id!r}（可用：'
                      f'{", ".join(sorted(table))}；见 acceptance suites）',
                      file=sys.stderr)
                return 2
            suite, registry = table[suite_id]
    except (ValueError, ParamError) as exc:
        print(f'套件加载失败：{exc}', file=sys.stderr)
        return 2

    try:
        cli_params = parse_cli_params(args.param)
        # 第一遍：仅本机探测（external_ip），栈未启动不依赖面板
        params = _resolve(cli_params, args.profile, registry,
                          probes={'external_ip':
                                  build_probes()['external_ip']},
                          suite_params=suite.params)
    except ParamError as exc:
        print(f'参数解析失败：{exc}', file=sys.stderr)
        return 2
    wanted = _wanted_points(args)
    if wanted:
        # --points 先于栈操作校验：全未知 ID 时 fail-fast，不产生任何栈副作用
        known = {point.id for point in suite.points}
        unknown = [item for item in wanted if item not in known]
        if len(unknown) == len(wanted):
            print(f'--points 全部为未知测试点 ID：{", ".join(unknown)}'
                  f'（可用：{", ".join(p.id for p in suite.points)}）',
                  file=sys.stderr)
            return 2
        if unknown:
            print(f'--points 含未知测试点 ID（已忽略）：{", ".join(unknown)}')
    ctx = _make_ctx(params, args.report_dir, registry)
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
                # 预热插件隔离依赖（best-effort）：产品 venv 安装固定 600s 预算
                # 且冷装全量重下，慢链路上新栈首次启用必超时（预热失败不阻断，
                # 产品自身安装/重试仍兜底）
                ctx.log(stack.prewarm_plugin_deps(ctx, params))
                ctx.log(stack.enable_plugins(ctx, params))
        # 节点接线先于全量探测：节点 UUID 只有节点在面板存在后才可探测
        nodeops.attach_nodes(ctx, params)
        # 第二遍：栈与节点就绪后全量探测（安装状态/节点 UUID/TOTP 等）
        # run_state 剔除派生值：run 层优先级高于 derive，回灌旧派生结果
        # 会把联动钉死（端口改绑后 URL 类派生参数不跟随）
        run_state = run_state_snapshot(params)
        params = _resolve(cli_params, args.profile, registry, run_state=run_state,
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
        ctx.write_report([], started_at, environment, suite_id=suite.id)
        print(f'验收前置失败：{exc}', file=sys.stderr)
        return 1

    # 独立执行集：显式点名 + 前置传递闭包（资源已可解析的前置自然裁剪）
    suite_to_run = suite
    if wanted:
        resolvable = {name for name in params.values
                      if name not in params.missing
                      and not (type(params.values[name]) is str
                               and not str(params.values[name]).strip())}
        try:
            selected = expand_selection(suite, wanted, resolvable)
        except ValueError as exc:
            print(f'执行集扩展失败：{exc}', file=sys.stderr)
            return 2
        included = [point.id for point in suite.points if point.id in set(selected)]
        ctx.log(f'独立执行集：{", ".join(included)}'
                + ('（含前置闭包）' if set(included) - set(wanted) else ''))
        suite_to_run = Suite(suite.id, suite.title,
                             tuple(p for p in suite.points if p.id in set(selected)),
                             suite.description, params=suite.params,
                             param_declarations=suite.param_declarations)

    runner = Runner(Path(str(params.get('repo_root', '.'))))
    # 注入 produced 后的参数已回写 ctx.params（runner 内完成），此处仅取结果
    points, _final_params = runner.run_suite(ctx, params, suite_to_run)
    report_path = ctx.write_report(points, started_at, environment,
                                   suite_id=suite.id)
    summary = ctx.last_payload['summary'] if ctx.last_payload else {}
    verdict = ctx.last_payload['verdict'] if ctx.last_payload else 'failed'
    # 历史索引追加（best-effort；报告本体已落盘）。索引锚定仓库根
    # .acceptance/history/，不落在会被清理的运行目录下
    try:
        from src.acceptance import history
        history.append_entry(repo_root, ctx.report_dir.name,
                             points, ctx.report_dir,
                             suite.id, str(params.get('run_name', '')),
                             str(params.get('profile', '')), started_at)
    except Exception as exc:  # noqa: BLE001 - 索引失败不阻断交付
        ctx.log(f'历史索引写入失败（不影响报告）：{exc}')

    failed = [p for p in points if p.status in {'failed', 'aborted'}]
    if wanted:
        # 显式点名的点：跳过/中止也按失败计（要求的验收未执行），
        # 避免「全跳过」空壳放行
        named = set(wanted)
        failed += [p for p in points if p.point_id in named
                   and p.status in {'skipped', 'aborted'}]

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
    print(f'判定：{verdict.upper()}（通过 {summary.get("passed", 0)} / '
          f'失败 {summary.get("failed", 0)} / 跳过 {summary.get("skipped", 0)} / '
          f'中止 {summary.get("aborted", 0)}）')
    print(f'报告：{report_path}')
    return 1 if failed else 0


def cmd_report(args: argparse.Namespace) -> int:
    """report 子命令：回放既有运行的 report.json 摘要。

    Args:
        args: 命令行参数命名空间。

    Returns:
        进程退出码，存在失败或中止测试点时返回 1，报告缺失返回 2。
    """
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
    print(json.dumps({'suite_id': payload.get('suite_id'),
                      'run_name': payload.get('run_name'),
                      'profile': payload.get('profile'),
                      'started_at': payload.get('started_at'),
                      'verdict': payload.get('verdict'),
                      'summary': summary}, ensure_ascii=False, indent=2))
    mark = {'passed': 'PASS', 'failed': 'FAIL', 'skipped': 'SKIP',
            'aborted': 'ABORT'}
    for point in payload.get('points', []):
        reason = point.get('skip_reason') or point.get('detail') or ''
        print(f"[{mark.get(point.get('status'), point.get('status'))}] "
              f"{point.get('title')}: {reason}")
    return 1 if summary.get('failed') or summary.get('aborted') else 0


def cmd_history(args: argparse.Namespace) -> int:
    """history 子命令：列出历史运行或对比两轮状态迁移。

    Args:
        args: 命令行参数命名空间。

    Returns:
        进程退出码；diff 检出回归时返回 1，参数错误返回 2。
    """
    from src.acceptance import history
    repo_root = Path(str(args.repo_root or '.')).resolve()
    entries = history.load_entries(repo_root)
    if args.history_command == 'list':
        runs = history.list_runs(entries, limit=args.limit, suite=args.suite)
        if not runs:
            print('（无历史记录）')
            return 0
        for entry in runs:
            summary = entry.get('summary') or {}
            print(f'{entry.get("run_id")}  {entry.get("suite_id", "?"):12s} '
                  f'{entry.get("verdict", "?"):10s} '
                  f'{summary.get("passed", 0)}/{summary.get("total", 0)} 通过 '
                  f'{summary.get("failed", 0)} 失败 {summary.get("skipped", 0)} 跳过 '
                  f'{entry.get("started_at", "")} '
                  f'git={ (entry.get("git") or {}).get("sha", "?")}')
        return 0
    if args.history_command == 'diff':
        try:
            a, b, changes = history.diff_runs(entries, args.run_a, args.run_b)
        except KeyError as exc:
            print(f'历史对比失败：{exc}', file=sys.stderr)
            return 2
        print(f'{a.get("run_id")}（{a.get("started_at")}，{a.get("verdict")}）'
              f'  →  {b.get("run_id")}（{b.get("started_at")}，{b.get("verdict")}）')
        if not changes:
            print('（无状态迁移）')
            return 0
        for change in changes:
            print(f'  {change["point"]}: {change["from"]} → {change["to"]}')
        # 回归（passed→非 passed）非零退出，便于脚本串联
        regressions = [c for c in changes
                       if c['from'] == 'passed' and c['to'] in {'failed', 'skipped', 'aborted', '-'}]
        return 1 if regressions else 0
    return 2


def build_parser() -> argparse.ArgumentParser:
    """构建验收 CLI 的命令行解析器。

    Returns:
        含全部子命令的 ArgumentParser。
    """
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--profile', default=None, help='profile YAML 路径')
    common.add_argument('--param', action='append', default=[],
                        help='k=v 参数（可重复，优先级最高）')
    common.add_argument('--report-dir', default=None,
                        help='报告目录（缺省 <records_root>/runs/<run_name>/<时间戳>）')
    common.add_argument('--repo-root', default='.',
                        help='仓库根目录（缺省当前目录）')
    parser = argparse.ArgumentParser(
        prog='acceptance',
        description='Tenon 验收框架（测试点级调度 + 浏览器验收 + 统一参数/依赖/历史）')
    sub = parser.add_subparsers(dest='command', required=True)

    sub.add_parser('env', parents=[common], help='展示解析后的参数（敏感值掩码）')
    sub.add_parser('discover', parents=[common], help='执行探测并回写运行态')
    sub.add_parser('suites', parents=[common],
                   help='列出已注册套件与测试点（双根发现）')

    stack_p = sub.add_parser('stack', parents=[common], help='测试栈生命周期')
    stack_p.add_argument('stack_command', choices=['up', 'down', 'status'])
    stack_p.add_argument('--no-volumes', action='store_true',
                         help='down 时保留卷')
    stack_p.add_argument('--images', action='store_true',
                         help='down 时删除本轮构建镜像')

    node_p = sub.add_parser('node', parents=[common], help='节点接线')
    node_p.add_argument('node_command', choices=['attach', 'purge', 'status'])

    run_p = sub.add_parser('run', parents=[common], help='完整验收运行')
    run_p.add_argument('--suite', default=None,
                       help='套件 ID（缺省 host；见 acceptance suites）')
    run_p.add_argument('--suite-file', default=None,
                       help='套件 YAML（临时/未入库套件；插件域套件建议入库后经 --suite 引用）')
    run_p.add_argument('--points', default=None,
                       help='逗号分隔测试点 ID（独立执行；自动并入前置闭包）')
    run_p.add_argument('--steps', default=None,
                       help=argparse.SUPPRESS)  # --points 的兼容别名

    report_p = sub.add_parser('report', parents=[common], help='展示既有运行报告')
    report_p.add_argument('run_dir')

    history_p = sub.add_parser('history', parents=[common],
                               help='跨 run 历史（本地 JSONL 索引）')
    history_p.add_argument('history_command', choices=['list', 'diff'])
    history_p.add_argument('run_a', nargs='?', default=None,
                           help='diff：较早 run_id')
    history_p.add_argument('run_b', nargs='?', default=None,
                           help='diff：较新 run_id')
    history_p.add_argument('--limit', type=int, default=20,
                           help='list：最近 N 轮（默认 20）')
    history_p.add_argument('--suite', default=None, help='list：按套件过滤')
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """验收 CLI 主入口：解析参数并分派到对应子命令。

    Args:
        argv: 参数序列，留空则读取 ``sys.argv``。

    Returns:
        进程退出码；被键盘中断时返回 130。
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == 'history' and args.history_command == 'diff':
        if not args.run_a or not args.run_b:
            parser.error('history diff 需要两个 run_id')
    handlers = {
        'env': cmd_env, 'discover': cmd_discover, 'suites': cmd_suites,
        'stack': cmd_stack, 'node': cmd_node, 'run': cmd_run,
        'report': cmd_report, 'history': cmd_history,
    }
    try:
        return handlers[args.command](args)
    except KeyboardInterrupt:
        print('\n已中断', file=sys.stderr)
        return 130


if __name__ == '__main__':
    raise SystemExit(main())
