"""CLI 入口：参数解析 / env 展示掩码 / report 回放（离线单测）。"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from src.acceptance import cli


@pytest.fixture
def clean_acceptance_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """清除全部 ACCEPTANCE_ 前缀环境变量，保证用例不受外部污染。"""
    for key in list(os.environ):
        if key.startswith('ACCEPTANCE_'):
            monkeypatch.delenv(key, raising=False)


def test_parser_subcommands() -> None:
    """验证各子命令参数解析与非法输入退出行为。"""
    parser = cli.build_parser()
    args = parser.parse_args(['env'])
    assert args.command == 'env'
    args = parser.parse_args(['stack', 'up', '--no-volumes', '--images'])
    assert (args.stack_command, args.no_volumes, args.images) == ('up', True, True)
    args = parser.parse_args(['node', 'purge'])
    assert args.node_command == 'purge'
    args = parser.parse_args(['run', '--suite', 'host', '--suite-file', 's.yml',
                              '--points', 'a,b', '--steps', 'c', '--param', 'k=v'])
    assert (args.suite, args.suite_file, args.points, args.param) == (
        'host', 's.yml', 'a,b', ['k=v'])
    # --steps 保留为 --points 的兼容别名（两给时 --points 优先）
    assert args.steps == 'c'
    args = parser.parse_args(['suites'])
    assert args.command == 'suites'
    args = parser.parse_args(['history', 'list', '--limit', '5',
                              '--suite', 'host'])
    assert (args.history_command, args.limit, args.suite) == ('list', 5, 'host')
    args = parser.parse_args(['history', 'diff', 'r1', 'r2'])
    assert (args.history_command, args.run_a, args.run_b) == ('diff', 'r1', 'r2')
    with pytest.raises(SystemExit):
        parser.parse_args(['stack', 'sideways'])
    with pytest.raises(SystemExit):
        parser.parse_args([])
    # history diff 缺 run_id：显式报错
    with pytest.raises(SystemExit):
        cli.main(['history', 'diff', 'only-one'])


def test_cmd_env_masks_secrets(capsys: pytest.CaptureFixture[str],
                               clean_acceptance_env: None) -> None:
    """验证 env 子命令展示参数且敏感值被掩码。"""
    assert cli.main(['env']) == 0
    out = capsys.readouterr().out
    assert 'admin_password' in out
    assert '********' in out
    assert 'Admin@123' not in out  # 默认口令不得明文展示
    assert 'panel_base_url' in out


def test_cmd_env_invalid_param_exit_2(capsys: pytest.CaptureFixture[str],
                                      clean_acceptance_env: None) -> None:
    """验证 --param 形态非法时退出码为 2。"""
    assert cli.main(['env', '--param', 'noequalsign']) == 2
    assert '参数解析失败' in capsys.readouterr().err


def test_cmd_stack_rejects_dev_profile(capsys: pytest.CaptureFixture[str],
                                       clean_acceptance_env: None) -> None:
    """验证栈生命周期拒绝非 test-stack 的 profile。"""
    assert cli.main(['stack', 'up', '--param', 'profile=dev']) == 2
    assert 'test-stack' in capsys.readouterr().err


def test_cmd_report_replays(tmp_path: Path,
                            capsys: pytest.CaptureFixture[str]) -> None:
    """验证 report 子命令回放既有报告的摘要与退出码。"""
    report_dir = tmp_path / 'run'
    report_dir.mkdir()
    payload: dict[str, Any] = {
        'suite_id': 'host', 'run_name': 'r1', 'profile': 'test-stack',
        'started_at': 'x', 'verdict': 'failed',
        'summary': {'total': 2, 'passed': 1, 'failed': 1,
                    'skipped': 0, 'aborted': 0},
        'points': [{'id': 'users_list', 'title': '用户列表',
                    'status': 'failed', 'detail': 'boom'}],
    }
    (report_dir / 'report.json').write_text(
        json.dumps(payload, ensure_ascii=False), encoding='utf-8')
    assert cli.main(['report', str(report_dir)]) == 1
    out = capsys.readouterr().out
    assert 'FAIL' in out and '用户列表' in out
    assert '"verdict": "failed"' in out

    # 全通过：退出码 0
    payload['verdict'] = 'passed'
    payload['summary'] = {'total': 1, 'passed': 1, 'failed': 0,
                          'skipped': 0, 'aborted': 0}
    payload['points'] = [{'id': 'auth_login', 'title': '登录',
                          'status': 'passed', 'detail': '1 通过'}]
    (report_dir / 'report.json').write_text(
        json.dumps(payload, ensure_ascii=False), encoding='utf-8')
    assert cli.main(['report', str(report_dir)]) == 0
    assert 'PASS' in capsys.readouterr().out

    # 全跳过：无失败/中止 → 退出码 0，但跳过原因必须可见
    payload['verdict'] = 'incomplete'
    payload['summary'] = {'total': 1, 'passed': 0, 'failed': 0,
                          'skipped': 1, 'aborted': 0}
    payload['points'] = [{'id': 'nodes_list', 'title': '节点列表',
                          'status': 'skipped',
                          'skip_reason': 'env-missing-params:node_cpu_uuid'}]
    (report_dir / 'report.json').write_text(
        json.dumps(payload, ensure_ascii=False), encoding='utf-8')
    assert cli.main(['report', str(report_dir)]) == 0
    out = capsys.readouterr().out
    assert 'SKIP' in out
    assert 'env-missing-params:node_cpu_uuid' in out


def test_cmd_report_missing(tmp_path: Path,
                            capsys: pytest.CaptureFixture[str]) -> None:
    """验证报告缺失时退出码为 2 并给出提示。"""
    assert cli.main(['report', str(tmp_path / 'nope')]) == 2
    assert '未找到' in capsys.readouterr().err


def test_work_dir_anchored_to_repo_root(tmp_path: Path,
                                        clean_acceptance_env: None) -> None:
    """相对 work_dir 必须锚定仓库根：Playwright 子进程 cwd 是 web_develop，
    相对路径会被解析错位（真实冒烟发现的缺陷：config-*.ts 找不到）。"""
    from src.acceptance.profiles import build_default_registry, resolve_all
    params = resolve_all(cli_params={'run_name': 'tst1'}, env={})
    work = cli._work_dir(params)
    assert work.is_absolute()
    # 默认派生 work_dir = work/<run_name>（相对），锚定后应落在仓库根下
    assert work == Path(str(params.get('repo_root'))).resolve() / str(
        params.get('work_dir'))
    assert 'tst1' in work.parts
    registry = build_default_registry()
    ctx = cli._make_ctx(params, 'rdir', registry)
    try:
        assert ctx.work_dir.is_absolute()
        assert ctx.report_dir == Path(
            str(params.get('repo_root'))).resolve() / 'rdir'
    finally:
        import shutil
        if ctx.report_dir.is_dir():
            shutil.rmtree(ctx.report_dir, ignore_errors=True)
    ctx_abs = cli._make_ctx(params, str(tmp_path / 'report'), registry)
    assert ctx_abs.report_dir == tmp_path / 'report'


def test_default_report_dir_in_records_root(tmp_path: Path,
                                            clean_acceptance_env: None) -> None:
    """缺省报告目录落持久记录层 records_root/runs/<run_name>/<时间戳>：
    截图/trace/日志/报告不可再生，不得落在可清理的 work/ 工作层下
    （用户反馈：work/ 是要被清理的，运行证据必须比它活得久）。"""
    from src.acceptance.profiles import build_default_registry, resolve_all
    # 默认记录层根为 .acceptance（与历史索引同锚）
    defaults = resolve_all(cli_params={'run_name': 'tst1'}, env={})
    assert str(defaults.get('records_root')) == '.acceptance'
    # 构造 RunContext 会 mkdir 报告目录：用 tmp 记录层避免污染真实仓库
    params = resolve_all(
        cli_params={'run_name': 'tst1',
                    'records_root': str(tmp_path / 'rec')}, env={})
    registry = build_default_registry()
    ctx = cli._make_ctx(params, None, registry)
    assert ctx.report_dir == tmp_path / 'rec' / 'runs' / 'tst1' / ctx.report_dir.name
    # 与 work/ 工作层不相交
    assert ctx.work_dir not in ctx.report_dir.parents
    assert ctx.report_dir not in ctx.work_dir.parents
    # 记录层根可经参数覆盖（派生不硬编码；用 tmp 绝对路径避免锚定真实仓库）
    custom = resolve_all(
        cli_params={'run_name': 'tst1',
                    'records_root': str(tmp_path / 'rec2')}, env={})
    ctx2 = cli._make_ctx(custom, None, build_default_registry())
    assert ctx2.report_dir == tmp_path / 'rec2' / 'runs' / 'tst1' / ctx2.report_dir.name


def _install_fake_runner(monkeypatch: pytest.MonkeyPatch,
                         status: str) -> None:
    """fake Runner：逐点返回统一状态（新契约：run_suite 返回
    (逐点结果, 最终参数) 二元组）。"""
    from src.acceptance.evidence import PointResult

    class _FakeRunner:
        """替身调度器：所有测试点返回统一状态。"""

        def __init__(self, repo_root: Path, web_develop_dir: Path | None = None
                     ) -> None:
            """接收构造参数但不做任何初始化。"""
            return None

        def run_suite(self, ctx: Any, params: Any, suite: Any):
            """返回逐点结果与参数的二元组。"""
            return ([PointResult(p.id, p.title, p.kind, status, '测试')
                     for p in suite.points], params)

    monkeypatch.setattr(cli, 'Runner', _FakeRunner)


def _patch_stack(monkeypatch: pytest.MonkeyPatch) -> None:
    """栈/节点全链路 fake（无栈副作用）。"""
    import src.acceptance.nodeops as nodeops
    import src.acceptance.stack as stack

    monkeypatch.setattr(cli, 'build_probes',
                        lambda: {'external_ip': lambda view: None})
    monkeypatch.setattr(stack, 'start_stack', lambda ctx, params: params)
    monkeypatch.setattr(stack, 'install_panel', lambda ctx, params: 'ok')
    monkeypatch.setattr(stack, 'enable_plugins', lambda ctx, params: 'ok')
    monkeypatch.setattr(
        stack, 'teardown_stack',
        lambda ctx, params, with_volumes, with_images: '已回收')
    monkeypatch.setattr(nodeops, 'attach_nodes', lambda ctx, params: 'ok')
    monkeypatch.setattr(nodeops, 'purge_nodes', lambda ctx, params: 'ok')


def test_cmd_run_named_point_skip_counts_failed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        clean_acceptance_env: None) -> None:
    """显式 --points 点名：被跳过的点按失败计（要求的验收未执行）。

    防止「全部跳过」空壳以退出码 0 放行并被自动回收现场——
    点名的测试点未跑就是未验收，必须保留现场排查。
    """
    _patch_stack(monkeypatch)
    args = cli.build_parser().parse_args(
        ['run', '--points', 'users_list', '--param', 'run_name=stp1',
         '--param', f'work_root={tmp_path}', '--repo-root', str(tmp_path)])
    _install_fake_runner(monkeypatch, 'skipped')
    assert cli.cmd_run(args) == 1
    _install_fake_runner(monkeypatch, 'passed')
    assert cli.cmd_run(args) == 0


def test_cmd_run_all_unknown_points_fails_fast(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        clean_acceptance_env: None) -> None:
    """--points 全部为未知 ID：fail-fast 退出码 2，且无任何栈副作用。"""
    import src.acceptance.stack as stack

    monkeypatch.setattr(cli, 'build_probes',
                        lambda: {'external_ip': lambda view: None})

    def must_not_run(ctx: Any, params: Any) -> Any:
        """替身栈启动：一旦被调用即断言失败。"""
        raise AssertionError('未知 --points 不应触发栈启动')

    monkeypatch.setattr(stack, 'start_stack', must_not_run)
    _install_fake_runner(monkeypatch, 'passed')
    args = cli.build_parser().parse_args(
        ['run', '--points', 'no_such_point', '--param', 'run_name=stp2',
         '--param', f'work_root={tmp_path}', '--repo-root', str(tmp_path)])
    assert cli.cmd_run(args) == 2


# ── suites / history 子命令 ────────────────────────────────────

_PLUGIN_YAML = '''
id: demo-plugin
title: Demo 插件验收
description: 单测夹具（op 点，无参数依赖）
points:
  - id: demo_check
    kind: op
    title: Demo 检查
    op: node_health
'''


def test_cmd_suites_lists_registered(
        tmp_path: Path, capsys: pytest.CaptureFixture[str],
        clean_acceptance_env: None) -> None:
    """双根发现：宿主内置 host + 插件目录 YAML；无插件根时只有 host。"""
    # 空仓库根：仅内置 host 套件
    assert cli.main(['suites', '--repo-root', str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert '══ host' in out
    assert 'demo-plugin' not in out

    # 内置插件根出现约定 YAML：注册表含两套件
    plugin_tests = tmp_path / 'src' / 'plugins' / 'demo' / 'tests'
    plugin_tests.mkdir(parents=True)
    (plugin_tests / 'acceptance-suites.yml').write_text(
        _PLUGIN_YAML, encoding='utf-8')
    assert cli.main(['suites', '--repo-root', str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert '══ demo-plugin' in out
    assert 'demo_check' in out


def test_cmd_suites_bad_yaml_exit_2(
        tmp_path: Path, capsys: pytest.CaptureFixture[str],
        clean_acceptance_env: None) -> None:
    """约定目录 YAML 非法（未知 op）：注册表构建失败 → 退出码 2。"""
    plugin_tests = tmp_path / 'src' / 'plugins' / 'demo' / 'tests'
    plugin_tests.mkdir(parents=True)
    (plugin_tests / 'acceptance-suites.yml').write_text(
        'id: demo\ntitle: t\npoints:\n'
        '  - id: x\n    kind: op\n    op: no_such_op\n',
        encoding='utf-8')
    assert cli.main(['suites', '--repo-root', str(tmp_path)]) == 2
    assert '未注册' in capsys.readouterr().err


def _write_history(repo_root: Path) -> None:
    """写入含坏行的历史索引夹具。"""
    from src.acceptance import history

    path = history.index_path(repo_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    entry_a = {
        'run_id': '20261214-000000', 'run_name': 'r1', 'profile': 'test-stack',
        'suite_id': 'host', 'started_at': '2026-12-14 00:00:00+0800',
        'finished_at': '2026-12-14 00:10:00+0800', 'verdict': 'passed',
        'summary': {'total': 3, 'passed': 3, 'failed': 0, 'skipped': 0,
                    'aborted': 0},
        'report_dir': 'work/r1/reports/x', 'git': {'branch': 'main',
                                                   'sha': 'aaa'},
        'points': {'auth_login': 'passed', 'users_list': 'passed',
                   'nodes_list': 'passed'},
    }
    entry_b = {
        'run_id': '20261215-000000', 'run_name': 'r2', 'profile': 'test-stack',
        'suite_id': 'host', 'started_at': '2026-12-15 00:00:00+0800',
        'finished_at': '2026-12-15 00:10:00+0800', 'verdict': 'failed',
        'summary': {'total': 3, 'passed': 2, 'failed': 1, 'skipped': 0,
                    'aborted': 0},
        'report_dir': 'work/r2/reports/y', 'git': {'branch': 'main',
                                                   'sha': 'bbb'},
        'points': {'auth_login': 'passed', 'users_list': 'failed',
                   'nodes_list': 'skipped'},
    }
    with open(path, 'a', encoding='utf-8') as handle:
        handle.write(json.dumps(entry_a) + '\n')
        handle.write('not-json\n')  # 坏行安全跳过
        handle.write(json.dumps(entry_b) + '\n')


def test_cmd_history_list(tmp_path: Path,
                          capsys: pytest.CaptureFixture[str]) -> None:
    """验证历史列表倒序展示、坏行跳过与套件过滤。"""
    _write_history(tmp_path)
    assert cli.main(['history', 'list', '--repo-root', str(tmp_path)]) == 0
    out = capsys.readouterr().out
    # 倒序：较新一轮在前；坏行不出现
    assert out.index('20261215-000000') < out.index('20261214-000000')
    assert '3/3 通过' in out and '2/3 通过' in out
    # 按套件过滤
    assert cli.main(['history', 'list', '--repo-root', str(tmp_path),
                     '--suite', 'training-core']) == 0
    assert capsys.readouterr().out == '（无历史记录）\n'


def test_cmd_history_diff_regression_exit_1(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """验证历史对比检出回归时退出码 1，无迁移时 0，未知 ID 时 2。"""
    _write_history(tmp_path)
    # 时间戳自动排序：参数顺序不影响「较早 → 较新」方向
    assert cli.main(['history', 'diff', '20261215-000000', '20261214-000000',
                     '--repo-root', str(tmp_path)]) == 1  # 有回归
    out = capsys.readouterr().out
    assert 'users_list: passed → failed' in out
    assert 'nodes_list: passed → skipped' in out
    assert 'auth_login' not in out  # 无迁移的点不列出
    # 无迁移：退出码 0
    assert cli.main(['history', 'diff', '20261214-000000',
                     '20261214-000000', '--repo-root', str(tmp_path)]) == 0
    assert '（无状态迁移）' in capsys.readouterr().out
    # 未知 run_id：退出码 2
    assert cli.main(['history', 'diff', 'nope', '20261214-000000',
                     '--repo-root', str(tmp_path)]) == 2
    assert '未找到' in capsys.readouterr().err
