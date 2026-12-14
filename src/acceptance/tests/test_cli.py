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
    for key in list(os.environ):
        if key.startswith('ACCEPTANCE_'):
            monkeypatch.delenv(key, raising=False)


def test_parser_subcommands() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(['env'])
    assert args.command == 'env'
    args = parser.parse_args(['stack', 'up', '--no-volumes', '--images'])
    assert (args.stack_command, args.no_volumes, args.images) == ('up', True, True)
    args = parser.parse_args(['node', 'purge'])
    assert args.node_command == 'purge'
    args = parser.parse_args(['run', '--suite', 'host', '--suite-file', 's.yml',
                              '--steps', 'a,b', '--param', 'k=v'])
    assert (args.suite, args.suite_file, args.steps, args.param) == (
        'host', 's.yml', 'a,b', ['k=v'])
    with pytest.raises(SystemExit):
        parser.parse_args(['stack', 'sideways'])
    with pytest.raises(SystemExit):
        parser.parse_args([])


def test_cmd_env_masks_secrets(capsys: pytest.CaptureFixture[str],
                               clean_acceptance_env: None) -> None:
    assert cli.main(['env']) == 0
    out = capsys.readouterr().out
    assert 'admin_password' in out
    assert '********' in out
    assert 'Admin@123' not in out  # 默认口令不得明文展示
    assert 'panel_base_url' in out


def test_cmd_env_invalid_param_exit_2(capsys: pytest.CaptureFixture[str],
                                      clean_acceptance_env: None) -> None:
    assert cli.main(['env', '--param', 'noequalsign']) == 2
    assert '参数解析失败' in capsys.readouterr().err


def test_cmd_stack_rejects_dev_profile(capsys: pytest.CaptureFixture[str],
                                       clean_acceptance_env: None) -> None:
    assert cli.main(['stack', 'up', '--param', 'profile=dev']) == 2
    assert 'test-stack' in capsys.readouterr().err


def test_cmd_report_replays(tmp_path: Path,
                            capsys: pytest.CaptureFixture[str]) -> None:
    report_dir = tmp_path / 'run'
    report_dir.mkdir()
    payload: dict[str, Any] = {
        'run_name': 'r1', 'profile': 'test-stack', 'started_at': 'x',
        'summary': {'total': 2, 'passed': 1, 'failed': 1, 'skipped': 0},
        'phases': [{'id': 'a', 'title': '甲', 'status': 'failed',
                    'detail': 'boom'}],
    }
    (report_dir / 'report.json').write_text(
        json.dumps(payload, ensure_ascii=False), encoding='utf-8')
    assert cli.main(['report', str(report_dir)]) == 1
    out = capsys.readouterr().out
    assert 'FAIL' in out and '甲' in out

    payload['summary'] = {'total': 1, 'passed': 1, 'failed': 0, 'skipped': 0}
    payload['phases'] = [{'id': 'b', 'title': '乙', 'status': 'skipped',
                          'detail': '缺参数'}]
    (report_dir / 'report.json').write_text(
        json.dumps(payload, ensure_ascii=False), encoding='utf-8')
    assert cli.main(['report', str(report_dir)]) == 0
    assert 'SKIP' in capsys.readouterr().out


def test_cmd_report_missing(tmp_path: Path,
                            capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(['report', str(tmp_path / 'nope')]) == 2
    assert '未找到' in capsys.readouterr().err


def test_work_dir_anchored_to_repo_root(tmp_path: Path,
                                        clean_acceptance_env: None) -> None:
    """相对 work_dir 必须锚定仓库根：Playwright 子进程 cwd 是 web_develop，
    相对路径会被解析错位（真实冒烟发现的缺陷：config-*.ts 找不到）。"""
    from src.acceptance.profiles import resolve_all
    params = resolve_all(cli_params={'run_name': 'tst1'}, env={})
    work = cli._work_dir(params)
    assert work.is_absolute()
    # 默认派生 work_dir = work/<run_name>（相对），锚定后应落在仓库根下
    assert work == Path(str(params.get('repo_root'))).resolve() / str(
        params.get('work_dir'))
    assert 'tst1' in work.parts
    ctx = cli._make_ctx(params, 'rdir')
    try:
        assert ctx.work_dir.is_absolute()
        assert ctx.report_dir == Path(
            str(params.get('repo_root'))).resolve() / 'rdir'
    finally:
        import shutil
        if ctx.report_dir.is_dir():
            shutil.rmtree(ctx.report_dir, ignore_errors=True)
    ctx_abs = cli._make_ctx(params, str(tmp_path / 'report'))
    assert ctx_abs.report_dir == tmp_path / 'report'


def test_cmd_run_explicit_steps_skip_counts_failed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        clean_acceptance_env: None) -> None:
    """显式 --steps：跳过的阶段按失败计（要求的验收未执行）。

    防止「全部跳过」空壳以退出码 0 放行并被自动回收现场——
    点名的阶段未跑就是未验收，必须保留现场排查。
    """
    import src.acceptance.nodeops as nodeops
    import src.acceptance.stack as stack
    from src.acceptance.evidence import PhaseResult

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

    def install_runner(status: str) -> None:
        class _FakeRunner:
            def __init__(self, repo_root: Path) -> None:
                return None

            def run_suite(self, ctx: Any, params: Any,
                          suite: Any) -> list[PhaseResult]:
                return [PhaseResult(p.id, p.title, status, '测试')
                        for p in suite.phases]

        monkeypatch.setattr(cli, 'Runner', _FakeRunner)

    args = cli.build_parser().parse_args(
        ['run', '--steps', 'users', '--param', 'run_name=stp1',
         '--param', f'work_root={tmp_path}'])
    install_runner('skipped')
    assert cli.cmd_run(args) == 1
    install_runner('passed')
    assert cli.cmd_run(args) == 0


def test_cmd_run_all_unknown_steps_fails_fast(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        clean_acceptance_env: None) -> None:
    """--steps 全部为未知 ID：fail-fast 退出码 2，且无任何栈副作用。"""
    import src.acceptance.stack as stack
    from src.acceptance.evidence import PhaseResult

    monkeypatch.setattr(cli, 'build_probes',
                        lambda: {'external_ip': lambda view: None})

    def must_not_run(ctx: Any, params: Any) -> Any:
        raise AssertionError('未知 --steps 不应触发栈启动')

    monkeypatch.setattr(stack, 'start_stack', must_not_run)

    class _FakeRunner:
        def __init__(self, repo_root: Path) -> None:
            return None

        def run_suite(self, ctx: Any, params: Any,
                      suite: Any) -> list[PhaseResult]:
            return [PhaseResult(p.id, p.title, 'passed', '测试')
                    for p in suite.phases]

    monkeypatch.setattr(cli, 'Runner', _FakeRunner)
    args = cli.build_parser().parse_args(
        ['run', '--steps', 'no_such_phase', '--param', 'run_name=stp2',
         '--param', f'work_root={tmp_path}'])
    assert cli.cmd_run(args) == 2
