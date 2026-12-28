"""测试点级调度：依赖/传递跳过/失败策略/按点超时/produced 注入/Playwright 驱动（离线单测）。"""
from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from src.acceptance.evidence import (
    POINT_FAILED, POINT_PASSED, POINT_SKIPPED, PageLoad,
    RunContext,
)
from src.acceptance.graph import build_graph, expand_selection
from src.acceptance.params import (
    ParamRegistry, ResolvedParams, inject_produced,
)
from src.acceptance.profiles import build_default_registry
from src.acceptance.runner import (
    _BROWSER_DEADLINE_BUFFER_SEC,
    _BROWSER_DEFAULT_DEADLINE_SEC,
    PointError, Runner, _collect_artifacts, _failed_names,
    _missing_requires, _read_page_loads, _read_point_result,
    _skip_reason, _stuck_point, _summarize_results, _test_duration,
    _viewport_size, parse_list_output,
)
from src.acceptance.suites import (
    PointSpec, Suite, registry_with_suite,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_ACCEPTANCE_CONFIG = 'web_develop/tests/e2e/acceptance/playwright.config.ts'
_AUTH_SPEC = 'web_develop/tests/e2e/acceptance/auth.spec.ts'
_LOGIN_TITLE = '管理员真实登录进入面板（已绑定 2FA 时自动完成双因子）'


def _params(**extra: Any) -> ResolvedParams:
    """构造浏览器验收所需的最小参数集。"""
    values: dict[str, Any] = {
        'panel_base_url': 'http://127.0.0.1:28080',
        'browser_headless': True,
        'browser_viewport': '1280x720',
        'browser_timeout_ms': 30000,  # 与注册表默认一致
    }
    values.update(extra)
    return ResolvedParams(values=values, provenance={}, missing=(),
                          sensitive=frozenset())


def _ctx(tmp_path: Path, params: ResolvedParams,
         registry: ParamRegistry | None = None) -> RunContext:
    """构造指向临时目录的运行上下文。"""
    return RunContext(tmp_path / 'work', tmp_path / 'report',
                      params, registry or build_default_registry())


def _browser_point(point_id: str = 'auth', **kwargs: Any) -> PointSpec:
    """构造浏览器类型测试点声明。"""
    base: dict[str, Any] = dict(
        id=point_id, kind='browser', title=f'{point_id} 标题',
        config=_ACCEPTANCE_CONFIG, spec=_AUTH_SPEC,
        test_title=_LOGIN_TITLE)
    base.update(kwargs)
    return PointSpec(**base)


def _suite(points: tuple[PointSpec, ...], suite_id: str = 's') -> Suite:
    """用给定测试点构造套件。"""
    return Suite(suite_id, suite_id, points)


def _patch_ops(monkeypatch: pytest.MonkeyPatch, **fns: Any) -> None:
    """按名替换 OPS 注册表条目（OPS 是冻结 MappingProxyType，整体替换
    模块属性；runner 在调用时重新取模块属性，可见补丁）。"""
    import src.acceptance.ops as ops_mod
    monkeypatch.setattr(ops_mod, 'OPS', {**dict(ops_mod.OPS), **fns})


# ── 基础工具 ───────────────────────────────────────────────────


def test_viewport_size() -> None:
    """验证视口文本解析及非法形态报错。"""
    assert _viewport_size('1600x1200') == (1600, 1200)
    with pytest.raises(PointError):
        _viewport_size('wide')
    with pytest.raises(PointError):
        _viewport_size('100x')


def test_missing_requires_includes_blank_string() -> None:
    """验证空白串与 missing 集合同视同前置缺失。"""
    # 空串值视同缺失（参数桥里未解析到的探测值常以空串占位）
    assert _missing_requires(_params(node_cpu_uuid='   '),
                             ('node_cpu_uuid',)) == ['node_cpu_uuid']
    # missing 集合同样计入
    missing_params = ResolvedParams(
        values={'x': '1'}, provenance={}, missing=('x', 'y'),
        sensitive=frozenset())
    assert _missing_requires(missing_params, ('x', 'y')) == ['x', 'y']


def test_parse_list_output_real_shape() -> None:
    """验证 playwright --list 输出解析为用例清单并排除汇总行。"""
    stdout = (
        'Listing tests:\n'
        '  [chromium] › auth.spec.ts:8:7 › @auth 登录与 2FA › 管理员真实登录进入面板（已绑定 2FA 时自动完成双因子）\n'
        '  [chromium] › auth.spec.ts:15:7 › @auth 登录与 2FA › 错误口令被拒绝且停留在登录页\n'
        'Total: 2 tests in 1 file\n'
    )
    items = parse_list_output(stdout)
    assert items == [
        {'project': 'chromium', 'file': 'auth.spec.ts',
         'titles': ['@auth 登录与 2FA',
                    '管理员真实登录进入面板（已绑定 2FA 时自动完成双因子）']},
        {'project': 'chromium', 'file': 'auth.spec.ts',
         'titles': ['@auth 登录与 2FA', '错误口令被拒绝且停留在登录页']},
    ]
    # 汇总/警告行不得进入清单
    assert parse_list_output('Total: 0 tests\n') == []


# ── Playwright JSON 契约解析 ───────────────────────────────────


def _pw_payload(expected: int, unexpected: int, skipped: int,
                flaky: int = 0) -> dict[str, Any]:
    """真实 Playwright JSON reporter 形状的 payload。

    状态层级契约：顶层 ``stats`` 权威；test 级 ``status`` 为
    expected/unexpected/flaky/skipped；result 级（``results[].status``）
    只可能是 passed/failed/timedOut/skipped/interrupted。
    """
    specs: list[dict[str, Any]] = []
    for index in range(expected):
        specs.append({'title': f'通过-{index}', 'file': 'a.spec.ts',
                      'tests': [{'status': 'expected',
                                 'results': [{'status': 'passed'}]}]})
    for index in range(unexpected):
        specs.append({'title': f'失败-{index}', 'file': 'b.spec.ts',
                      'tests': [{'status': 'unexpected',
                                 'results': [{'status': 'timedOut'}]}]})
    for index in range(flaky):
        specs.append({'title': f'不稳-{index}', 'file': 'c.spec.ts',
                      'tests': [{'status': 'flaky',
                                 'results': [{'status': 'failed'},
                                             {'status': 'passed'}]}]})
    for index in range(skipped):
        specs.append({'title': f'跳过-{index}', 'file': 'd.spec.ts',
                      'tests': [{'status': 'skipped',
                                 'results': [{'status': 'skipped'}]}]})
    return {'stats': {'expected': expected, 'unexpected': unexpected,
                      'skipped': skipped, 'flaky': flaky},
            'suites': [{'specs': specs}]}


def test_summarize_results() -> None:
    """验证 Playwright JSON 结果汇总只认 result 级权威状态。"""
    # 反向断言（拦截原假绿缺陷）：result 级只有 timedOut/failed 时，
    # 绝不得计为 passed——旧实现在此形状下会报 passed
    payload = _pw_payload(expected=1, unexpected=2, skipped=1, flaky=1)
    assert _summarize_results(payload) == {
        'passed': 1, 'failed': 3, 'skipped': 1}
    # 全过 / 全跳
    assert _summarize_results(_pw_payload(3, 0, 0)) == {
        'passed': 3, 'failed': 0, 'skipped': 0}
    assert _summarize_results(_pw_payload(0, 0, 2)) == {
        'passed': 0, 'failed': 0, 'skipped': 2}
    # 顶层 stats 缺失（旧形状）：按 test 级状态兜底计数
    legacy_specs = [
        {'tests': [{'status': 'expected',
                    'results': [{'status': 'passed'}]}]},
        {'tests': [{'status': 'unexpected',
                    'results': [{'status': 'failed'}]}]},
        {'tests': [{'status': 'skipped',
                    'results': [{'status': 'skipped'}]}]},
        # interrupted（worker 被杀/超时中断）属未通过，兜底路径不得从计数
        # 消失（P2-3：与 _failed_names 口径一致）
        {'tests': [{'status': 'interrupted',
                    'results': [{'status': 'interrupted'}]}]},
    ]
    legacy: dict[str, Any] = {'suites': [{'specs': legacy_specs}]}
    assert _summarize_results(legacy) == {
        'passed': 1, 'failed': 2, 'skipped': 1}


def test_failed_names_uses_test_level_status() -> None:
    """失败清单取 test 级 unexpected/flaky，用例名取 spec.title
    （真实 payload 的 fullTitle 恒为 None）。"""
    payload = _pw_payload(expected=1, unexpected=1, skipped=0)
    assert _failed_names(payload) == ['b.spec.ts:失败-0']
    assert _failed_names(_pw_payload(1, 0, 0)) == []
    flaky = _pw_payload(expected=0, unexpected=0, skipped=0, flaky=1)
    assert _failed_names(flaky) == ['c.spec.ts:不稳-0']


def test_test_duration_sums_results_only() -> None:
    """耗时 = results[].duration 之和（spec/test 级恒为 None；重试累加）。"""
    payload: dict[str, Any] = {'suites': [{'specs': [
        {'title': '例', 'file': 'a.spec.ts', 'duration': None,
         'tests': [{'status': 'unexpected', 'duration': None,
                    'results': [{'status': 'failed', 'duration': 50000},
                                {'status': 'failed', 'duration': 50000}]}]},
        {'title': '跳', 'file': 'b.spec.ts', 'duration': None,
         'tests': [{'status': 'skipped', 'duration': None,
                    'results': [{'status': 'skipped', 'duration': None}]}]},
    ]}]}
    assert _test_duration(payload) == 100_000.0


def _wrap_test(results: list[dict[str, Any]],
               status: str = 'unexpected') -> dict[str, Any]:
    """真实 Playwright JSON 嵌套形状（suites→specs→tests→results）。"""
    return {'suites': [{'specs': [
        {'file': 'b.spec.ts', 'tests': [{'status': status,
                                         'results': results}]}]}]}


def test_stuck_point_shapes() -> None:
    """验证卡点信息从错误消息与位置中提取为可展示形态。"""
    error: dict[str, Any] = {
        'message': ('expect(locator).toBeVisible()\n'
                    'Timeout 30000ms exceeded.\n'
                    '    at step (b.spec.ts:12:9)'),
        'location': {'file': 'b.spec.ts', 'line': 12},
    }
    payload = {'suites': [{'specs': [
        {'file': 'b.spec.ts',
         'tests': [{'status': 'unexpected',
                    'results': [{'status': 'timedOut', 'error': error}]}]}]}]}
    stuck = _stuck_point(payload)
    assert stuck.startswith('b.spec.ts:12')
    assert 'Timeout 30000ms exceeded' in stuck
    # 消息摘要须空白压缩（报告表格内不得保留换行）
    assert '\n' not in stuck
    # error 为纯字符串时退化为消息摘要；error 缺位时卡点为空（不臆造）
    assert _stuck_point(_wrap_test([
        {'status': 'failed', 'error': 'Test timeout of 120000ms exceeded'}
    ])) == 'Test timeout of 120000ms exceeded'
    assert _stuck_point(_wrap_test([{'status': 'timedOut'}])) == ''
    # 多 result（重试场景）：取最后一个 failed/timedOut 的 error
    assert _stuck_point(_wrap_test([
        {'status': 'failed', 'error': 'first'},
        {'status': 'passed'},
        {'status': 'failed', 'error': 'second'},
    ])) == 'second'


def test_skip_reason_reads_test_skip_message() -> None:
    """真实契约（Playwright 1.61 JSON，取自 20261215-150118 轮 IDOR 点）：
    动态 test.skip 的原因在 test 级 annotations（type=skip，原因在
    description），skipped result 的 error 为 None。"""
    payload = {'suites': [{'specs': [
        {'file': 's.spec.ts', 'tests': [
            {'status': 'skipped',
             'annotations': [
                 {'type': 'skip',
                  'description': 'dev1 账号缺失：先运行宿主域套件',
                  'location': {'file': 's.spec.ts', 'line': 38,
                               'column': 12}}],
             'results': [{'status': 'skipped', 'error': None}]}]}]}]}
    assert _skip_reason(payload) == 'dev1 账号缺失：先运行宿主域套件'
    # 兜底一：error 为裸 str（预置跳过等其他落法）
    assert _skip_reason(_wrap_test([
        {'status': 'skipped', 'error': 'env-missing:node_cpu_uuid'}],
        status='skipped')) \
        == 'env-missing:node_cpu_uuid'
    # 兜底二：error 为 dict 取 message
    assert _skip_reason(_wrap_test([
        {'status': 'skipped',
         'error': {'message': '  预置  跳过原因 ',
                   'name': 'TestSkipError'}}],
        status='skipped')) \
        == '预置 跳过原因'
    # 无跳过 / 跳过但无任何原因载体 → 空
    assert _skip_reason(_pw_payload(1, 0, 0)) == ''
    assert _skip_reason(_wrap_test(
        [{'status': 'skipped', 'error': None}], status='skipped')) == ''


def test_read_page_loads_skips_bad_lines(tmp_path: Path) -> None:
    """JSONL 行损坏/空行/缺文件均安全跳过（采集是增强信息，不拖垮验收）。"""
    path = tmp_path / 'page-timing-a.jsonl'
    path.write_text(
        '\n'
        + json.dumps({'url': 'http://p/u', 'wait_until': 'load',
                      'ms': 1200, 'at': '2026-12-14T22:00:00Z'}) + '\n'
        + 'not-json\n'
        + json.dumps({'url': 'http://p/no-ms', 'ms': 'bad'}) + '\n',
        encoding='utf-8')
    loads = _read_page_loads(path)
    assert loads == (
        PageLoad(url='http://p/u', wait_until='load', ms=1200,
                 at='2026-12-14T22:00:00Z'),
        # ms 非法时退化为 0（不丢整条记录）
        PageLoad(url='http://p/no-ms', wait_until='load', ms=0, at=''),
    )
    assert _read_page_loads(tmp_path / 'missing.jsonl') == ()


def test_collect_artifacts_relative_to_report(tmp_path: Path) -> None:
    """验证证据文件以相对报告目录的路径收集。"""
    play_dir = tmp_path / 'playwright'
    out_dir = play_dir / 'a-results'
    out_dir.mkdir(parents=True)
    (out_dir / 'trace.zip').write_bytes(b'x')
    (out_dir / 'page.png').write_bytes(b'x')
    artifacts = _collect_artifacts(out_dir)
    assert artifacts == ('playwright/a-results/page.png',
                         'playwright/a-results/trace.zip')
    assert _collect_artifacts(play_dir / 'empty') == ()


# ── 生成配置 ───────────────────────────────────────────────────


def test_generate_config_overrides(tmp_path: Path) -> None:
    """验证生成的 Playwright 配置正确覆盖基址与输出目录。"""
    ctx = _ctx(tmp_path, _params())
    point = _browser_point()
    base_config = (_REPO_ROOT / point.config).resolve()
    generated = Runner(_REPO_ROOT)._generate_config(
        ctx, point, base_config, ctx.playwright_dir, 'http://127.0.0.1:28080',
        True, 1280, 720, 30000, 5000)
    assert generated.is_file()
    text = generated.read_text(encoding='utf-8')

    # 关键覆盖：testDir 锚定 spec 目录（生成配置自身在报告目录）；
    # testMatch 只收本点声明的单条 spec（防收集到其它用例）
    assert f'testDir: "{base_config.parent}"' in text
    assert 'testMatch: ["auth.spec.ts"]' in text
    assert 'testIgnore: []' in text
    assert 'webServer: undefined' in text
    assert 'baseURL: "http://127.0.0.1:28080"' in text
    assert 'headless: true' in text
    assert 'viewport: { width: 1280, height: 720 }' in text
    # 未声明 timeout_ms：顶层 timeout 不得出现（每测试预算跟随 base 配置
    # 120s/300s；曾覆盖为 30s 致两轮真实 E2E 共 15 例被强杀）
    assert '\n  timeout: ' not in text
    # browser_timeout_ms 语义是动作超时：只接线 use.actionTimeout
    # （expect 上限 min(5000, actionTimeout)）
    assert 'actionTimeout: 30000,' in text
    assert 'expect: { timeout: 5000 },' in text
    # 报告输出落在运行目录
    assert str(ctx.playwright_dir) in text

    # 按点超时声明 → 映射为 Playwright 每测试预算
    fast = Runner(_REPO_ROOT)._generate_config(
        ctx, _browser_point(timeout_ms=60_000), base_config,
        ctx.playwright_dir, '', True, 1280, 720, 60_000, 5_000)
    fast_text = fast.read_text(encoding='utf-8')
    assert '  timeout: 60000,' in fast_text
    assert 'actionTimeout: 60000,' in fast_text
    assert 'expect: { timeout: 5000 },' in fast_text


# ── 浏览器点：对账 + 执行 ──────────────────────────────────────

_LIST_OK = (
    'Listing tests:\n'
    '  [chromium] › auth.spec.ts:8:7 › @auth 登录与 2FA › '
    + _LOGIN_TITLE + '\n'
    'Total: 1 test in 1 file\n')


def _install_fake_exec(monkeypatch: pytest.MonkeyPatch, ctx: RunContext,
                       point: PointSpec, payload: dict[str, Any],
                       returncode: int = 0,
                       list_stdout: str = _LIST_OK) -> list[dict[str, Any]]:
    """fake 子进程：--list 返回用例清单；执行调用落盘 results JSON。"""
    import src.acceptance.runner as runner_mod

    calls: list[dict[str, Any]] = []

    def fake_exec(cmd: list[str], cwd: str, env: dict[str, str],
                  timeout: float) -> subprocess.CompletedProcess[str]:
        """替身子进程执行器：记录调用并按命令返回预置结果。"""
        calls.append({'cmd': cmd, 'cwd': cwd, 'env': env, 'timeout': timeout})
        if '--list' in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=list_stdout,
                                               stderr='')
        out = ctx.playwright_dir / f'results-{point.id}.json'
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload), encoding='utf-8')
        return subprocess.CompletedProcess(cmd, returncode,
                                           stdout='1 passed', stderr='')

    monkeypatch.setattr(runner_mod, '_exec', fake_exec)
    return calls


def test_browser_point_success_tuple(tmp_path: Path,
                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """成功路径：六元组 (passed, 汇总, 耗时, 空卡点, 页面加载, 产物)；
    对账 grep 锚定正则 + 页面加载 env 注入 + 按点 deadline。"""
    import src.acceptance.runner as runner_mod

    ctx = _ctx(tmp_path, _params())
    point = _browser_point()
    payload: dict[str, Any] = {
        'stats': {'expected': 1, 'unexpected': 0, 'skipped': 0, 'flaky': 0},
        'suites': [{'specs': [
            {'title': '例', 'file': 'auth.spec.ts', 'duration': None,
             'tests': [{'status': 'expected', 'duration': None,
                        'results': [{'status': 'passed',
                                     'duration': 2000}]}]}]}],
    }
    # spec 侧 pageTiming fixture 按 runner 注入的 env 路径写 JSONL
    timing_path = ctx.report_dir / 'page-timing-auth.jsonl'
    timing_path.write_text(
        json.dumps({'url': 'http://p/login', 'wait_until': 'load',
                    'ms': 812, 'at': '2026-12-14T22:00:00Z'}) + '\n',
        encoding='utf-8')
    (ctx.report_dir / 'playwright' / 'auth-results').mkdir(parents=True)
    (ctx.report_dir / 'playwright' / 'auth-results' / 'trace.zip') \
        .write_bytes(b'x')
    calls = _install_fake_exec(monkeypatch, ctx, point, payload)

    status, detail, duration, stuck, page_loads, artifacts, skip_reason = \
        Runner(_REPO_ROOT)._run_browser_point(ctx, _params(), point)
    assert (status, detail, duration, stuck) == (
        POINT_PASSED, '1 通过 / 0 失败 / 0 跳过', 2.0, '')
    assert skip_reason == ''
    assert page_loads == (
        PageLoad(url='http://p/login', wait_until='load', ms=812,
                 at='2026-12-14T22:00:00Z'),)
    assert artifacts == ('playwright/auth-results/trace.zip',)

    # 两次子进程：--list 对账 → --grep 锚定执行（正则取自 --list 输出本身）
    list_call, run_call = calls
    assert '--list' in list_call['cmd']
    grep = run_call['cmd'][run_call['cmd'].index('--grep') + 1]
    full_title = ('chromium auth.spec.ts @auth 登录与 2FA ' + _LOGIN_TITLE)
    assert grep == '^' + re.escape(full_title) + '$'
    # env 注入：参数桥/页面加载/测试点身份
    env = run_call['env']
    assert env['ACCEPTANCE_PAGE_TIMING_FILE'] == str(timing_path)
    assert env['ACCEPTANCE_POINT_ID'] == 'auth'
    assert env['ACCEPTANCE_POINT_RESULT_FILE'] == str(
        ctx.report_dir / 'point-result-auth.jsonl')
    # 未声明按点超时的浏览器点：进程 deadline 为硬上限
    assert run_call['timeout'] == _BROWSER_DEFAULT_DEADLINE_SEC
    # 声明 timeout_ms 后：deadline = 超时 + 启动缓冲（独立上下文重跑）
    fast_ctx = _ctx(tmp_path / 'fast', _params())
    fast_point = _browser_point(point_id='fast', timeout_ms=60_000)
    calls = _install_fake_exec(monkeypatch, fast_ctx, fast_point, payload)
    Runner(_REPO_ROOT)._run_browser_point(fast_ctx, _params(), fast_point)
    # --list 调用在前（300s 上限）；执行调用的 deadline = 超时 + 启动缓冲
    assert calls[-1]['timeout'] == 60 + _BROWSER_DEADLINE_BUFFER_SEC


def test_browser_point_failure_carries_stuck(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """失败路径：七元组携带失败用例名与卡点（报告数据源）。"""
    ctx = _ctx(tmp_path, _params())
    point = _browser_point()
    error: dict[str, Any] = {
        'message': 'Timeout 120000ms exceeded.',
        'location': {'file': 'b.spec.ts', 'line': 40},
    }
    payload: dict[str, Any] = {
        'stats': {'expected': 1, 'unexpected': 1, 'skipped': 0, 'flaky': 0},
        'suites': [{'specs': [
            {'title': '通过-例', 'file': 'a.spec.ts', 'duration': None,
             'tests': [{'status': 'expected', 'duration': None,
                        'results': [{'status': 'passed',
                                     'duration': 1500}]}]},
            {'title': '失败-例', 'file': 'b.spec.ts', 'duration': None,
             'tests': [{'status': 'unexpected', 'duration': None,
                        'results': [{'status': 'timedOut',
                                     'duration': 30000,
                                     'error': error}]}]},
        ]}],
    }
    _install_fake_exec(monkeypatch, ctx, point, payload, returncode=1)
    status, detail, duration, stuck, page_loads, artifacts, skip_reason = \
        Runner(_REPO_ROOT)._run_browser_point(ctx, _params(), point)
    assert status == POINT_FAILED
    assert skip_reason == ''  # 失败路径无结构化跳过原因
    assert '1 通过 / 1 失败 / 0 跳过' in detail
    assert '失败-例' in detail  # 失败用例名进汇总
    assert stuck == 'b.spec.ts:40 Timeout 120000ms exceeded.'
    assert duration == 31.5  # 1.5s + 30s（results 级累加）
    # 子进程日志落盘（playwright-<point>.log 追加写）
    assert (ctx.report_dir / 'playwright-auth.log').is_file()


def test_browser_point_in_test_skip_counts_skipped(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """用例内 test.skip（环境自裁剪）：计跳过不计失败，原因取自 payload。"""
    ctx = _ctx(tmp_path, _params())
    point = _browser_point()
    payload: dict[str, Any] = {
        'stats': {'expected': 0, 'unexpected': 0, 'skipped': 1, 'flaky': 0},
        'suites': [{'specs': [
            {'title': '跳-例', 'file': 's.spec.ts',
             'tests': [{'status': 'skipped',
                        'results': [{'status': 'skipped',
                                     'error': 'dev1 账号缺失：先运行宿主域套件'}]}]}]}],
    }
    _install_fake_exec(monkeypatch, ctx, point, payload)
    status, detail, *_rest, skip_reason = \
        Runner(_REPO_ROOT)._run_browser_point(ctx, _params(), point)
    assert status == POINT_SKIPPED
    assert 'dev1 账号缺失' in detail
    # 结构化原因码进 PointResult（报告 JSON 的 skip_reason 字段，
    # 与 dep:/env-missing-params: 等码系一致）
    assert skip_reason == 'in-test-skip'


def test_reconciliation_missing_title_raises(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """对账失败：声明用例在 --list 中缺失 → PointError 并列出存实用例。"""
    ctx = _ctx(tmp_path, _params())
    point = _browser_point()
    list_stdout = (
        'Listing tests:\n'
        '  [chromium] › auth.spec.ts:8:7 › @auth 登录与 2FA › 已被改名的用例\n'
        'Total: 1 test in 1 file\n')
    _install_fake_exec(monkeypatch, ctx, point, _pw_payload(1, 0, 0),
                       list_stdout=list_stdout)
    with pytest.raises(PointError, match='用例对账失败.*已被改名的用例') as exc_info:
        Runner(_REPO_ROOT)._run_browser_point(ctx, _params(), point)
    # 报错消息列出 spec 现存用例（便于对标题）
    assert '已被改名的用例' in str(exc_info.value)


def test_reconciliation_nonunique_title_raises(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """标题不唯一（两条用例同名）→ PointError（不得静默多跑）。"""
    ctx = _ctx(tmp_path, _params())
    point = _browser_point()
    title = _LOGIN_TITLE
    list_stdout = (
        'Listing tests:\n'
        f'  [chromium] › auth.spec.ts:8:7 › @auth 登录与 2FA › {title}\n'
        f'  [chromium] › auth.spec.ts:20:7 › @auth 登录与 2FA › {title}\n'
        'Total: 2 tests in 1 file\n')
    _install_fake_exec(monkeypatch, ctx, point, _pw_payload(1, 0, 0),
                       list_stdout=list_stdout)
    with pytest.raises(PointError, match='标题不唯一'):
        Runner(_REPO_ROOT)._run_browser_point(ctx, _params(), point)


def test_browser_point_config_or_spec_missing_fails(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """验证浏览器点的 config 或 spec 缺失时直接失败。"""
    ctx = _ctx(tmp_path, _params())
    point = _browser_point(config='does/not/exist.ts')
    _install_fake_exec(monkeypatch, ctx, point, _pw_payload(1, 0, 0))
    with pytest.raises(PointError, match='配置未就位'):
        Runner(_REPO_ROOT)._run_browser_point(ctx, _params(), point)


def test_browser_point_zero_results_raises(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """对账后执行 0 条用例（grep 正则与真实标题漂移）→ 显式报错不假绿。"""
    ctx = _ctx(tmp_path, _params())
    point = _browser_point()
    payload: dict[str, Any] = {
        'stats': {'expected': 0, 'unexpected': 0, 'skipped': 0, 'flaky': 0},
        'suites': [],
    }
    _install_fake_exec(monkeypatch, ctx, point, payload)
    with pytest.raises(PointError, match='执行 0 条用例'):
        Runner(_REPO_ROOT)._run_browser_point(ctx, _params(), point)


# ── op 点 ──────────────────────────────────────────────────────


def test_op_point_passes_with_detail(tmp_path: Path,
                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """验证 op 点成功时返回详情且动作被实际调用。"""
    ctx = _ctx(tmp_path, _params())
    point = PointSpec('h', 'op', '健康检查', op='node_health')
    results: list[str] = []
    _patch_ops(monkeypatch,
               node_health=lambda c, p: (results.append('ran'), '全部在线')[1])
    assert Runner(_REPO_ROOT)._run_op(ctx, _params(), point) == '全部在线'
    assert results == ['ran']


def test_op_point_failure_isolated(tmp_path: Path,
                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """验证 op 点异常被转换为 PointError 且不污染其他点。"""
    def boom(ctx_: RunContext, params_: ResolvedParams) -> str:
        """替身运维动作：总是抛出异常。"""
        raise RuntimeError('op 炸了')

    ctx = _ctx(tmp_path, _params())
    point = PointSpec('h', 'op', '健康检查', op='node_health')
    _patch_ops(monkeypatch, node_health=boom)
    with pytest.raises(PointError, match='op 炸了'):
        Runner(_REPO_ROOT)._run_op(ctx, _params(), point)


def test_op_point_deadline_enforced(tmp_path: Path,
                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """op 超时 → PointError（deadline = timeout_ms + 缓冲）。"""
    import src.acceptance.runner as runner_mod

    monkeypatch.setattr(runner_mod, '_OP_DEADLINE_BUFFER_SEC', 0.0)
    ctx = _ctx(tmp_path, _params())
    point = PointSpec('h', 'op', '慢 op', op='node_health', timeout_ms=300)

    def slow(ctx_: RunContext, params_: ResolvedParams) -> str:
        """替身运维动作：长时间阻塞以触发超时。"""
        time.sleep(5)
        return '来不及了'

    _patch_ops(monkeypatch, node_health=slow)
    with pytest.raises(PointError, match='op 超时'):
        Runner(_REPO_ROOT)._run_op(ctx, _params(), point)


# ── 调度：传递跳过 / 失败策略 / produced 注入 ───────────────────


def _op_points(*specs: PointSpec) -> tuple[PointSpec, ...]:
    """把测试点声明原样透出为元组。"""
    return specs


def test_run_suite_transitive_skip_with_root_cause(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """a 失败 → b（依赖 a）跳过 → c（依赖 b）传递跳过；skip_reason 含
    全部触发前置与根因；跳过不计通过。"""
    def fail_a(ctx_, params_):
        """替身运维动作：总是抛出异常以制造失败点。"""
        raise RuntimeError('a 爆了')

    def ok(ctx_, params_):
        """替身运维动作：返回成功详情。"""
        return 'ok'

    _patch_ops(monkeypatch, op_a=fail_a, op_b=ok, op_c=ok)
    suite = _suite(_op_points(
        PointSpec('a', 'op', '甲', op='op_a'),
        PointSpec('b', 'op', '乙', op='op_b', depends=('a',)),
        PointSpec('c', 'op', '丙', op='op_c', depends=('b',))))
    ctx = _ctx(tmp_path, _params())
    points, _ = Runner(_REPO_ROOT).run_suite(ctx, _params(), suite)
    assert [p.status for p in points] == ['failed', 'skipped', 'skipped']
    assert points[0].detail == 'a 爆了'
    assert points[1].skip_reason == 'dep:a:failed'
    assert points[2].skip_reason == 'dep:a:failed;b:skipped'
    assert '根因：a' in points[2].detail
    # 跳过不计通过（聚合硬约束）
    from src.acceptance.evidence import compute_summary, compute_verdict
    summary = compute_summary(list(points))
    assert summary == {'total': 3, 'passed': 0, 'failed': 1,
                       'skipped': 2, 'aborted': 0}
    assert compute_verdict(summary) == 'failed'


def test_run_suite_abort_policy_marks_remaining_aborted(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """on_failure=abort：失败点之后全体（含独立点）记 aborted 并终止。"""
    def fail_a(ctx_, params_):
        """替身运维动作：总是抛出异常以制造失败点。"""
        raise RuntimeError('a 爆了')

    def ok(ctx_, params_):
        """替身运维动作：被调用即断言失败（abort 后不应再调度）。"""
        raise AssertionError('abort 后不得再调度')

    _patch_ops(monkeypatch, op_a=fail_a, op_b=ok, op_c=ok)
    suite = _suite(_op_points(
        PointSpec('a', 'op', '甲', op='op_a', on_failure='abort'),
        PointSpec('b', 'op', '乙', op='op_b'),
        PointSpec('c', 'op', '丙', op='op_c', depends=('a',))))
    ctx = _ctx(tmp_path, _params())
    points, _ = Runner(_REPO_ROOT).run_suite(ctx, _params(), suite)
    assert [p.status for p in points] == ['failed', 'aborted', 'aborted']
    assert points[1].skip_reason == 'aborted-by:a'
    assert points[2].skip_reason == 'aborted-by:a'


def test_run_suite_skip_policy_marks_remaining_skipped(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """on_failure=skip：剩余全体记 skipped（strategy-skip），不记 aborted。"""
    def fail_a(ctx_, params_):
        """替身运维动作：总是抛出异常以制造失败点。"""
        raise RuntimeError('a 爆了')

    def ok(ctx_, params_):
        """替身运维动作：被调用即断言失败（skip 策略后不应再调度）。"""
        raise AssertionError('skip 策略后不得再调度')

    _patch_ops(monkeypatch, op_a=fail_a, op_b=ok, op_c=ok)
    suite = _suite(_op_points(
        PointSpec('a', 'op', '甲', op='op_a', on_failure='skip'),
        PointSpec('b', 'op', '乙', op='op_b')))
    ctx = _ctx(tmp_path, _params())
    points, _ = Runner(_REPO_ROOT).run_suite(ctx, _params(), suite)
    assert [p.status for p in points] == ['failed', 'skipped']
    assert points[1].skip_reason == 'strategy-skip:a'


def test_run_suite_env_skip_does_not_trigger_policy(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """环境缺参数跳过是裁剪不是失败：不触发 on_failure，独立点照常执行。"""
    def ok(ctx_, params_):
        """替身运维动作：返回成功详情。"""
        return 'ok'

    _patch_ops(monkeypatch, op_a=ok, op_b=ok)
    suite = _suite(_op_points(
        PointSpec('a', 'op', '甲', op='op_a', on_failure='abort',
                  requires=('node_cpu_uuid',)),
        PointSpec('b', 'op', '乙', op='op_b')))
    ctx = _ctx(tmp_path, _params())
    points, _ = Runner(_REPO_ROOT).run_suite(ctx, _params(), suite)
    assert [p.status for p in points] == ['skipped', 'passed']
    assert points[0].skip_reason == 'env-missing-params:node_cpu_uuid'
    assert points[1].detail == 'ok'


def test_run_suite_op_produced_injects_for_later_points(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """op 点产出（ctx.produce）→ 注入参数层 → 后续点 requires 判定放行。"""
    registry = registry_with_suite(
        build_default_registry(),
        {'res_id': {'kind': 'str', 'description': '资源 ID'}})

    def produce_res(ctx_, params_):
        """替身运维动作：产出资源 ID。"""
        ctx_.produce('res_id', 'uuid-1')
        return '已创建'

    def consume(ctx_, params_):
        """替身运维动作：读取并回显产出的资源 ID。"""
        return f'消费 {params_.get("res_id")}'

    _patch_ops(monkeypatch, op_a=produce_res, op_b=consume)
    suite = _suite(_op_points(
        PointSpec('a', 'op', '生产', op='op_a', produces=('res_id',)),
        PointSpec('b', 'op', '消费', op='op_b', requires=('res_id',))))
    ctx = _ctx(tmp_path, _params(), registry)
    points, final = Runner(_REPO_ROOT).run_suite(ctx, _params(), suite)
    assert [p.status for p in points] == ['passed', 'passed']
    assert points[1].detail == '消费 uuid-1'
    # provenance 标记产出来源（可追溯）
    assert final.provenance['res_id'] == 'produced:a'
    assert 'res_id' not in final.missing


def test_op_produce_undeclared_param_fails_point(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """strict：未声明的 produce → 点失败（声明与实现漂移必须显式暴露）。"""
    def leak(ctx_, params_):
        """替身运维动作：产出未声明参数以触发 strict 校验。"""
        ctx_.produce('undeclared', 'x')
        return 'ok'

    _patch_ops(monkeypatch, op_a=leak)
    suite = _suite(_op_points(PointSpec('a', 'op', '甲', op='op_a')))
    ctx = _ctx(tmp_path, _params())
    points, _ = Runner(_REPO_ROOT).run_suite(ctx, _params(), suite)
    assert points[0].status == POINT_FAILED
    assert '产出未声明参数' in points[0].detail


def test_run_suite_browser_produced_via_jsonl(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """浏览器点产出经 pointResult fixture 的 JSONL 读回注入（仅通过用例
    有 produced 值——fixture 侧已按状态过滤）。"""
    registry = registry_with_suite(
        build_default_registry(),
        {'res_id': {'kind': 'str', 'description': '资源 ID'}})
    payload: dict[str, Any] = {
        'stats': {'expected': 1, 'unexpected': 0, 'skipped': 0, 'flaky': 0},
        'suites': [{'specs': [
            {'title': '例', 'file': 'auth.spec.ts', 'duration': None,
             'tests': [{'status': 'expected', 'duration': None,
                        'results': [{'status': 'passed',
                                     'duration': 1000}]}]}]}],
    }
    consume: list[str] = []

    def consume_op(ctx_, params_):
        """替身运维动作：记录读到的资源 ID。"""
        consume.append(str(params_.get('res_id')))
        return 'ok'

    _patch_ops(monkeypatch, op_b=consume_op)
    suite = _suite(
        (_browser_point(point_id='a', produces=('res_id',)),
         PointSpec('b', 'op', '消费', op='op_b', requires=('res_id',))))
    ctx = _ctx(tmp_path, _params(), registry)
    # 模拟 fixture：用例通过后写 point-result JSONL
    (ctx.report_dir / 'point-result-a.jsonl').write_text(
        json.dumps({'point_id': 'a', 'title': _LOGIN_TITLE,
                    'status': 'passed', 'produced': {'res_id': 'uuid-9'}})
        + '\n', encoding='utf-8')
    _install_fake_exec(monkeypatch, ctx, suite.points[0], payload)
    points, final = Runner(_REPO_ROOT).run_suite(ctx, _params(), suite)
    assert [p.status for p in points] == ['passed', 'passed']
    assert consume == ['uuid-9']
    assert final.provenance['res_id'] == 'produced:a'


def test_produced_inject_priority_and_strictness() -> None:
    """inject_produced 优先级契约：只覆盖 derived/default/旧 produced；
    显式来源恒优先（冲突告警保留原值）；空值不注入；未注册 fail-fast。"""
    from src.acceptance.params import ParamError, ParamKind

    registry = build_default_registry()
    # 用套件声明造一个可注入参数（admin_username 走默认注册表验证冲突）
    merged = registry_with_suite(
        registry, {'res_id': {'kind': 'str', 'description': ''}})
    base = ResolvedParams(
        values={'admin_username': 'admin', 'run_name': 'r1'},
        provenance={'admin_username': 'cli', 'run_name': 'derived'},
        missing=('res_id',), sensitive=frozenset())
    # 1) 派生值被覆盖
    out, warnings = inject_produced(base, 'p1', {'run_name': 'r2'}, merged)
    assert out.values['run_name'] == 'r2'
    assert out.provenance['run_name'] == 'produced:p1'
    # 2) 显式来源恒优先：告警 + 保留原值
    out2, warnings2 = inject_produced(base, 'p1',
                                      {'admin_username': 'hacked'}, merged)
    assert out2.values['admin_username'] == 'admin'
    assert any('已有更高优先级来源' in w for w in warnings2)
    # 3) 空值不注入（告警）
    out3, warnings3 = inject_produced(base, 'p1', {'res_id': '   '}, merged)
    assert 'res_id' in out3.missing
    assert any('产出空值' in w for w in warnings3)
    # 4) 未注册参数 fail-fast
    with pytest.raises(ParamError, match='未注册'):
        inject_produced(base, 'p1', {'ghost': 'x'}, merged)
    # 5) 旧 produced 值可被新产出覆盖（后产出的点修正前一个点的值）
    out4, _ = inject_produced(out, 'p2', {'run_name': 'r3'}, merged)
    assert out4.values['run_name'] == 'r3'
    assert out4.provenance['run_name'] == 'produced:p2'


def test_browser_point_result_ignores_failed_lines(tmp_path: Path) -> None:
    """point-result JSONL：仅 status=passed 行的 produced 生效；坏行跳过。"""
    ctx = _ctx(tmp_path, _params())
    point = _browser_point(point_id='x')
    (ctx.report_dir / 'point-result-x.jsonl').write_text(
        json.dumps({'point_id': 'x', 'status': 'failed',
                    'produced': {'a': 'no'}}) + '\n'
        + 'not-json\n'
        + json.dumps({'point_id': 'x', 'status': 'passed',
                      'produced': {'a': 'yes'}}) + '\n', encoding='utf-8')
    assert _read_point_result(ctx, point) == {'a': 'yes'}
    (ctx.report_dir / 'point-result-x.jsonl').unlink()
    assert _read_point_result(ctx, point) == {}


# ── 依赖图与独立执行集 ─────────────────────────────────────────


def test_build_graph_edges_dedup_and_order() -> None:
    """验证依赖图去重、传递闭包与执行序。"""
    suite = _suite(_op_points(
        PointSpec('a', 'op', '甲', op='node_health',
                  produces=('res_id',)),
        PointSpec('b', 'op', '乙', op='node_health',
                  requires=('res_id',), depends=('a',)),
        PointSpec('c', 'op', '丙', op='node_health', depends=('b', 'a'))))
    graph = build_graph(suite)
    # 显式边与参数流边重合时去重（a 对 b 只一条边）
    assert graph.edges['b'] == ('a',)
    assert graph.edges['c'] == ('b', 'a')
    assert graph.transitive_deps('c') == frozenset({'a', 'b'})
    assert graph.dependents_closure('a') == frozenset({'b', 'c'})
    assert graph.order == ('a', 'b', 'c')


def test_expand_selection_closes_prerequisites() -> None:
    """验证独立执行集自动并入前置闭包。"""
    suite = _suite(_op_points(
        PointSpec('a', 'op', '甲', op='node_health',
                  produces=('res_id',)),
        PointSpec('b', 'op', '乙', op='node_health',
                  requires=('res_id',), depends=('a',)),
        PointSpec('c', 'op', '丙', op='node_health')))
    # 显式 depends 前置恒并入（op 制造环境状态）
    assert expand_selection(suite, ('b',), set()) == ('a', 'b')
    # 参数流前置在资源已可解析时裁剪（不重复建资源）
    assert expand_selection(suite, ('b',), {'res_id'}) == ('a', 'b')
    # 独立点名只含自身；声明序返回
    assert expand_selection(suite, ('c',), set()) == ('c',)
    with pytest.raises(ValueError, match='未知测试点 ID'):
        expand_selection(suite, ('ghost',), set())


def test_expand_selection_param_flow_only_dep_trimmed() -> None:
    """纯参数流边（无显式 depends）：资源可解析 → 前置裁剪。"""
    suite = _suite(_op_points(
        PointSpec('p', 'op', '生产', op='node_health',
                  produces=('res_id',)),
        PointSpec('c', 'op', '消费', op='node_health',
                  requires=('res_id',))))
    assert expand_selection(suite, ('c',), set()) == ('p', 'c')
    assert expand_selection(suite, ('c',), {'res_id'}) == ('c',)
