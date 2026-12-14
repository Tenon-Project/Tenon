"""Playwright 驱动 / 阶段跳过 / 生成配置 / 结果汇总（离线单测）。"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from src.acceptance.evidence import PageLoad, RunContext
from src.acceptance.params import ResolvedParams
from src.acceptance.profiles import build_default_registry
from src.acceptance.runner import BrowserPhase, OpPhase, PhaseError, Runner, _viewport_size

_REPO_ROOT = Path(__file__).resolve().parents[3]
_ACCEPTANCE_CONFIG = 'web_develop/tests/e2e/acceptance/playwright.config.ts'


def _params(**extra: Any) -> ResolvedParams:
    values: dict[str, Any] = {
        'panel_base_url': 'http://127.0.0.1:28080',
        'browser_headless': True,
        'browser_viewport': '1280x720',
        'browser_timeout_ms': 30000,  # 与注册表默认一致
    }
    values.update(extra)
    return ResolvedParams(values=values, provenance={}, missing=(),
                          sensitive=frozenset())


def _ctx(tmp_path: Path, params: ResolvedParams) -> RunContext:
    return RunContext(tmp_path / 'work', tmp_path / 'report',
                      params, build_default_registry())


def test_viewport_size() -> None:
    assert _viewport_size('1600x1200') == (1600, 1200)
    with pytest.raises(PhaseError):
        _viewport_size('wide')
    with pytest.raises(PhaseError):
        _viewport_size('100x')


def test_run_phase_skips_on_missing_requires(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, _params())
    phase = BrowserPhase('guard', '确认中心', _ACCEPTANCE_CONFIG,
                         requires=('admin_user_id', 'totp_secret'))
    result = Runner(_REPO_ROOT).run_phase(ctx, _params(), phase)
    assert result.status == 'skipped'
    assert 'admin_user_id' in result.detail and 'totp_secret' in result.detail


def test_run_phase_skips_when_config_missing(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, _params())
    phase = BrowserPhase('x', '未就位', 'does/not/exist.ts')
    result = Runner(_REPO_ROOT).run_phase(ctx, _params(), phase)
    assert result.status == 'skipped'
    assert '未就位' in result.detail


def test_op_phase_failure_isolated(tmp_path: Path) -> None:
    def boom(ctx_: RunContext, params_: ResolvedParams) -> str:
        raise RuntimeError('op 炸了')

    ctx = _ctx(tmp_path, _params())
    result = Runner(_REPO_ROOT).run_phase(ctx, _params(),
                                          OpPhase('op', '运维', boom))
    assert result.status == 'failed'
    assert 'op 炸了' in result.detail


def test_generate_config_overrides(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, _params())
    phase = BrowserPhase('auth', '登录', _ACCEPTANCE_CONFIG)
    generated = Runner(_REPO_ROOT)._generate_config(ctx, _params(), phase)
    assert generated.is_file()
    text = generated.read_text(encoding='utf-8')

    spec_dir = str((_REPO_ROOT / _ACCEPTANCE_CONFIG).parent)
    # 关键覆盖：testDir 必须锚定 spec 目录（生成配置自身在报告目录）
    assert f'testDir: {spec_dir!r}' in text or f'testDir: "{spec_dir}"' in text
    assert 'testMatch: ["**/*.spec.ts"]' in text
    assert 'testIgnore: []' in text
    assert 'webServer: undefined' in text
    assert 'baseURL: "http://127.0.0.1:28080"' in text
    assert 'headless: true' in text
    assert 'viewport: { width: 1280, height: 720 }' in text
    # 顶层 timeout 不得出现（每测试预算必须跟随 base 配置 120s/300s；
    # 曾覆盖为 30s 致两轮真实 E2E 共 15 例被强杀）
    assert '\n  timeout: ' not in text
    # browser_timeout_ms 语义是动作超时：只接线 use.actionTimeout
    # （expect 上限 min(5000, actionTimeout)）
    assert 'actionTimeout: 30000,' in text
    assert 'expect: { timeout: 5000 },' in text
    # 报告输出落在运行目录
    assert str(ctx.playwright_dir) in text

    # 动作超时改绑联动：60000 → actionTimeout 跟随，expect 仍封顶 5000
    fast = Runner(_REPO_ROOT)._generate_config(
        ctx, _params(browser_timeout_ms=60000), phase)
    fast_text = fast.read_text(encoding='utf-8')
    assert '\n  timeout: ' not in fast_text
    assert 'actionTimeout: 60000,' in fast_text
    assert 'expect: { timeout: 5000 },' in fast_text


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
    # 反向断言（拦截原假绿缺陷）：result 级只有 timedOut/failed 时，
    # 绝不得计为 passed——旧实现在此形状下会报 passed
    payload = _pw_payload(expected=1, unexpected=2, skipped=1, flaky=1)
    assert Runner._summarize_results(payload) == {
        'passed': 1, 'failed': 3, 'skipped': 1}
    # 全过 / 全跳
    assert Runner._summarize_results(_pw_payload(3, 0, 0)) == {
        'passed': 3, 'failed': 0, 'skipped': 0}
    assert Runner._summarize_results(_pw_payload(0, 0, 2)) == {
        'passed': 0, 'failed': 0, 'skipped': 2}
    # 顶层 stats 缺失（旧形状）：按 test 级状态兜底计数
    legacy_specs = [
        {'tests': [{'status': 'expected',
                    'results': [{'status': 'passed'}]}]},
        {'tests': [{'status': 'unexpected',
                    'results': [{'status': 'failed'}]}]},
        {'tests': [{'status': 'skipped',
                    'results': [{'status': 'skipped'}]}]},
    ]
    legacy: dict[str, Any] = {'suites': [{'specs': legacy_specs}]}
    assert Runner._summarize_results(legacy) == {
        'passed': 1, 'failed': 1, 'skipped': 1}


def test_failed_specs_uses_test_level_status() -> None:
    """失败清单取 test 级 unexpected/flaky，用例名取 spec.title
    （真实 payload 的 fullTitle 恒为 None）。"""
    payload = _pw_payload(expected=1, unexpected=1, skipped=0)
    assert Runner._failed_specs(payload) == ['b.spec.ts:失败-0']
    assert Runner._failed_specs(_pw_payload(1, 0, 0)) == []
    flaky = _pw_payload(expected=0, unexpected=0, skipped=0, flaky=1)
    assert Runner._failed_specs(flaky) == ['c.spec.ts:不稳-0']


def test_run_playwright_real_failure_raises(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """端到端：真实失败 payload → PhaseError（阶段 failed）+ 失败清单。

    假绿缺陷回归：timedOut/failed 曾被计为 passed → 阶段 passed →
    exit 0 → 失败现场被自动回收销毁。本用例断言失败 payload 必然抛
    PhaseError 且消息含真实失败用例名。
    """
    import src.acceptance.runner as runner_mod

    ctx = _ctx(tmp_path, _params())
    phase = BrowserPhase('auth', '登录', _ACCEPTANCE_CONFIG)
    payload = _pw_payload(expected=1, unexpected=1, skipped=0)

    def fake_exec(cmd: list[str], cwd: str, env: dict[str, str],
                  timeout: float) -> subprocess.CompletedProcess[str]:
        out = ctx.playwright_dir / f'results-{phase.id}.json'
        out.write_text(json.dumps(payload), encoding='utf-8')
        return subprocess.CompletedProcess(cmd, 1, stdout='1 failed',
                                           stderr='')

    monkeypatch.setattr(runner_mod, '_exec', fake_exec)
    with pytest.raises(PhaseError) as exc_info:
        Runner(_REPO_ROOT)._run_playwright(ctx, _params(), phase)
    msg = str(exc_info.value)
    assert '1 通过 / 1 失败' in msg
    assert 'b.spec.ts:失败-0' in msg


def test_test_items_maps_status_and_duration() -> None:
    """用例级明细：test 级状态映射 + 耗时（results[].duration 之和 ms→秒）+ 卡点。

    真实 Playwright JSON 中 spec/test 级 ``duration`` 恒为 None，
    只有 result 级有值；重试时多 result 的耗时需要累加。
    """
    error: dict[str, Any] = {
        'message': ('expect(locator).toBeVisible()\n'
                    'Timeout 30000ms exceeded.\n'
                    '    at step (b.spec.ts:12:9)'),
        'location': {'file': 'b.spec.ts', 'line': 12},
    }
    failed_test: dict[str, Any] = {
        'status': 'unexpected', 'duration': None,
        'results': [
            {'status': 'failed', 'duration': 50000, 'error': error},
            {'status': 'failed', 'duration': 50000, 'error': error},
        ],
    }
    payload: dict[str, Any] = {
        'stats': {'expected': 1, 'unexpected': 1, 'skipped': 1, 'flaky': 0},
        'suites': [{'specs': [
            {'title': '通过-例', 'file': 'a.spec.ts', 'duration': None, 'tests': [
                {'status': 'expected', 'duration': None,
                 'results': [{'status': 'passed', 'duration': 1234}]}]},
            {'title': '失败-例', 'file': 'b.spec.ts', 'tests': [failed_test]},
            {'title': '跳过-例', 'file': 'c.spec.ts', 'tests': [
                {'status': 'skipped', 'duration': None,
                 'results': [{'status': 'skipped', 'duration': None}]}]},
        ]}],
    }
    items = Runner._test_items(payload)
    assert [(item.name, item.status, item.duration_sec) for item in items] == [
        ('通过-例', 'passed', 1.2),
        ('失败-例', 'failed', 100.0),
        ('跳过-例', 'skipped', 0.0),
    ]
    stuck = items[1].stuck
    assert stuck.startswith('b.spec.ts:12')
    assert 'Timeout 30000ms exceeded' in stuck
    # 消息摘要须空白压缩（报告表格内不得保留换行）
    assert '\n' not in stuck
    # 通过/跳过用例无卡点
    assert items[0].stuck == '' and items[2].stuck == ''
    # 无页面加载采集时明细不带 page_loads
    assert all(item.page_loads == () for item in items)


def test_test_items_merges_page_timing() -> None:
    """页面加载明细按用例标题对位；不匹配的标题不得静默报错。"""
    payload: dict[str, Any] = {'suites': [{'specs': [
        {'title': '用例A', 'tests': [
            {'status': 'expected',
             'results': [{'status': 'passed', 'duration': 100}]}]},
        {'title': '用例B', 'tests': [
            {'status': 'expected',
             'results': [{'status': 'passed', 'duration': 200}]}]},
    ]}]}
    timing = {
        '用例A': (
            PageLoad(url='http://panel/users', wait_until='load', ms=812),
            PageLoad(url='http://panel/groups', wait_until='domcontentloaded', ms=233),
        ),
        # 用例C 在本 payload 中不存在：不匹配项不得导致异常
        '用例C': (PageLoad(url='http://panel/other', wait_until='load', ms=10),),
    }
    items = Runner._test_items(payload, timing)
    assert [item.page_loads for item in items] == [timing['用例A'], ()]


def test_read_page_timing_groups_and_skips_bad_lines(tmp_path: Path) -> None:
    """JSONL 按标题归组；缺文件/空行/坏行/缺标题均安全跳过。"""
    path = tmp_path / 'page-timing-users.jsonl'
    path.write_text(
        '\n'
        + json.dumps({'title': '用例A', 'url': 'http://p/u', 'wait_until': 'load',
                      'ms': 1200, 'at': '2026-12-14T22:00:00Z'}) + '\n'
        + json.dumps({'title': '用例A', 'url': 'http://p/v', 'wait_until': 'load',
                      'ms': 300, 'at': '2026-12-14T22:00:05Z'}) + '\n'
        + 'not-json\n'
        + json.dumps({'url': 'http://p/no-title', 'ms': 5}) + '\n'
        + json.dumps({'title': '用例B', 'url': 'http://p/w', 'ms': 'bad'}) + '\n',
        encoding='utf-8')
    grouped = Runner._read_page_timing(path)
    assert grouped['用例A'] == (
        PageLoad(url='http://p/u', wait_until='load', ms=1200,
                 at='2026-12-14T22:00:00Z'),
        PageLoad(url='http://p/v', wait_until='load', ms=300,
                 at='2026-12-14T22:00:05Z'))
    # ms 非法时退化为 0（不丢整条记录）
    assert grouped['用例B'] == (PageLoad(url='http://p/w', wait_until='load',
                                         ms=0, at=''),)
    assert Runner._read_page_timing(tmp_path / 'missing.jsonl') == {}


def test_stuck_point_string_error_and_absent() -> None:
    """error 为纯字符串时退化为消息摘要；error 缺位时卡点为空（不臆造）。"""
    assert Runner._stuck_point({'results': [
        {'status': 'failed', 'error': 'Test timeout of 120000ms exceeded'}
    ]}) == 'Test timeout of 120000ms exceeded'
    assert Runner._stuck_point({'results': [{'status': 'timedOut'}]}) == ''
    # 多 result（重试场景）：取最后一个 failed/timedOut 的 error
    assert Runner._stuck_point({'results': [
        {'status': 'failed', 'error': 'first'},
        {'status': 'passed'},
        {'status': 'failed', 'error': 'second'},
    ]}) == 'second'


def test_run_phase_browser_carries_items(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """浏览器阶段：逐项耗时/卡点落到 PhaseResult.items（报告数据源），
    失败消息携带卡点段。"""
    import src.acceptance.runner as runner_mod

    ctx = _ctx(tmp_path, _params())
    phase = BrowserPhase('auth', '登录', _ACCEPTANCE_CONFIG)
    error: dict[str, Any] = {
        'message': 'Timeout 120000ms exceeded.',
        'location': {'file': 'b.spec.ts', 'line': 40},
    }
    failed_test: dict[str, Any] = {
        'status': 'unexpected', 'duration': None,
        'results': [{'status': 'timedOut', 'duration': 30000, 'error': error}],
    }
    payload: dict[str, Any] = {
        'stats': {'expected': 1, 'unexpected': 1, 'skipped': 0, 'flaky': 0},
        'suites': [{'specs': [
            {'title': '通过-例', 'file': 'a.spec.ts', 'tests': [
                {'status': 'expected', 'duration': None,
                 'results': [{'status': 'passed', 'duration': 1500}]}]},
            {'title': '失败-例', 'file': 'b.spec.ts', 'tests': [failed_test]},
        ]}],
    }

    def fake_exec(cmd: list[str], cwd: str, env: dict[str, str],
                  timeout: float) -> subprocess.CompletedProcess[str]:
        out = ctx.playwright_dir / f'results-{phase.id}.json'
        out.write_text(json.dumps(payload), encoding='utf-8')
        return subprocess.CompletedProcess(cmd, 1, stdout='1 failed',
                                           stderr='')

    monkeypatch.setattr(runner_mod, '_exec', fake_exec)
    result = Runner(_REPO_ROOT).run_phase(ctx, _params(), phase)
    assert result.status == 'failed'
    by_name = {item.name: item for item in result.items}
    assert by_name['通过-例'].status == 'passed'
    assert by_name['通过-例'].duration_sec == 1.5
    assert by_name['失败-例'].status == 'failed'
    assert by_name['失败-例'].stuck == 'b.spec.ts:40 Timeout 120000ms exceeded.'
    # 失败消息（阶段 detail）携带卡点段
    assert '卡点：失败-例 → b.spec.ts:40' in result.detail


def test_run_playwright_success_tuple_return(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """成功路径：返回 (汇总, 用例明细) 元组，全绿不抛异常；
    页面加载 env 注入 + JSONL 采集文件合并进 item.page_loads。"""
    import src.acceptance.runner as runner_mod

    ctx = _ctx(tmp_path, _params())
    phase = BrowserPhase('auth', '登录', _ACCEPTANCE_CONFIG)
    payload: dict[str, Any] = {
        'stats': {'expected': 1, 'unexpected': 0, 'skipped': 0, 'flaky': 0},
        'suites': [{'specs': [
            {'title': '通过-例', 'file': 'a.spec.ts', 'tests': [
                {'status': 'expected', 'duration': None,
                 'results': [{'status': 'passed', 'duration': 2000}]}]}]}],
    }
    captured_env: dict[str, str] = {}

    def fake_exec(cmd: list[str], cwd: str, env: dict[str, str],
                  timeout: float) -> subprocess.CompletedProcess[str]:
        captured_env.update(env)
        out = ctx.playwright_dir / f'results-{phase.id}.json'
        out.write_text(json.dumps(payload), encoding='utf-8')
        return subprocess.CompletedProcess(cmd, 0, stdout='1 passed',
                                           stderr='')

    monkeypatch.setattr(runner_mod, '_exec', fake_exec)
    # spec 侧 pageTiming fixture 会按 runner 注入的 env 路径写 JSONL
    timing_path = ctx.report_dir / 'page-timing-auth.jsonl'
    timing_path.write_text(
        json.dumps({'title': '通过-例', 'url': 'http://p/login',
                    'wait_until': 'load', 'ms': 812,
                    'at': '2026-12-14T22:00:00Z'}) + '\n', encoding='utf-8')
    detail, items = Runner(_REPO_ROOT)._run_playwright(ctx, _params(), phase)
    assert detail == '1 通过 / 0 失败 / 0 跳过'
    assert len(items) == 1
    assert items[0].name == '通过-例' and items[0].duration_sec == 2.0
    assert items[0].stuck == ''
    # 页面加载耗时 env 注入且采集明细合并到对位用例
    assert captured_env['ACCEPTANCE_PAGE_TIMING_FILE'] == str(timing_path)
    assert items[0].page_loads == (
        PageLoad(url='http://p/login', wait_until='load', ms=812,
                 at='2026-12-14T22:00:00Z'),)
