"""Playwright 驱动 / 阶段跳过 / 生成配置 / 结果汇总（离线单测）。"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from src.acceptance.evidence import RunContext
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
    # browser_timeout_ms 必须真正接线进生成配置（expect 上限 5000）
    assert 'timeout: 30000,' in text
    assert 'actionTimeout: 30000,' in text
    assert 'expect: { timeout: 5000 },' in text
    # 报告输出落在运行目录
    assert str(ctx.playwright_dir) in text

    # 超时改绑联动：60000 → timeout/actionTimeout 跟随，expect 仍封顶 5000
    fast = Runner(_REPO_ROOT)._generate_config(
        ctx, _params(browser_timeout_ms=60000), phase)
    fast_text = fast.read_text(encoding='utf-8')
    assert 'timeout: 60000,' in fast_text
    assert 'actionTimeout: 60000,' in fast_text
    assert 'expect: { timeout: 5000 },' in fast_text


def test_summarize_results() -> None:
    payload: dict[str, Any] = {
        'suites': [
            {'specs': [
                {'tests': [{'results': [{'status': 'expected'}]}]},
                {'tests': [{'results': [{'status': 'unexpected'}]}]},
                {'tests': [{'results': [{'status': 'skipped'}]}]},
                {'tests': [{'results': []}]},
                {'tests': [
                    {'results': [{'status': 'expected'},
                                 {'status': 'expected'}]},
                ]},
            ]},
        ],
    }
    assert Runner._summarize_results(payload) == {
        'passed': 2, 'failed': 1, 'skipped': 1}
