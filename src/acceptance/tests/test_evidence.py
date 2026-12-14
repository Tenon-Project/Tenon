"""运行目录 / 参数桥 / 资源台账 / 统一报告（离线单测）。"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from src.acceptance.evidence import (
    LedgerEntry,
    ResourceLedger,
    RunContext,
    _BROWSER_PARAM_KEYS,
)
from src.acceptance.params import ResolvedParams
from src.acceptance.profiles import build_default_registry


def _params(**extra: Any) -> ResolvedParams:
    values: dict[str, Any] = {
        'run_name': 'rt1',
        'profile': 'test-stack',
        'panel_base_url': 'http://127.0.0.1:28080',
        'admin_username': 'admin',
        'admin_password': 'Admin@123',
        'install_db_host': 'postgres',  # 非浏览器键
        'totp_secret': 'SEEDSEED',
    }
    values.update(extra)
    return ResolvedParams(
        values=values,
        provenance={name: 'cli' for name in values},
        sensitive=frozenset({'admin_password', 'totp_secret'}),
    )


def test_ledger_record_duplicate_and_reload(tmp_path: Path) -> None:
    ledger = ResourceLedger(tmp_path / 'ledger.json')
    ledger.record('node', 'uuid-1', detail='cpu:n1', cleanup='随栈卷回收')
    with pytest.raises(ValueError, match='重复登记'):
        ledger.record('node', 'uuid-1')
    ledger.record('node', 'uuid-2')
    ledger.mark_cleaned('node', 'uuid-1')

    reloaded = ResourceLedger(tmp_path / 'ledger.json')
    entries = {entry.name: entry for entry in reloaded.entries()}
    assert entries['uuid-1'].status == 'cleaned'
    assert entries['uuid-2'].status == 'active'
    assert [entry.name for entry in reloaded.active()] == ['uuid-2']


def test_ledger_corrupt_file_yields_empty(tmp_path: Path) -> None:
    path = tmp_path / 'ledger.json'
    path.write_text('not-json', encoding='utf-8')
    assert ResourceLedger(path).entries() == ()


def test_ledger_entry_shape() -> None:
    entry = LedgerEntry(kind='image', name='tenon-django:rt1')
    payload = entry.to_dict()
    assert payload['kind'] == 'image'
    assert payload['status'] == 'active'
    assert payload['created_at']


def test_write_params_files_subset_and_mode(tmp_path: Path) -> None:
    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     _params(), build_default_registry())
    full_path, browser_path = ctx.write_params_files()

    mode = stat.S_IMODE(os.stat(full_path).st_mode)
    assert mode == 0o600
    assert stat.S_IMODE(os.stat(browser_path).st_mode) == 0o600

    full = json.loads(full_path.read_text(encoding='utf-8'))
    assert full['values']['admin_password'] == 'Admin@123'
    assert full['provenance']['run_name'] == 'cli'

    browser = json.loads(browser_path.read_text(encoding='utf-8'))
    # 浏览器子集：含登录/2FA 所需键，不含安装内部键
    assert set(browser) <= set(_BROWSER_PARAM_KEYS)
    assert 'admin_password' in browser
    assert 'totp_secret' in browser
    assert 'install_db_host' not in browser


def test_write_report_markdown_and_json(tmp_path: Path) -> None:
    from src.acceptance.evidence import PhaseResult

    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     _params(), build_default_registry())
    ctx.ledger.record('node', 'uuid-1', cleanup='随栈卷回收')
    phases = [
        PhaseResult('auth', '登录', 'passed', '2 通过', 1.5),
        PhaseResult('users', '用户', 'failed', 'boom', 2.0),
        PhaseResult('nodes', '节点', 'skipped', '缺参数', 0.1),
    ]
    md_path = ctx.write_report(phases, '2026-12-14 00:00:00+0800',
                               {'platform': 'darwin'})
    assert md_path.name == 'report.md'
    text = md_path.read_text(encoding='utf-8')
    assert '1/3 通过' in text
    assert '| 登录 | PASS |' in text
    assert '| 用户 | FAIL |' in text
    assert '| 节点 | SKIP |' in text
    assert 'uuid-1' in text  # 台账待回收段

    payload = json.loads((tmp_path / 'report' / 'report.json').read_text(encoding='utf-8'))
    assert payload['summary'] == {'total': 3, 'passed': 1, 'failed': 1, 'skipped': 1}
    assert payload['phases'][1]['status'] == 'failed'
    assert payload['ledger'][0]['name'] == 'uuid-1'


def test_log_appends_console(tmp_path: Path) -> None:
    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     _params(), build_default_registry())
    ctx.log('一行日志')
    log = (tmp_path / 'report' / 'console.log').read_text(encoding='utf-8')
    assert '一行日志' in log
