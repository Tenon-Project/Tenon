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
    PageLoad,
    ResourceLedger,
    RunContext,
    _BROWSER_PARAM_KEYS,
    _page_loads_cell,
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


def test_page_loads_cell_rendering() -> None:
    """页面加载单元格：空态 / 慢者在前 / 超 3 条折叠 / URL 截断。"""
    assert _page_loads_cell([]) == '—'
    one = _page_loads_cell([
        {'url': 'http://panel/users', 'ms': 812},
        {'url': 'http://panel/guard', 'ms': 2330},
    ])
    assert one.startswith('Σ3.1s：')
    assert '2.3s http://panel/guard' in one
    assert one.index('2.3s') < one.index('0.8s')  # 慢者在前
    long_url = 'http://panel/' + 'x' * 80
    assert long_url[:48] in _page_loads_cell([{'url': long_url, 'ms': 1}])
    four = _page_loads_cell([
        {'url': f'http://p/{i}', 'ms': 1000 * (i + 1)} for i in range(4)])
    assert '+1' in four
    assert 'http://p/0' not in four  # 最慢 3 条之外的不展示


def test_write_report_items_with_page_loads(tmp_path: Path) -> None:
    """用例明细表带「页面加载」列，JSON 落 page_loads 明细。"""
    from src.acceptance.evidence import ItemResult, PhaseResult

    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     _params(), build_default_registry())
    phases = [PhaseResult(
        'users', '用户', 'passed', '2 通过', 3.0,
        items=(
            ItemResult(name='列表渲染', status='passed', duration_sec=1.2,
                       page_loads=(
                           PageLoad(url='http://panel/users', wait_until='load',
                                    ms=812, at='2026-12-14T22:00:00Z'),
                       )),
            ItemResult(name='删除闭环', status='failed', duration_sec=2.0,
                       stuck='users.spec.ts:99 超时', page_loads=()),
        ))]
    md_path = ctx.write_report(phases, '2026-12-14 00:00:00+0800')
    text = md_path.read_text(encoding='utf-8')
    assert '| 阶段 | 用例 | 结果 | 耗时(s) | 页面加载 | 卡点 |' in text
    assert '0.8s http://panel/users' in text
    assert 'users.spec.ts:99 超时' in text

    payload = json.loads((tmp_path / 'report' / 'report.json').read_text(encoding='utf-8'))
    items = payload['phases'][0]['items']
    assert items[0]['page_loads'] == [
        {'url': 'http://panel/users', 'wait_until': 'load', 'ms': 812,
         'at': '2026-12-14T22:00:00Z'}]
    assert items[1]['page_loads'] == []


def test_log_appends_console(tmp_path: Path) -> None:
    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     _params(), build_default_registry())
    ctx.log('一行日志')
    log = (tmp_path / 'report' / 'console.log').read_text(encoding='utf-8')
    assert '一行日志' in log
