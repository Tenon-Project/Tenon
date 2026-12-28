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
    """构造带敏感标记与浏览器无关键的最小参数集。"""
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
    """验证台账重复登记被拒、标记回收后可正确重载。"""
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
    """验证台账文件损坏时降级为空台账而非崩溃。"""
    path = tmp_path / 'ledger.json'
    path.write_text('not-json', encoding='utf-8')
    assert ResourceLedger(path).entries() == ()


def test_ledger_entry_shape() -> None:
    """验证台账条目序列化字段完整且默认状态为 active。"""
    entry = LedgerEntry(kind='image', name='tenon-django:rt1')
    payload = entry.to_dict()
    assert payload['kind'] == 'image'
    assert payload['status'] == 'active'
    assert payload['created_at']


def test_write_params_files_subset_and_mode(tmp_path: Path) -> None:
    """验证参数文件权限为 0600，且浏览器桥仅含白名单键。"""
    resolved = _params()
    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     resolved, build_default_registry())
    full_path, browser_path = ctx.write_params_files()

    mode = stat.S_IMODE(os.stat(full_path).st_mode)
    assert mode == 0o600
    assert stat.S_IMODE(os.stat(browser_path).st_mode) == 0o600

    full = json.loads(full_path.read_text(encoding='utf-8'))
    assert full['values']['admin_password'] == 'Admin@123'
    assert full['provenance']['run_name'] == 'cli'

    browser = json.loads(browser_path.read_text(encoding='utf-8'))
    # 浏览器子集：含登录/2FA 所需键，不含安装内部键。上界 = 静态白名单 ∪
    # 运行期产出参数（provenance=produced:*）——白名单只覆盖宿主核心参数，
    # 产出参数走独立合法通道（见 test_write_params_files_includes_produced）
    produced_keys = {key for key, source in resolved.provenance.items()
                     if str(source).startswith('produced:')}
    assert set(browser) <= set(_BROWSER_PARAM_KEYS) | produced_keys
    assert 'admin_password' in browser
    assert 'totp_secret' in browser
    assert 'install_db_host' not in browser


def test_write_params_files_includes_produced(tmp_path: Path) -> None:
    """运行期产出参数（provenance=produced:<点>）必须放行进浏览器桥：
    静态白名单只覆盖宿主核心参数，产出参数被过滤会让参数流消费点的
    requires 恒「验收参数缺失」（真实事件：training_dataset_version
    产出的版本 UUID 对 training_dataset_version_flow 不可见）。"""
    base = _params()
    produced = ResolvedParams(
        values={**base.values, 'dataset_version_id': 'uuid-v1'},
        provenance={**base.provenance,
                    'dataset_version_id': 'produced:training_dataset_version'},
        sensitive=base.sensitive)
    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     produced, build_default_registry())
    _full, browser_path = ctx.write_params_files()
    browser = json.loads(browser_path.read_text(encoding='utf-8'))
    assert browser['dataset_version_id'] == 'uuid-v1'


def test_write_report_markdown_and_json(tmp_path: Path) -> None:
    """验证统一报告的 Markdown 与 JSON 双形态及其判定口径。"""
    from src.acceptance.evidence import PointResult

    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     _params(), build_default_registry())
    ctx.ledger.record('node', 'uuid-1', cleanup='随栈卷回收')
    points = [
        PointResult('auth_login', '登录', 'browser', 'passed', '1 通过',
                    duration_sec=1.5),
        PointResult('users_list', '用户', 'browser', 'failed', 'boom',
                    duration_sec=2.0, stuck='users.spec.ts:99 超时'),
        PointResult('nodes_list', '节点', 'browser', 'skipped',
                    '环境缺参数：node_cpu_uuid',
                    skip_reason='env-missing-params:node_cpu_uuid'),
        PointResult('s3_ui', '降级 UI', 'browser', 'aborted',
                    '策略 abort 终止本轮', skip_reason='aborted-by:users_list'),
    ]
    md_path = ctx.write_report(points, '2026-12-14 00:00:00+0800',
                               {'platform': 'darwin'}, suite_id='host')
    assert md_path.name == 'report.md'
    text = md_path.read_text(encoding='utf-8')
    assert '**判定：FAILED**' in text  # 有失败 → verdict failed
    assert '1/4 通过，1 失败，1 跳过，1 中止' in text
    assert '（跳过/中止/失败不计通过）' in text
    assert '- 总耗时：' in text  # md 顶层耗时行（与 JSON 顶层 duration_sec 同口径）
    assert '| 登录（`auth_login`） | browser | PASS |' in text
    assert '| 用户（`users_list`） | browser | FAIL |' in text
    assert '| 节点（`nodes_list`） | browser | SKIP |' in text
    assert 'env-missing-params:node_cpu_uuid' in text  # 跳过原因进报告
    assert '| 降级 UI（`s3_ui`） | browser | ABORT |' in text
    assert 'aborted-by:users_list' in text  # 中止原因进报告
    assert 'uuid-1' in text  # 台账待回收段

    payload = json.loads((tmp_path / 'report' / 'report.json').read_text(encoding='utf-8'))
    assert payload['verdict'] == 'failed'
    assert payload['suite_id'] == 'host'
    assert payload['summary'] == {'total': 4, 'passed': 1, 'failed': 1,
                                  'skipped': 1, 'aborted': 1}
    # 顶层 duration_sec 与历史索引同口径（报告契约/历史契约一致）：
    # 存在、为正、且与 started_at/finished_at 相减自洽
    from datetime import datetime
    fmt = '%Y-%m-%d %H:%M:%S%z'
    delta = (datetime.strptime(payload['finished_at'], fmt)
             - datetime.strptime(payload['started_at'], fmt)).total_seconds()
    assert payload['duration_sec'] is not None
    assert payload['duration_sec'] > 0
    assert abs(payload['duration_sec'] - delta) < 1.0
    assert payload['points'][1]['status'] == 'failed'
    assert payload['points'][1]['stuck'] == 'users.spec.ts:99 超时'
    assert payload['points'][2]['skip_reason'] == 'env-missing-params:node_cpu_uuid'
    assert payload['ledger'][0]['name'] == 'uuid-1'
    # last_payload 供历史索引消费（与落盘 JSON 同值）
    assert ctx.last_payload == payload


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
    """测试点明细表带「页面加载」列，JSON 落 page_loads 明细。"""
    from src.acceptance.evidence import PointResult

    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     _params(), build_default_registry())
    points = [PointResult(
        'users_list', '用户列表', 'browser', 'passed', '2 通过',
        duration_sec=3.0,
        page_loads=(
            PageLoad(url='http://panel/users', wait_until='load',
                     ms=812, at='2026-12-14T22:00:00Z'),
        )),
        PointResult(
            'users_crud', '删除闭环', 'browser', 'failed', 'boom',
            duration_sec=2.0, stuck='users.spec.ts:99 超时')]
    md_path = ctx.write_report(points, '2026-12-14 00:00:00+0800')
    text = md_path.read_text(encoding='utf-8')
    assert '| 测试点 | 类型 | 结果 | 原因/说明 | 耗时(s) | 页面加载 | 卡点 | 日志 |' in text
    assert '0.8s http://panel/users' in text
    assert 'users.spec.ts:99 超时' in text

    payload = json.loads((tmp_path / 'report' / 'report.json').read_text(encoding='utf-8'))
    by_id = {p['id']: p for p in payload['points']}
    assert by_id['users_list']['page_loads'] == [
        {'url': 'http://panel/users', 'wait_until': 'load', 'ms': 812,
         'at': '2026-12-14T22:00:00Z'}]
    assert by_id['users_crud']['page_loads'] == []


def test_log_appends_console(tmp_path: Path) -> None:
    """验证运行日志追加写入 console.log。"""
    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     _params(), build_default_registry())
    ctx.log('一行日志')
    log = (tmp_path / 'report' / 'console.log').read_text(encoding='utf-8')
    assert '一行日志' in log


def test_compute_summary_and_verdict() -> None:
    """四态独立计数 + verdict：跳过/中止/失败永不计通过。"""
    from src.acceptance.evidence import (
        VERDICT_FAILED, VERDICT_INCOMPLETE, VERDICT_PASSED, PointResult,
        compute_summary, compute_verdict,
    )

    def _p(status: str) -> PointResult:
        """构造指定状态的测试点结果。"""
        return PointResult('p', '点', 'op', status)

    all_skipped = compute_summary([_p('skipped'), _p('skipped')])
    assert all_skipped == {'total': 2, 'passed': 0, 'failed': 0,
                           'skipped': 2, 'aborted': 0}
    # 全跳过 → incomplete（不是 passed——「禁止将跳过视为通过」固化点）
    assert compute_verdict(all_skipped) == VERDICT_INCOMPLETE
    # 有失败 → failed（即使多数通过）
    assert compute_verdict(compute_summary(
        [_p('passed')] * 5 + [_p('failed')])) == VERDICT_FAILED
    # 有中止 → failed（aborted 不计跳过也不计通过）
    assert compute_verdict(compute_summary(
        [_p('passed'), _p('aborted')])) == VERDICT_FAILED
    # 无失败有通过 → passed（含跳过：裁剪是环境适配）
    assert compute_verdict(compute_summary(
        [_p('passed'), _p('skipped')])) == VERDICT_PASSED
    # 全中止 → failed
    assert compute_verdict(compute_summary(
        [_p('aborted')])) == VERDICT_FAILED


def test_produce_strict_and_take(tmp_path: Path) -> None:
    """produce 必须在点执行域内、限于声明的 produces、不重复产出。"""
    from src.acceptance.params import ParamError

    ctx = RunContext(tmp_path / 'work', tmp_path / 'report',
                     _params(), build_default_registry())
    # 域外调用拒绝
    with pytest.raises(ParamError, match='测试点执行域内'):
        ctx.produce('res_id', 'x')
    ctx.begin_point('a', ('res_id',))
    # 未声明参数拒绝（声明与实现漂移必须显式暴露）
    with pytest.raises(ParamError, match='产出未声明参数'):
        ctx.produce('ghost', 'x')
    ctx.produce('res_id', 'uuid-1')
    # 重复产出拒绝（同一点两次写入同参数 = 实现有 bug）
    with pytest.raises(ParamError, match='重复产出'):
        ctx.produce('res_id', 'uuid-2')
    assert ctx.take_produced() == {'res_id': 'uuid-1'}
    # take 后清空（下次 begin_point 亦重置）
    assert ctx.take_produced() == {}
    ctx.end_point()
    # 域内日志镜像到 logs/<point>.log
    ctx.begin_point('b', ())
    ctx.log('点 b 的日志')
    ctx.end_point()
    point_log = (tmp_path / 'report' / 'logs' / 'b.log')
    assert '点 b 的日志' in point_log.read_text(encoding='utf-8')
    # console 也有（双写）
    assert '点 b 的日志' in (tmp_path / 'report' / 'console.log').read_text(
        encoding='utf-8')
