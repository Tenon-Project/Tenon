"""运行目录、浏览器参数桥、资源台账与统一报告。

一次验收运行（run）的产物布局::

    <work_dir>/
      params.json            完整解析参数（含敏感值，0600，私有）
      params.browser.json    浏览器侧参数子集（0600，供 TS spec 读取）
      run-<时间戳>/
        console.log          运行器日志
        ledger.json          本轮创建资源台账（回收依据）
        report.json          统一结果（机器可读）
        report.md            统一报告（人读，区分 验证方式/通过/失败/跳过）
        playwright/          Playwright 结果（json + 截图 + trace）

台账原则（来自验收会话教训）：框架创建的每个资源（容器、镜像、节点、
平台内项目/数据集、2FA 绑定等）立即登记；回收按台账精确执行，
禁止全局 prune/模糊匹配误删既有资源。
"""
from __future__ import annotations

import json
import os
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from src.acceptance.params import ParamRegistry, ResolvedParams

_BROWSER_PARAM_KEYS = (
    'profile', 'run_name', 'panel_base_url', 'panel_api_url',
    'admin_username', 'admin_password', 'dev1_username', 'dev1_password',
    'viewer1_username', 'viewer1_password', 'totp_secret',
    'node_cpu_uuid', 'node_cpu_name', 'node_gpu_uuid', 'node_gpu_name',
    'admin_user_id', 'install_state',
    'browser_headless', 'browser_viewport', 'browser_timeout_ms',
    'cvat_base_url', 'cvat_token', 'cvat_project_name', 'cvat_task_name',
    'cvat_template_name', 'llm_base_url', 'llm_model',
)


@dataclass
class LedgerEntry:
    """本轮创建的一条资源记录。"""

    kind: str
    name: str
    detail: str = ''
    cleanup: str = ''
    status: str = 'active'
    created_at: str = field(default_factory=lambda: time.strftime('%Y-%m-%dT%H:%M:%S%z'))

    def to_dict(self) -> dict[str, Any]:
        return {
            'kind': self.kind, 'name': self.name, 'detail': self.detail,
            'cleanup': self.cleanup, 'status': self.status, 'created_at': self.created_at,
        }


class ResourceLedger:
    """资源台账（追加登记 + 标记回收，持久化到 ledger.json）。"""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._entries: list[LedgerEntry] = []
        if path.is_file():
            try:
                raw = json.loads(path.read_text(encoding='utf-8'))
                for item in raw.get('entries', []):
                    self._entries.append(LedgerEntry(
                        kind=str(item.get('kind') or ''), name=str(item.get('name') or ''),
                        detail=str(item.get('detail') or ''), cleanup=str(item.get('cleanup') or ''),
                        status=str(item.get('status') or 'active'),
                        created_at=str(item.get('created_at') or ''),
                    ))
            except (ValueError, OSError):
                self._entries = []

    def record(self, kind: str, name: str, detail: str = '', cleanup: str = '') -> None:
        """登记本轮创建的资源（同名 active 记录视为重复创建，报错防漂移）。"""
        for entry in self._entries:
            if entry.kind == kind and entry.name == name and entry.status == 'active':
                raise ValueError(f'台账重复登记：{kind}/{name}（已有 active 记录）')
        self._entries.append(LedgerEntry(kind=kind, name=name, detail=detail, cleanup=cleanup))
        self._persist()

    def mark_cleaned(self, kind: str, name: str) -> None:
        for entry in self._entries:
            if entry.kind == kind and entry.name == name:
                entry.status = 'cleaned'
        self._persist()

    def active(self) -> tuple[LedgerEntry, ...]:
        return tuple(entry for entry in self._entries if entry.status == 'active')

    def entries(self) -> tuple[LedgerEntry, ...]:
        return tuple(self._entries)

    def _persist(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {'entries': [entry.to_dict() for entry in self._entries]}
        self._path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
        os.chmod(self._path, stat.S_IRUSR | stat.S_IWUSR)


@dataclass(frozen=True)
class PageLoad:
    """一次导航（page.goto/reload）到 waitUntil 就绪的页面加载耗时。"""

    url: str
    wait_until: str
    ms: int
    at: str = ''


@dataclass
class ItemResult:
    """浏览器阶段内单条用例的执行结果（耗时与卡点汇报用）。"""

    name: str
    status: str  # passed / failed / skipped
    duration_sec: float = 0.0
    stuck: str = ''  # 失败/超时时的卡点（file:line + 错误摘要）
    page_loads: tuple[PageLoad, ...] = ()  # 页面加载耗时明细（JSONL 采集）


@dataclass
class PhaseResult:
    """单个阶段执行结果。"""

    phase_id: str
    title: str
    status: str  # passed / failed / skipped / error
    detail: str = ''
    duration_sec: float = 0.0
    evidence: tuple[str, ...] = ()
    items: tuple[ItemResult, ...] = ()


def _page_loads_cell(page_loads: list[Mapping[str, Any]]) -> str:
    """用例明细表的「页面加载」单元格：逐导航耗时（慢者在前）。

    超过 3 次导航时只列最慢 3 条 + ``+n``；URL 截 48 字符防表格挤爆；
    空列表渲染为 ``—``（该用例无导航或采集 env 未设置）。
    """
    if not page_loads:
        return '—'
    loads = sorted(
        (
            {'url': str(entry.get('url') or ''),
             'ms': int(entry.get('ms') or 0)}
            for entry in page_loads
        ),
        key=lambda entry: entry['ms'], reverse=True)
    total_ms = sum(entry['ms'] for entry in loads)
    shown = loads[:3]
    parts = [f"{entry['ms'] / 1000.0:.1f}s {entry['url'][:48]}" for entry in shown]
    if len(loads) > 3:
        parts.append(f'+{len(loads) - 3}')
    return f'Σ{total_ms / 1000.0:.1f}s：' + '，'.join(parts)


class RunContext:
    """一次验收运行的上下文：目录、日志、台账、参数桥。"""

    def __init__(self, work_dir: Path, report_dir: Path, params: ResolvedParams,
                 registry: ParamRegistry) -> None:
        self.work_dir = work_dir
        self.report_dir = report_dir
        self.params = params
        self.registry = registry
        self.ledger = ResourceLedger(report_dir / 'ledger.json')
        self._log_path = report_dir / 'console.log'
        report_dir.mkdir(parents=True, exist_ok=True)

    # ── 日志 ────────────────────────────────────────────────────

    def log(self, message: str) -> None:
        line = f'[{time.strftime("%Y-%m-%d %H:%M:%S%z")}] {message}'
        print(line, flush=True)
        with open(self._log_path, 'a', encoding='utf-8') as handle:
            handle.write(line + '\n')

    # ── 参数桥 ──────────────────────────────────────────────────

    def write_params_files(self) -> tuple[Path, Path]:
        """写完整参数文件与浏览器参数子集（均 0600）。"""
        self.work_dir.mkdir(parents=True, exist_ok=True)
        full_path = self.work_dir / 'params.json'
        full_path.write_text(json.dumps(
            {'provenance': dict(self.params.provenance), 'values': self.params.to_dict()},
            ensure_ascii=False, indent=2), encoding='utf-8')
        os.chmod(full_path, stat.S_IRUSR | stat.S_IWUSR)

        browser_payload: dict[str, Any] = {}
        for key in _BROWSER_PARAM_KEYS:
            if key in self.params.values and key not in self.params.missing:
                browser_payload[key] = self.params.values[key]
        browser_path = self.work_dir / 'params.browser.json'
        browser_path.write_text(json.dumps(browser_payload, ensure_ascii=False, indent=2),
                                encoding='utf-8')
        os.chmod(browser_path, stat.S_IRUSR | stat.S_IWUSR)
        return full_path, browser_path

    @property
    def playwright_dir(self) -> Path:
        return self.report_dir / 'playwright'

    # ── 报告 ────────────────────────────────────────────────────

    def write_report(self, phases: list[PhaseResult], started_at: str,
                     environment: Mapping[str, Any] | None = None) -> Path:
        """汇总统一报告（json + markdown）。"""
        total = len(phases)
        passed = sum(1 for p in phases if p.status == 'passed')
        failed = sum(1 for p in phases if p.status in {'failed', 'error'})
        skipped = sum(1 for p in phases if p.status == 'skipped')
        payload: dict[str, Any] = {
            'run_name': self.params.get('run_name', ''),
            'profile': self.params.get('profile', ''),
            'started_at': started_at,
            'finished_at': time.strftime('%Y-%m-%d %H:%M:%S%z'),
            'environment': dict(environment or {}),
            'summary': {'total': total, 'passed': passed, 'failed': failed, 'skipped': skipped},
            'phases': [
                {'id': p.phase_id, 'title': p.title, 'status': p.status, 'detail': p.detail,
                 'duration_sec': round(p.duration_sec, 2), 'evidence': list(p.evidence),
                 'items': [
                     {'name': item.name, 'status': item.status,
                      'duration_sec': round(item.duration_sec, 2), 'stuck': item.stuck,
                      'page_loads': [
                          {'url': pl.url, 'wait_until': pl.wait_until,
                           'ms': pl.ms, 'at': pl.at}
                          for pl in item.page_loads
                      ]}
                     for item in p.items
                 ]}
                for p in phases
            ],
            'ledger': [entry.to_dict() for entry in self.ledger.entries()],
        }
        json_path = self.report_dir / 'report.json'
        json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
        md_path = self.report_dir / 'report.md'
        md_path.write_text(self._render_markdown(payload), encoding='utf-8')
        os.chmod(json_path, stat.S_IRUSR | stat.S_IWUSR)
        os.chmod(md_path, stat.S_IRUSR | stat.S_IWUSR)
        return md_path

    def _render_markdown(self, payload: dict[str, Any]) -> str:
        lines: list[str] = []
        lines.append(f'# 验收报告（{payload["run_name"]} / {payload["profile"]}）')
        lines.append('')
        lines.append(f'- 开始：{payload["started_at"]}')
        lines.append(f'- 结束：{payload["finished_at"]}')
        if payload.get('environment'):
            lines.append('- 环境：')
            for key, value in payload['environment'].items():
                lines.append(f'  - {key}: {value}')
        summary = payload['summary']
        lines.append('')
        lines.append(f'**汇总：{summary["passed"]}/{summary["total"]} 通过，'
                     f'{summary["failed"]} 失败，{summary["skipped"]} 跳过**')
        lines.append('')
        lines.append('| 阶段 | 结果 | 说明 | 耗时(s) |')
        lines.append('|---|---|---|---|')
        for phase in payload['phases']:
            mark = {'passed': 'PASS', 'failed': 'FAIL', 'error': 'ERROR', 'skipped': 'SKIP'}
            lines.append(f'| {phase["title"]} | {mark.get(phase["status"], phase["status"])} '
                         f'| {phase["detail"]} | {phase["duration_sec"]} |')
        # 浏览器阶段用例级明细：逐项耗时 + 页面加载（逐导航耗时）+ 失败卡点
        item_rows = [(phase, item) for phase in payload['phases']
                     for item in phase.get('items', [])]
        if item_rows:
            lines.append('')
            lines.append('## 用例明细（耗时、页面加载与卡点）')
            lines.append('')
            lines.append('| 阶段 | 用例 | 结果 | 耗时(s) | 页面加载 | 卡点 |')
            lines.append('|---|---|---|---|---|---|')
            item_mark = {'passed': 'PASS', 'failed': 'FAIL', 'skipped': 'SKIP'}
            for phase, item in item_rows:
                lines.append(f'| {phase["title"]} | {item["name"]} '
                             f'| {item_mark.get(item["status"], item["status"])} '
                             f'| {item["duration_sec"]} '
                             f'| {_page_loads_cell(item.get("page_loads") or [])} '
                             f'| {item.get("stuck") or "—"} |')
        active = [entry for entry in payload['ledger'] if entry['status'] == 'active']
        lines.append('')
        if active:
            lines.append('## 本轮创建资源（待回收）')
            lines.append('')
            lines.append('| 类型 | 名称 | 清理方式 |')
            lines.append('|---|---|---|')
            for entry in active:
                lines.append(f'| {entry["kind"]} | {entry["name"]} | {entry["cleanup"]} |')
        else:
            lines.append('## 本轮创建资源')
            lines.append('')
            lines.append('（无 active 资源）')
        return '\n'.join(lines) + '\n'
