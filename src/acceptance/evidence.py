"""运行目录、浏览器参数桥、资源台账、测试点结果与统一报告。

一次验收运行（run）的产物分两层（工作层可整体清理，记录层持久）::

    <work_dir>/                        # 工作层（work/<run_name>，可清理）
      params.json            完整解析参数（含敏感值，0600，私有）
      params.browser.json    浏览器侧参数子集（0600，供 TS spec 读取）
      compose.yml            独立 compose 副本
      stack-receipt.json     栈回执（容器名/端口，回收依据）

    <records_root>/runs/<run_name>/<时间戳>/   # 记录层（缺省 .acceptance，
                                               # 持久；截图/trace/日志/报告
                                               # 不可再生，不得落工作层）
      console.log            运行器日志
      logs/<point-id>.log    测试点执行日志（op 与浏览器点统一通道）
      ledger.json            本轮创建资源台账（回收依据）
      report.json            统一结果（机器可读，含 verdict）
      report.md              统一报告（人读，区分 通过/失败/跳过/中止 + 跳过原因）
      playwright/            Playwright 结果（json + 截图 + trace；
                              含每点生成的 config-<点>.ts 覆盖配置——
                              生成物随本轮证据归档，非源脚本；spec 源码
                              在 web_develop/tests/e2e/acceptance/ 源树）

台账原则（来自验收会话教训）：框架创建的每个资源（容器、镜像、节点、
平台内项目/数据集、2FA 绑定等）立即登记；回收按台账精确执行，
禁止全局 prune/模糊匹配误删既有资源。

聚合硬约束：**跳过/中止/失败永不计通过**。四态独立计数
（passed/failed/skipped/aborted），顶层 verdict 按
failed>0 → failed；passed>0 → passed；其余（全跳过/全中止）→ incomplete。
"""
from __future__ import annotations

import json
import os
import stat
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from src.acceptance.params import ParamError, ParamRegistry, ResolvedParams

_BROWSER_PARAM_KEYS = (
    'profile', 'run_name', 'panel_base_url', 'panel_api_url',
    'admin_username', 'admin_password', 'dev1_username', 'dev1_password',
    'viewer1_username', 'viewer1_password', 'totp_secret',
    'node_cpu_uuid', 'node_cpu_name', 'node_gpu_uuid', 'node_gpu_name',
    'admin_user_id', 'install_state',
    'browser_headless', 'browser_viewport', 'browser_timeout_ms',
    'cvat_base_url', 'cvat_token', 'cvat_project_name', 'cvat_task_name',
    'cvat_template_name', 'llm_base_url', 'llm_api_key', 'llm_model',
)

#: 测试点终态（四态；skipped/aborted 永不折叠进 passed）。
POINT_PASSED = 'passed'
POINT_FAILED = 'failed'
POINT_SKIPPED = 'skipped'
POINT_ABORTED = 'aborted'

#: verdict 三值。
VERDICT_PASSED = 'passed'
VERDICT_FAILED = 'failed'
VERDICT_INCOMPLETE = 'incomplete'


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
        """转为可 JSON 序列化的字典。

        Returns:
            台账条目的字段字典。
        """
        return {
            'kind': self.kind, 'name': self.name, 'detail': self.detail,
            'cleanup': self.cleanup, 'status': self.status, 'created_at': self.created_at,
        }


class ResourceLedger:
    """资源台账（追加登记 + 标记回收，持久化到 ledger.json）。"""

    def __init__(self, path: Path) -> None:
        """加载台账文件；文件缺失或损坏时按空台账处理。

        Args:
            path: ledger.json 路径。
        """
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
        """把匹配的资源条目标记为已回收。

        Args:
            kind: 资源种类。
            name: 资源名称。
        """
        for entry in self._entries:
            if entry.kind == kind and entry.name == name:
                entry.status = 'cleaned'
        self._persist()

    def active(self) -> tuple[LedgerEntry, ...]:
        """返回仍处于 active 状态的条目。

        Returns:
            active 条目元组。
        """
        return tuple(entry for entry in self._entries if entry.status == 'active')

    def entries(self) -> tuple[LedgerEntry, ...]:
        """返回全部条目快照。

        Returns:
            全部条目元组。
        """
        return tuple(self._entries)

    def _persist(self) -> None:
        """把台账写回文件并收紧为仅属主可读写。"""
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
class PointResult:
    """单个测试点的执行结果（耗时、页面加载、卡点、日志与产物）。

    Args:
        skip_reason (str): 跳过/中止原因码：
            ``env-missing-params:<参数清单>``（环境适配）、
            ``dep:<前置点>:<failed|skipped>[;...]``（传递跳过，含全部触发前置）、
            ``strategy-skip:<触发点>``（on_failure=skip）、
            ``aborted-by:<触发点>``（on_failure=abort）。
        log (str): 测试点执行日志（相对报告目录）。
        artifacts (tuple[str, ...]): Playwright 产物（trace/截图/视频，相对报告目录）。
    """

    point_id: str
    title: str
    kind: str  # 验收点类型：browser（浏览器）/ op（运维操作）
    status: str  # 验收点状态：passed / failed / skipped / aborted 之一
    detail: str = ''
    skip_reason: str = ''
    duration_sec: float = 0.0
    stuck: str = ''  # 失败/超时时的卡点（file:line + 错误摘要）
    page_loads: tuple[PageLoad, ...] = ()  # 页面加载耗时明细（JSONL 采集）
    log: str = ''
    artifacts: tuple[str, ...] = ()


def compute_summary(results: list[PointResult]) -> dict[str, int]:
    """四态独立计数（聚合硬约束：跳过/中止不进 passed）。"""
    return {
        'total': len(results),
        'passed': sum(1 for r in results if r.status == POINT_PASSED),
        'failed': sum(1 for r in results if r.status == POINT_FAILED),
        'skipped': sum(1 for r in results if r.status == POINT_SKIPPED),
        'aborted': sum(1 for r in results if r.status == POINT_ABORTED),
    }


def compute_verdict(summary: Mapping[str, int]) -> str:
    """顶层判定：失败优先；无失败有通过为 passed；全跳过/全中止为 incomplete。

    「禁止将跳过或失败视为通过」的固化点：无 passed 时 verdict 永不
    是 passed，调用方（CLI 退出码、历史索引）据此判定。
    """
    if summary.get('failed', 0) > 0 or summary.get('aborted', 0) > 0:
        return VERDICT_FAILED
    if summary.get('passed', 0) > 0:
        return VERDICT_PASSED
    return VERDICT_INCOMPLETE


def _duration_sec(started_raw: str, finished_raw: str) -> float | None:
    """started_at/finished_at 都是 ``%Y-%m-%d %H:%M:%S%z``，相减取秒。

    报告顶层与历史索引共用此单一来源（两者 duration 口径必须一致）；
    解析失败返回 None（耗时是增强信息，不得阻断报告落盘）。
    """
    fmt = '%Y-%m-%d %H:%M:%S%z'
    try:
        delta = (datetime.strptime(finished_raw, fmt)
                 - datetime.strptime(started_raw, fmt))
        return round(delta.total_seconds(), 1)
    except (TypeError, ValueError):
        return None


def _page_loads_cell(page_loads: list[Mapping[str, Any]]) -> str:
    """测试点表的「页面加载」单元格：逐导航耗时（慢者在前）。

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
    """一次验收运行的上下文：目录、日志（按点通道）、台账、参数桥、produced 暂存。"""

    def __init__(self, work_dir: Path, report_dir: Path, params: ResolvedParams,
                 registry: ParamRegistry) -> None:
        """初始化运行上下文并创建报告目录与资源台账。

        Args:
            work_dir: 可清理的工作层目录。
            report_dir: 本轮报告目录。
            params: 已解析参数。
            registry: 参数注册表。
        """
        self.work_dir = work_dir
        self.report_dir = report_dir
        self.params = params
        self.registry = registry
        self.ledger = ResourceLedger(report_dir / 'ledger.json')
        self._log_path = report_dir / 'console.log'
        self._point_channel: str | None = None
        self._produced: dict[str, Any] = {}
        self._declared_produces: tuple[str, ...] = ()
        report_dir.mkdir(parents=True, exist_ok=True)

    # ── 日志（console + 当前测试点通道镜像）─────────────────────

    def log(self, message: str, channel: str | None = None) -> None:
        """输出一行运行日志，并镜像到当前测试点通道文件。

        Args:
            message: 日志内容。
            channel: 指定测试点通道，留空则用当前通道。
        """
        line = f'[{time.strftime("%Y-%m-%d %H:%M:%S%z")}] {message}'
        print(line, flush=True)
        with open(self._log_path, 'a', encoding='utf-8') as handle:
            handle.write(line + '\n')
        active = channel or self._point_channel
        if active:
            point_log = self.report_dir / 'logs' / f'{active}.log'
            point_log.parent.mkdir(parents=True, exist_ok=True)
            with open(point_log, 'a', encoding='utf-8') as handle:
                handle.write(line + '\n')

    # ── 测试点执行通道（produced 暂存）──────────────────────────

    def begin_point(self, point_id: str, produces: tuple[str, ...]) -> None:
        """进入测试点执行域：声明其产出参数（strict：未声明即拒绝）。"""
        self._point_channel = point_id
        self._produced = {}
        self._declared_produces = produces
        self.log(f'── 测试点 {point_id} 开始 ──')

    def end_point(self) -> None:
        """退出测试点执行域，清空通道与产出声明。"""
        self._point_channel = None
        self._declared_produces = ()

    def produce(self, name: str, value: Any) -> None:
        """登记测试点运行期产出的参数值（op 侧入口；浏览器侧经 JSONL）。

        strict：参数必须在当前点声明的 produces 内，否则报错
        （未声明的产出意味着套件声明与实现漂移）。
        """
        if self._point_channel is None:
            raise ParamError(f'produce 必须在测试点执行域内调用：{name}')
        if name not in self._declared_produces:
            raise ParamError(
                f'测试点 {self._point_channel} 产出未声明参数 {name}'
                f'（声明的 produces：{", ".join(self._declared_produces) or "无"}）')
        if name in self._produced:
            raise ParamError(f'测试点 {self._point_channel} 重复产出参数 {name}')
        self._produced[name] = value

    def take_produced(self) -> dict[str, Any]:
        """取出并清空当前点的产出（点在成功路径上由 runner 消费）。"""
        produced, self._produced = self._produced, {}
        return produced

    @property
    def point_log_path(self) -> Path | None:
        """当前测试点的日志文件路径；不在执行域内时返回 None。"""
        if self._point_channel is None:
            return None
        return self.report_dir / 'logs' / f'{self._point_channel}.log'

    # ── 参数桥 ─────────────────────────────────────────────────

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
        # 运行期产出参数（provenance=produced:<产出点>）：静态白名单只覆盖
        # 宿主核心参数，产出参数（套件声明 + 前序点 produces 注入）必须
        # 放行，否则参数流消费点的 requires 恒「验收参数缺失」（真实事件：
        # training_dataset_version 产出的版本 UUID 未进入浏览器桥，
        # training_dataset_version_flow 消费失败）
        for key, source in self.params.provenance.items():
            if str(source).startswith('produced:') \
                    and key in self.params.values and key not in self.params.missing:
                browser_payload[key] = self.params.values[key]
        browser_path = self.work_dir / 'params.browser.json'
        browser_path.write_text(json.dumps(browser_payload, ensure_ascii=False, indent=2),
                                encoding='utf-8')
        os.chmod(browser_path, stat.S_IRUSR | stat.S_IWUSR)
        return full_path, browser_path

    @property
    def playwright_dir(self) -> Path:
        """Playwright 证据（截图、trace）存放目录。"""
        return self.report_dir / 'playwright'

    # ── 报告 ───────────────────────────────────────────────────

    def write_report(self, points: list[PointResult], started_at: str,
                     environment: Mapping[str, Any] | None = None,
                     suite_id: str = '') -> Path:
        """汇总统一报告（json + markdown，含 verdict 与逐点明细）。"""
        summary = compute_summary(points)
        verdict = compute_verdict(summary)
        finished_raw = time.strftime('%Y-%m-%d %H:%M:%S%z')
        payload: dict[str, Any] = {
            'suite_id': suite_id,
            'run_name': self.params.get('run_name', ''),
            'profile': self.params.get('profile', ''),
            'started_at': started_at,
            'finished_at': finished_raw,
            # 顶层 duration 与历史索引同口径（_duration_sec 单一来源）：
            # 报告契约与历史契约一致，消费方不必自行相减时间戳
            'duration_sec': _duration_sec(started_at, finished_raw),
            'environment': dict(environment or {}),
            'verdict': verdict,
            'summary': summary,
            'points': [
                {'id': p.point_id, 'title': p.title, 'kind': p.kind,
                 'status': p.status, 'detail': p.detail,
                 'skip_reason': p.skip_reason,
                 'duration_sec': round(p.duration_sec, 2), 'stuck': p.stuck,
                 'log': p.log, 'artifacts': list(p.artifacts),
                 'page_loads': [
                     {'url': pl.url, 'wait_until': pl.wait_until,
                      'ms': pl.ms, 'at': pl.at}
                     for pl in p.page_loads
                 ]}
                for p in points
            ],
            'ledger': [entry.to_dict() for entry in self.ledger.entries()],
        }
        json_path = self.report_dir / 'report.json'
        json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
        md_path = self.report_dir / 'report.md'
        md_path.write_text(self._render_markdown(payload), encoding='utf-8')
        os.chmod(json_path, stat.S_IRUSR | stat.S_IWUSR)
        os.chmod(md_path, stat.S_IRUSR | stat.S_IWUSR)
        self._payload = payload
        return md_path

    @property
    def last_payload(self) -> dict[str, Any] | None:
        """最近一次 write_report 的机器可读载荷（历史索引消费）。"""
        return getattr(self, '_payload', None)

    def _render_markdown(self, payload: dict[str, Any]) -> str:
        """把报告载荷渲染为 Markdown 文本。

        Args:
            payload: 统一报告载荷。

        Returns:
            Markdown 文本。
        """
        lines: list[str] = []
        lines.append(f'# 验收报告（{payload["run_name"]} / {payload["profile"]}）')
        lines.append('')
        lines.append(f'- 套件：{payload.get("suite_id") or "—"}')
        lines.append(f'- 开始：{payload["started_at"]}')
        lines.append(f'- 结束：{payload["finished_at"]}')
        if payload.get('duration_sec') is not None:
            lines.append(f'- 总耗时：{payload["duration_sec"]}s')
        if payload.get('environment'):
            lines.append('- 环境：')
            for key, value in payload['environment'].items():
                lines.append(f'  - {key}: {value}')
        summary = payload['summary']
        lines.append('')
        lines.append(f'**判定：{payload["verdict"].upper()}** — '
                     f'{summary["passed"]}/{summary["total"]} 通过，'
                     f'{summary["failed"]} 失败，{summary["skipped"]} 跳过，'
                     f'{summary["aborted"]} 中止'
                     f'（跳过/中止/失败不计通过）')
        lines.append('')
        lines.append('| 测试点 | 类型 | 结果 | 原因/说明 | 耗时(s) | 页面加载 | 卡点 | 日志 |')
        lines.append('|---|---|---|---|---|---|---|---|')
        mark = {'passed': 'PASS', 'failed': 'FAIL',
                'skipped': 'SKIP', 'aborted': 'ABORT'}
        for point in payload['points']:
            reason = point['skip_reason'] or point['detail'] or '—'
            lines.append(
                f'| {point["title"]}（`{point["id"]}`） '
                f'| {point["kind"]} '
                f'| {mark.get(point["status"], point["status"])} '
                f'| {reason} '
                f'| {point["duration_sec"]} '
                f'| {_page_loads_cell(point.get("page_loads") or [])} '
                f'| {point.get("stuck") or "—"} '
                f'| {point.get("log") or "—"} |')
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
