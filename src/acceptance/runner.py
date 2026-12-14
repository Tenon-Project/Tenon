"""验收套件编排与 Playwright 驱动。

验收主体是**浏览器测试**：每个浏览器阶段对应一组 Playwright spec
（宿主域在 web_develop，training 域在插件目录），由本模块从统一参数
生成运行配置并驱动执行。Python 侧只承担两类非浏览器职责：

- ``op`` 阶段：纯运维动作（栈启动/节点接线/降级演练/回收），不替代页面断言；
- 环境适配：阶段声明 ``requires`` 参数，缺失即整体 SKIP（记原因不报错），
  同一套件在不同环境（无 GPU 节点/无 CVAT/无 LLM）自动裁剪。
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from src.acceptance.evidence import ItemResult, PageLoad, PhaseResult, RunContext
from src.acceptance.params import ResolvedParams

#: op 阶段函数签名：返回执行说明文本；异常即阶段失败。
OpFunc = Callable[[RunContext, ResolvedParams], str]


def _exec(cmd: list[str], cwd: str, env: dict[str, str],
          timeout: float) -> subprocess.CompletedProcess[str]:
    """子进程执行入口（测试以 fake 注入，验证真实失败 payload 的处置路径）。"""
    return subprocess.run(cmd, cwd=cwd, env=env, timeout=timeout,
                          capture_output=True, text=True, check=False)


class PhaseError(RuntimeError):
    """阶段执行失败。

    ``items`` 携带对应浏览器阶段的用例级明细（耗时与卡点），
    由报告逐条落盘。
    """

    def __init__(self, message: str, items: tuple[ItemResult, ...] = ()) -> None:
        super().__init__(message)
        self.items = items


@dataclass(frozen=True)
class OpPhase:
    """Python 运维阶段（栈/节点/降级演练等）。"""

    id: str
    title: str
    fn: OpFunc
    requires: tuple[str, ...] = ()


@dataclass(frozen=True)
class BrowserPhase:
    """Playwright 浏览器验收阶段。"""

    id: str
    title: str
    config: str  # 基础 playwright 配置（相对仓库根）
    grep: str | None = None  # --grep 过滤（逗号分隔多个模式）
    requires: tuple[str, ...] = ()


Phase = OpPhase | BrowserPhase


@dataclass(frozen=True)
class Suite:
    """验收套件：有序阶段序列。

    ``params`` 为套件级参数默认值（YAML 顶层 ``params:`` 声明），
    取值优先级**最低**（suite < profile < env < cli < run）：
    套件自带前置参数（如插件域套件必须启用所属插件），
    环境/profile/CLI 仍可按需覆盖。
    """

    id: str
    title: str
    phases: tuple[Phase, ...]
    description: str = ''
    params: Mapping[str, Any] = field(default_factory=dict)


def _missing_requires(params: ResolvedParams, requires: tuple[str, ...]) -> list[str]:
    missing: list[str] = []
    for name in requires:
        if name in params.missing:
            missing.append(name)
            continue
        value = params.values.get(name)
        if value is None or value == '':
            missing.append(name)
    return missing


def _viewport_size(value: str) -> tuple[int, int]:
    try:
        width_text, height_text = value.lower().split('x')
        return int(width_text), int(height_text)
    except (ValueError, TypeError) as exc:
        raise PhaseError(f'视口参数非法：{value!r}') from exc


class Runner:
    """执行套件并把结果汇入统一报告。"""

    def __init__(self, repo_root: Path, web_develop_dir: Path | None = None) -> None:
        self.repo_root = repo_root
        self.web_develop_dir = web_develop_dir or (repo_root / 'web_develop')

    # ── 单阶段 ──────────────────────────────────────────────────

    def run_phase(self, ctx: RunContext, params: ResolvedParams,
                  phase: Phase) -> PhaseResult:
        """执行单个阶段（含环境适配跳过判定）。"""
        missing = _missing_requires(params, phase.requires)
        if missing:
            ctx.log(f'[{phase.id}] 跳过（环境缺参数：{", ".join(missing)}）')
            return PhaseResult(phase.id, phase.title, 'skipped',
                               f'环境缺参数：{", ".join(missing)}')
        started = time.monotonic()
        items: tuple[ItemResult, ...] = ()
        try:
            if isinstance(phase, OpPhase):
                detail = phase.fn(ctx, params)
            else:
                base_config = (self.repo_root / phase.config).resolve()
                if not base_config.is_file():
                    ctx.log(f'[{phase.id}] 跳过（Playwright 配置未就位：{phase.config}）')
                    return PhaseResult(phase.id, phase.title, 'skipped',
                                       f'Playwright 配置未就位：{phase.config}')
                detail, items = self._run_playwright(ctx, params, phase)
                if detail is None:
                    ctx.log(f'[{phase.id}] 跳过（无测试用例/规格未就位）')
                    return PhaseResult(phase.id, phase.title, 'skipped',
                                       '无测试用例（规格未就位）')
            return PhaseResult(phase.id, phase.title, 'passed', detail,
                               round(time.monotonic() - started, 2),
                               items=items)
        except PhaseError as exc:
            ctx.log(f'[{phase.id}] 失败：{exc}')
            return PhaseResult(phase.id, phase.title, 'failed', str(exc),
                               round(time.monotonic() - started, 2),
                               items=tuple(exc.items))
        except Exception as exc:  # noqa: BLE001 - 阶段失败隔离，继续后续阶段
            ctx.log(f'[{phase.id}] 失败：{exc}')
            return PhaseResult(phase.id, phase.title, 'failed', str(exc),
                               round(time.monotonic() - started, 2))

    # ── Playwright 驱动 ─────────────────────────────────────────

    def _generate_config(self, ctx: RunContext, params: ResolvedParams,
                         phase: BrowserPhase) -> Path:
        base_config = (self.repo_root / phase.config).resolve()
        if not base_config.is_file():
            raise PhaseError(f'Playwright 配置不存在：{base_config}')
        playwright_dir = ctx.playwright_dir
        playwright_dir.mkdir(parents=True, exist_ok=True)
        width, height = _viewport_size(str(params.get('browser_viewport', '1600x1200')))
        headless = params.get_bool('browser_headless')
        base_url = str(params.get('panel_base_url', ''))
        # browser_timeout_ms 语义是**动作超时**（use.actionTimeout），不是每测试
        # 预算：生成配置不得设顶层 timeout，否则会覆盖 base 配置的每测试预算
        # （宿主 120s / training 300s），长等待用例被 30s 强杀（两轮真实 E2E
        # 共 15 例因此 timedOut）
        action_ms = params.get_int('browser_timeout_ms')
        expect_ms = min(5000, action_ms)  # expect 必须不高于 actionTimeout
        generated = playwright_dir / f'config-{phase.id}.ts'
        content = (
            'import type { PlaywrightTestConfig } from \'@playwright/test\'\n'
            f'import base from {json.dumps(str(base_config))}\n'
            'export default {\n'
            '  ...base,\n'
            f'  testDir: {json.dumps(str(base_config.parent))},\n'
            f'  testMatch: {json.dumps(["**/*.spec.ts"])},\n'
            '  testIgnore: [],\n'
            '  webServer: undefined,\n'
            # 顶层 timeout 不覆盖：每测试预算跟随 base 配置（宿主 120s /
            # training 300s）；动作预算由 use.actionTimeout 提供
            # outputDir 必须是本阶段专属子目录：Playwright 启动时会清空
            # outputDir，若与生成的 config-*.ts 同目录，worker require 配置
            # 前文件已被自身清空（真实冒烟发现的缺陷）
            f'  outputDir: {json.dumps(str(playwright_dir / f"{phase.id}-results"))},\n'
            '  reporter: [["json", { outputFile: '
            f'{json.dumps(str(playwright_dir / f"results-{phase.id}.json"))}'
            '}], ["list"]],\n'
            '  use: {\n'
            '    ...base.use,\n'
            f'    baseURL: {json.dumps(base_url)},\n'
            f'    headless: {str(headless).lower()},\n'
            f'    viewport: {{ width: {width}, height: {height} }},\n'
            f'    actionTimeout: {action_ms},\n'
            f'    expect: {{ timeout: {expect_ms} }},\n'
            "    locale: 'zh-CN',\n"
            "    trace: 'retain-on-failure',\n"
            "    screenshot: 'on',\n"
            '  },\n'
            '}\n'
        )
        generated.write_text(content, encoding='utf-8')
        return generated

    def _run_playwright(self, ctx: RunContext, params: ResolvedParams,
                        phase: BrowserPhase) -> tuple[str | None, tuple[ItemResult, ...]]:
        """生成配置并执行 Playwright，解析 JSON reporter 结果。

        返回 ``(汇总, 用例明细)``；汇总为 None 表示本轮无任何用例
        （规格未就位），由调用方按跳过处理。
        """
        ctx.write_params_files()
        generated = self._generate_config(ctx, params, phase)
        cmd = ['npx', '--no-install', 'playwright', 'test', '--config', str(generated)]
        if phase.grep:
            cmd += ['--grep', phase.grep]
        env = dict(os.environ)
        env['ACCEPTANCE_PARAMS_FILE'] = str(ctx.work_dir / 'params.browser.json')
        # spec 侧 pageTiming fixture 据此采集逐导航耗时（JSONL），
        # 用例结束落盘，这里合并进报告「页面加载」列
        env['ACCEPTANCE_PAGE_TIMING_FILE'] = str(ctx.report_dir / f'page-timing-{phase.id}.jsonl')
        ctx.log(f'[{phase.id}] 执行：{" ".join(cmd)}（cwd={self.web_develop_dir}）')
        proc = _exec(cmd, str(self.web_develop_dir), env, 3600)
        tail = (proc.stdout or '')[-4000:]
        if proc.stderr:
            tail += '\n[stderr]\n' + proc.stderr[-2000:]
        with open(ctx.report_dir / f'playwright-{phase.id}.log', 'a', encoding='utf-8') as handle:
            handle.write(tail + '\n')
        result_path = ctx.playwright_dir / f'results-{phase.id}.json'
        if not result_path.is_file():
            raise PhaseError(f'Playwright 未产出结果（exit={proc.returncode}）；'
                             f'日志尾：{tail[-800:]}')
        payload = json.loads(result_path.read_text(encoding='utf-8'))
        stats = self._summarize_results(payload)
        if stats['passed'] + stats['failed'] + stats['skipped'] == 0:
            return None, ()
        page_timing = self._read_page_timing(
            ctx.report_dir / f'page-timing-{phase.id}.jsonl')
        items = self._test_items(payload, page_timing)
        detail = (f'{stats["passed"]} 通过 / {stats["failed"]} 失败 / '
                  f'{stats["skipped"]} 跳过')
        if stats['failed']:
            # 失败清单取 test 级 unexpected/flaky（result 级无该状态值）
            failed_specs = self._failed_specs(payload)[:10]
            stuck_parts = [f'{item.name} → {item.stuck}' for item in items
                           if item.status == 'failed' and item.stuck][:10]
            stuck_text = f'；卡点：{" | ".join(stuck_parts)}' if stuck_parts else ''
            raise PhaseError(f'{detail}；失败：{"; ".join(failed_specs)}{stuck_text}',
                             items=items)
        return detail, items

    @staticmethod
    def _iter_specs(payload: Mapping[str, Any]):
        """递归遍历 Playwright JSON 的嵌套 suites（specs 位于任意深度）。"""
        for node in payload.get('suites') or []:
            if type(node) is not dict:
                continue
            for spec in node.get('specs') or []:
                if type(spec) is dict:
                    yield spec
            yield from Runner._iter_specs(node)

    @staticmethod
    def _summarize_results(payload: Mapping[str, Any]) -> dict[str, int]:
        """汇总计数，以顶层 ``stats`` 为权威（Playwright 自身判定）。

        状态层级契约：result 级（``results[].status``）只可能是
        passed/failed/timedOut/skipped/interrupted；``unexpected``/``flaky``
        是 **test 级**状态（``tests[].status``）。历史缺陷：在 result 级找
        ``unexpected`` 永远落空，timedOut/failed 全被计为 passed——两轮
        E2E「全绿」实为全红且失败后自动回收了现场。
        """
        stats = payload.get('stats')
        if type(stats) is dict and stats:
            return {
                'passed': int(stats.get('expected') or 0),
                'failed': int(stats.get('unexpected') or 0)
                          + int(stats.get('flaky') or 0),
                'skipped': int(stats.get('skipped') or 0),
            }
        # 旧形状兜底：按 test 级状态计数（层级与上面保持一致）
        passed = failed = skipped = 0
        for spec in Runner._iter_specs(payload):
            for test in spec.get('tests') or []:
                status = test.get('status')
                if status in ('unexpected', 'flaky'):
                    failed += 1
                elif status == 'skipped':
                    skipped += 1
                elif status == 'expected':
                    passed += 1
        return {'passed': passed, 'failed': failed, 'skipped': skipped}

    @staticmethod
    def _failed_specs(payload: Mapping[str, Any]) -> list[str]:
        """失败用例清单（test 级 unexpected/flaky），file:用例名。

        真实 payload 中 spec/test 级均无 ``fullTitle``（恒 None），用例名
        在 ``spec.title``（一个 spec 即一个 ``test()`` 块）。
        """
        out: list[str] = []
        for spec in Runner._iter_specs(payload):
            name = spec.get('fullTitle') or spec.get('title') or '?'
            for test in spec.get('tests') or []:
                if test.get('status') in ('unexpected', 'flaky'):
                    out.append(f'{spec.get("file", "?")}:{name}')
        return out

    @staticmethod
    def _test_items(payload: Mapping[str, Any],
                    page_timing: Mapping[str, tuple[PageLoad, ...]] | None = None
                    ) -> list[ItemResult]:
        """浏览器阶段用例级明细（逐项耗时 + 页面加载 + 失败卡点）。

        用例名取 ``spec.title``（spec/test 级 ``fullTitle`` 恒 None）；
        状态按 test 级映射（unexpected/flaky/interrupted 均计失败）；
        耗时取 ``results[].duration`` 之和（毫秒，含重试）——真实 payload
        中 spec/test 级 ``duration`` 恒为 None，只有 result 级有值，
        早期版本读 test 级导致明细耗时恒 0.0；
        页面加载明细按用例标题对位（spec.title 与 testInfo.title 一致）；
        卡点取最后一个 failed/timedOut result 的 error（file:line + 消息摘要）。
        """
        page_timing = page_timing or {}
        items: list[ItemResult] = []
        for spec in Runner._iter_specs(payload):
            name = spec.get('fullTitle') or spec.get('title') or '?'
            for test in spec.get('tests') or []:
                if type(test) is not dict:
                    continue
                status = test.get('status')
                if status in ('unexpected', 'flaky', 'interrupted'):
                    mapped = 'failed'
                elif status == 'skipped':
                    mapped = 'skipped'
                else:
                    mapped = 'passed'
                raw_duration = sum(
                    float(result.get('duration') or 0)
                    for result in (test.get('results') or [])
                    if type(result) is dict)
                items.append(ItemResult(
                    name=name, status=mapped,
                    duration_sec=round(raw_duration / 1000.0, 1),
                    stuck=Runner._stuck_point(test) if mapped == 'failed' else '',
                    page_loads=page_timing.get(name, ())))
        return items

    @staticmethod
    def _read_page_timing(path: Path) -> dict[str, list[PageLoad]]:
        """读取页面加载采集 JSONL（spec 侧 pageTiming fixture 写入）。

        文件缺失/空/行损坏均不报错（采集是增强信息，不得拖垮验收）；
        按用例标题（title）归组。
        """
        grouped: dict[str, list[PageLoad]] = {}
        if not path.is_file():
            return grouped
        try:
            lines = path.read_text(encoding='utf-8').splitlines()
        except OSError:
            return grouped
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if type(entry) is not dict:
                continue
            title = str(entry.get('title') or '')
            if not title:
                continue
            try:
                ms = int(entry.get('ms') or 0)
            except (TypeError, ValueError):
                ms = 0
            grouped.setdefault(title, []).append(PageLoad(
                url=str(entry.get('url') or ''),
                wait_until=str(entry.get('wait_until') or 'load'),
                ms=ms, at=str(entry.get('at') or '')))
        return {title: tuple(loads) for title, loads in grouped.items()}

    @staticmethod
    def _stuck_point(test: Mapping[str, Any]) -> str:
        """失败用例的卡点：最后一个 failed/timedOut result 的 error。

        取 ``location``（file:line）+ ``message``（空白压缩、截 160 字符）；
        error 缺位或为纯字符串时退化为消息摘要（真实 Playwright payload
        的 failed/timedOut result 均带 error 对象）。
        """
        for result in reversed(test.get('results') or []):
            if type(result) is not dict:
                continue
            if result.get('status') not in ('failed', 'timedOut'):
                continue
            error = result.get('error')
            if type(error) is dict:
                location = error.get('location')
                if type(location) is dict:
                    prefix = f'{location.get("file", "?")}:{location.get("line", "?")}'
                else:
                    prefix = ''
                message = ' '.join(str(error.get('message') or '').split())[:160]
                return f'{prefix} {message}'.strip()
            if type(error) is str:
                return ' '.join(error.split())[:160]
            return ''
        return ''

    # ── 套件 ────────────────────────────────────────────────────

    def run_suite(self, ctx: RunContext, params: ResolvedParams, suite: Suite) -> list[PhaseResult]:
        """顺序执行套件全部阶段，返回逐阶段结果（失败隔离）。"""
        results: list[PhaseResult] = []
        ctx.log(f'═══ 套件 {suite.id}：{suite.title} ═══')
        for phase in suite.phases:
            result = self.run_phase(ctx, params, phase)
            results.append(result)
            ctx.log(f'[{phase.id}] {result.status}（{result.detail}）')
        return results
