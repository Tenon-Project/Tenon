"""验收套件编排与 Playwright 驱动（测试点级调度）。

验收主体是**浏览器测试**：每个浏览器测试点对应一条 Playwright 用例
（spec 文件 + 用例标题），由本模块从统一参数生成运行配置并**逐点驱动**
执行——调度权在编排层，Playwright 只执行单条用例：

- **依赖与传递跳过**：前置点失败/被跳过时，直接/间接依赖该点的所有点
  主动跳过并记录原因（``dep:<前置>:<状态>``），不计通过；
- **失败策略**（按点 ``on_failure``）：continue（默认，继续独立点）/
  abort（立即终止，剩余点记 aborted）/ skip（跳过剩余，记 strategy-skip）；
- **按点超时**：浏览器点映射 Playwright 每测试预算（未声明跟随 base 配置），
  进程级 deadline = 超时 + 启动缓冲；op 点经线程 deadline 约束；
- **produced 注入**：点成功后运行期产出（op 经 ``ctx.produce``，浏览器
  经 pointResult fixture 的 JSONL）注入参数层，供后续点的 requires 判定
  与参数流依赖消费；
- **环境适配**：点声明 ``requires`` 参数缺失即整体 SKIP（记原因不报错），
  同一套件在不同环境（无 GPU 节点/无 CVAT/无 LLM）自动裁剪。

浏览器点运行前以 ``playwright test --list`` 输出对账：声明的
``spec``/``test_title`` 必须恰好命中一条用例（标题改名/删除立即报错，
防静默漂移成「无测试用例」跳过）。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from src.acceptance.evidence import (
    POINT_ABORTED, POINT_FAILED, POINT_PASSED, POINT_SKIPPED,
    PageLoad, PointResult, RunContext,
)
from src.acceptance.graph import DependencyGraph, build_graph
from src.acceptance.params import ResolvedParams, inject_produced
from src.acceptance.suites import PointSpec, Suite

#: 浏览器点进程级 deadline 的启动/产物缓冲（秒）：node 启动 + 浏览器
#: 上下文 + 失败产物落盘的固定开销，不计入每测试预算。
_BROWSER_DEADLINE_BUFFER_SEC = 180.0
#: op 点线程 deadline 的缓冲（秒）。
_OP_DEADLINE_BUFFER_SEC = 60.0
#: 未声明按点超时的浏览器点，进程级硬上限（秒）。
_BROWSER_DEFAULT_DEADLINE_SEC = 3600.0
#: Playwright 子进程输出捕获上限（字符）；单用例 list reporter 输出通常
#: 远小于此值，超限截断并在日志中标记。
_PROC_OUTPUT_CAP = 1_000_000

#: ``--list`` 行形态（Playwright 1.61 实测）：
#: ``  [chromium] › auth.spec.ts:8:7 › @auth 登录与 2FA › 用例标题``
_LIST_LINE_RE = re.compile(
    r'^\s*\[(?P<project>[^\]]+)\]\s*›\s*(?P<file>[^:]+):(\d+):(\d+)\s*›\s*(?P<titles>.+)$')


class PointError(RuntimeError):
    """测试点执行失败。"""


def _exec(cmd: list[str], cwd: str, env: dict[str, str],
          timeout: float) -> subprocess.CompletedProcess[str]:
    """子进程执行入口（测试以 fake 注入，验证真实失败 payload 的处置路径）。"""
    return subprocess.run(cmd, cwd=cwd, env=env, timeout=timeout,
                          capture_output=True, text=True, check=False)


def _viewport_size(value: str) -> tuple[int, int]:
    """把 ``宽x高`` 文本解析为视口尺寸。

    Args:
        value: 形如 ``1280x720`` 的文本。

    Returns:
        (宽, 高) 二元组。

    Raises:
        PointError: 文本格式非法时抛出。
    """
    try:
        width_text, height_text = value.lower().split('x')
        return int(width_text), int(height_text)
    except (ValueError, TypeError) as exc:
        raise PointError(f'视口参数非法：{value!r}') from exc


def _missing_requires(params: ResolvedParams, requires: tuple[str, ...]) -> list[str]:
    """筛出前置要求中缺失或为空白的参数名。

    Args:
        params: 已解析参数。
        requires: 前置参数名列表。

    Returns:
        缺失参数名列表。
    """
    missing: list[str] = []
    for name in requires:
        if name in params.missing:
            missing.append(name)
            continue
        value = params.values.get(name)
        if value is None or (type(value) is str and not value.strip()):
            missing.append(name)
    return missing


def parse_list_output(stdout: str) -> list[dict[str, str]]:
    """解析 ``playwright test --list`` 输出为用例清单。

    Returns:
        每项 ``{'project', 'file', 'titles'}``；titles 为
        describe→test 标题段（`` › `` 分隔）。无法解析的行忽略
        （``Total:`` 汇总行、警告行等）。
    """
    out: list[dict[str, str]] = []
    for line in stdout.splitlines():
        matched = _LIST_LINE_RE.match(line)
        if not matched:
            continue
        titles = [item.strip() for item in
                  matched.group('titles').split(' › ') if item.strip()]
        out.append({'project': matched.group('project'),
                    'file': matched.group('file').strip(),
                    'titles': titles})
    return out


class Runner:
    """按测试点调度套件并把结果汇入统一报告。"""

    def __init__(self, repo_root: Path, web_develop_dir: Path | None = None) -> None:
        """绑定仓库根与前端目录。

        Args:
            repo_root: 仓库根目录。
            web_develop_dir: 前端目录，留空则取仓库根下的 web_develop。
        """
        self.repo_root = repo_root
        self.web_develop_dir = web_develop_dir or (repo_root / 'web_develop')

    # ── 调度 ────────────────────────────────────────────────────

    def run_suite(self, ctx: RunContext, params: ResolvedParams,
                  suite: Suite) -> tuple[list[PointResult], ResolvedParams]:
        """顺序（声明序）调度套件全部测试点。

        返回 (逐点结果, 注入 produced 后的最终参数)。依赖/传递跳过/
        失败策略在调度层裁决；Playwright 只执行单条用例。
        """
        graph = build_graph(suite)
        ctx.log(f'═══ 套件 {suite.id}：{suite.title}（{len(suite.points)} 点）═══')
        results: list[PointResult] = []
        state: dict[str, str] = {}
        final_params = params
        stopped = False
        for point in suite.points:
            if stopped:
                # 剩余点已由失败策略标记（aborted/skipped），不再调度
                break
            result = self._schedule_point(ctx, graph, state, final_params, point)
            results.append(result)
            state[point.id] = result.status
            ctx.log(f'[{point.id}] {result.status}'
                    + (f'（{result.skip_reason}）' if result.skip_reason else '')
                    + (f'：{result.detail}' if result.detail else ''))
            if result.status == POINT_PASSED:
                produced = ctx.take_produced()
                if produced:
                    final_params, warnings = inject_produced(
                        final_params, point.id, produced, ctx.registry)
                    ctx.params = final_params
                    ctx.write_params_files()
                    for warning in warnings:
                        ctx.log(f'参数告警：{warning}')
                    ctx.log(f'[{point.id}] 产出注入：{", ".join(sorted(produced))}')
                continue
            if result.status == POINT_FAILED:
                # 失败策略仅对失败生效：传递跳过/环境跳过是裁剪不是失败
                stopped = _apply_failure_policy(ctx, point, point.id,
                                                suite, results)
        return results, final_params

    def _schedule_point(self, ctx: RunContext, graph: DependencyGraph,
                        state: Mapping[str, str], params: ResolvedParams,
                        point: PointSpec) -> PointResult:
        """单点调度：传递跳过判定 → 环境适配判定 → 执行。"""
        # 传递跳过：任一直接/间接前置 failed/skipped（含传递跳过自身）
        blocked = sorted(dep for dep in graph.transitive_deps(point.id)
                         if state.get(dep) in {POINT_FAILED, POINT_SKIPPED})
        if blocked:
            root = _root_causes(graph, state, blocked)
            reason = 'dep:' + ';'.join(f'{dep}:{state.get(dep, "?")}' for dep in blocked)
            detail = f'前置失败/跳过传递跳过：{", ".join(blocked)}'
            if root and set(root) != set(blocked):
                detail += f'（根因：{", ".join(sorted(root))}）'
            ctx.log(f'[{point.id}] 跳过（{reason}）')
            return PointResult(point.id, point.title, point.kind,
                               POINT_SKIPPED, detail, skip_reason=reason)
        missing = _missing_requires(params, point.requires)
        if missing:
            reason = 'env-missing-params:' + ','.join(missing)
            ctx.log(f'[{point.id}] 跳过（环境缺参数：{", ".join(missing)}）')
            return PointResult(point.id, point.title, point.kind,
                               POINT_SKIPPED,
                               f'环境缺参数：{", ".join(missing)}',
                               skip_reason=reason)
        return self._run_point(ctx, params, point)

    # ── 单点执行 ────────────────────────────────────────────────

    def _run_point(self, ctx: RunContext, params: ResolvedParams,
                   point: PointSpec) -> PointResult:
        """执行单个测试点并汇总为点结果。

        Args:
            ctx: 运行上下文。
            params: 已解析参数。
            point: 测试点声明。

        Returns:
            该测试点的执行结果。
        """
        ctx.begin_point(point.id, point.produces)
        started = time.monotonic()
        try:
            if point.kind == 'op':
                detail = self._run_op(ctx, params, point)
                return PointResult(point.id, point.title, point.kind,
                                   POINT_PASSED, detail,
                                   duration_sec=round(time.monotonic() - started, 2),
                                   log=_rel_log(ctx))
            status, detail, duration, stuck, page_loads, artifacts, \
                skip_reason = self._run_browser_point(ctx, params, point)
            if status == POINT_FAILED:
                ctx.log(f'[{point.id}] 失败：{detail}')
            elif status == POINT_PASSED:
                # 浏览器点产出经 pointResult fixture 落 JSONL；仅通过用例
                # 有值（fixture 侧已按状态过滤），读回注册供后续点消费。
                for key, value in _read_point_result(ctx, point).items():
                    ctx.produce(key, value)
            return PointResult(point.id, point.title, point.kind, status,
                               detail, duration_sec=duration, stuck=stuck,
                               page_loads=page_loads, artifacts=artifacts,
                               skip_reason=skip_reason,
                               log=_rel_log(ctx))
        except PointError as exc:
            ctx.log(f'[{point.id}] 失败：{exc}')
            return PointResult(point.id, point.title, point.kind,
                               POINT_FAILED, str(exc),
                               duration_sec=round(time.monotonic() - started, 2),
                               log=_rel_log(ctx))
        except Exception as exc:  # noqa: BLE001 - 点失败隔离，策略由调度层裁决
            ctx.log(f'[{point.id}] 失败：{exc}')
            return PointResult(point.id, point.title, point.kind,
                               POINT_FAILED, str(exc),
                               duration_sec=round(time.monotonic() - started, 2),
                               log=_rel_log(ctx))
        finally:
            ctx.end_point()

    def _run_op(self, ctx: RunContext, params: ResolvedParams,
                point: PointSpec) -> str:
        """执行 op 点（线程 deadline 约束：op 函数内部子进程均有自身超时，
        deadline 是整体兜底；超时后残留子进程自终止——op 均为
        docker stop/start 类幂等短命令）。"""
        from src.acceptance.ops import OPS
        fn = OPS[point.op]
        deadline = (point.timeout_ms / 1000.0 + _OP_DEADLINE_BUFFER_SEC) \
            if point.timeout_ms else 1800.0
        box: dict[str, Any] = {}

        def _work() -> None:
            """在工作线程中执行运维函数，异常回传到共享盒子。"""
            try:
                box['detail'] = fn(ctx, params)
            except BaseException as exc:  # noqa: BLE001 - 跨线程传递异常
                box['error'] = exc

        thread = threading.Thread(target=_work, daemon=True)
        thread.start()
        thread.join(deadline)
        if thread.is_alive():
            raise PointError(f'op 超时（>{deadline:.0f}s）：{point.op}')
        if 'error' in box:
            raise PointError(str(box['error']))
        return str(box.get('detail') or '完成')

    # ── 浏览器点 ────────────────────────────────────────────────

    def _run_browser_point(self, ctx: RunContext, params: ResolvedParams,
                           point: PointSpec
                           ) -> tuple[str, str, float, str,
                                       tuple[PageLoad, ...], tuple[str, ...],
                                       str]:
        """生成配置、对账、执行单条用例、解析结果。

        返回 ``(状态, 汇总, 耗时, 卡点, 页面加载明细, 产物, 跳过原因)``；
        状态三值：passed / failed / skipped（用例内动态 skip，末位携带
        结构化原因码）。
        """
        ctx.write_params_files()
        base_config = (self.repo_root / point.config).resolve()
        if not base_config.is_file():
            raise PointError(f'Playwright 配置未就位：{point.config}')
        spec_path = (self.repo_root / point.spec)
        if not spec_path.is_file():
            raise PointError(f'spec 文件未就位：{point.spec}')
        if spec_path.parent != base_config.parent:
            raise PointError(
                f'spec 与 config 须同目录：{point.spec} vs {point.config}')
        playwright_dir = ctx.playwright_dir
        playwright_dir.mkdir(parents=True, exist_ok=True)

        width, height = _viewport_size(str(params.get('browser_viewport', '1600x1200')))
        headless = params.get_bool('browser_headless')
        base_url = str(params.get('panel_base_url', ''))
        action_ms = params.get_int('browser_timeout_ms')
        expect_ms = min(5000, action_ms)
        generated = self._generate_config(ctx, point, base_config, playwright_dir,
                                          base_url, headless, width, height,
                                          action_ms, expect_ms)
        env = dict(os.environ)
        env['ACCEPTANCE_PARAMS_FILE'] = str(ctx.work_dir / 'params.browser.json')
        env['ACCEPTANCE_PAGE_TIMING_FILE'] = str(
            ctx.report_dir / f'page-timing-{point.id}.jsonl')
        env['ACCEPTANCE_POINT_ID'] = point.id
        env['ACCEPTANCE_POINT_RESULT_FILE'] = str(
            ctx.report_dir / f'point-result-{point.id}.jsonl')

        # 对账：--list 命中声明用例（防标题漂移静默跳过）
        list_cmd = ['npx', '--no-install', 'playwright', 'test',
                    '--config', str(generated), '--list']
        list_proc = _exec(list_cmd, str(self.web_develop_dir), env, 300)
        listed = parse_list_output(list_proc.stdout or '')
        matches = [item for item in listed
                   if item['file'] == spec_path.name
                   and point.test_title in item['titles']]
        if not matches:
            available = '; '.join(
                f'{item["file"]}: {item["titles"][-1]}'
                for item in listed if item['file'] == spec_path.name)[:800]
            raise PointError(
                f'用例对账失败：{spec_path.name} 中未找到用例「{point.test_title}」'
                f'（spec 现存：{available or "（收集为空，检查模块级异常）"}）')
        if len(matches) > 1:
            raise PointError(f'用例标题不唯一：{point.test_title}（{len(matches)} 条）')
        match = matches[0]
        # grep 全标题 = project + ' ' + file + ' ' + titles.join(' ')
        # （Playwright _grepTitleWithTags 契约：titlePath 以空格拼接；
        # 全部取自 --list 输出本身，零格式猜测）
        full_title = ' '.join([match['project'], match['file']] + match['titles'])
        grep_pattern = '^' + re.escape(full_title) + '$'

        result_path = playwright_dir / f'results-{point.id}.json'
        cmd = ['npx', '--no-install', 'playwright', 'test',
               '--config', str(generated), '--grep', grep_pattern]
        deadline = ((point.timeout_ms + _BROWSER_DEADLINE_BUFFER_SEC * 1000) / 1000.0
                    if point.timeout_ms else _BROWSER_DEFAULT_DEADLINE_SEC)
        ctx.log(f'[{point.id}] 执行：{" ".join(cmd)}（cwd={self.web_develop_dir}）')
        proc = _exec(cmd, str(self.web_develop_dir), env, deadline)
        tail = (proc.stdout or '')[-_PROC_OUTPUT_CAP:]
        if proc.stderr:
            tail += '\n[stderr]\n' + proc.stderr[-_PROC_OUTPUT_CAP:]
        with open(ctx.report_dir / f'playwright-{point.id}.log', 'a',
                  encoding='utf-8') as handle:
            handle.write(tail + '\n')
        if not result_path.is_file():
            raise PointError(f'Playwright 未产出结果（exit={proc.returncode}）；'
                             f'日志尾：{tail[-800:]}')
        payload = json.loads(result_path.read_text(encoding='utf-8'))
        stats = _summarize_results(payload)
        if stats['passed'] + stats['failed'] + stats['skipped'] == 0:
            raise PointError('Playwright 执行 0 条用例（对账后不应发生；'
                             f'exit={proc.returncode}；日志尾：{tail[-500:]}')
        duration_sec = round(_test_duration(payload) / 1000.0, 1)
        page_loads = _read_page_loads(
            ctx.report_dir / f'page-timing-{point.id}.jsonl')
        artifacts = _collect_artifacts(playwright_dir / f'{point.id}-results')
        if stats['failed']:
            stuck = _stuck_point(payload)
            failed_names = _failed_names(payload)[:3]
            detail = (f'{stats["passed"]} 通过 / {stats["failed"]} 失败 / '
                      f'{stats["skipped"]} 跳过；失败：{"; ".join(failed_names)}')
            return (POINT_FAILED, detail, duration_sec, stuck,
                    page_loads, artifacts, '')
        if stats['skipped'] and not stats['passed']:
            # 用例内动态 test.skip（环境自裁剪）：计跳过不计失败
            reason = _skip_reason(payload)
            ctx.log(f'[{point.id}] 用例内跳过：{reason or "（无原因）"}')
            detail = f'用例内跳过（{(reason or "设计内跳过")[:120]}）'
            return (POINT_SKIPPED, detail, duration_sec, '',
                    page_loads, artifacts, 'in-test-skip')
        detail = (f'{stats["passed"]} 通过 / {stats["failed"]} 失败 / '
                  f'{stats["skipped"]} 跳过')
        return (POINT_PASSED, detail, duration_sec, '',
                page_loads, artifacts, '')

    def _generate_config(self, ctx: RunContext, point: PointSpec,
                         base_config: Path, playwright_dir: Path,
                         base_url: str, headless: bool,
                         width: int, height: int,
                         action_ms: int, expect_ms: int) -> Path:
        """生成本点专属运行配置（testMatch 单 spec + 按点超时）。"""
        # browser_timeout_ms 语义是**动作超时**（use.actionTimeout），不是每
        # 测试预算；每测试预算仅当点声明 timeout_ms 时覆盖（否则跟随 base
        # 配置默认：宿主 120s / 300s）
        timeout_line = (f'  timeout: {point.timeout_ms},\n'
                        if point.timeout_ms else
                        '  // 每测试预算跟随 base 配置（点未声明 timeout_ms）\n')
        # outputDir 必须是本点专属子目录：Playwright 启动时会清空 outputDir，
        # 若与生成的 config-*.ts 同目录，worker require 配置前文件已被自身
        # 清空（真实冒烟发现的缺陷）
        playwright_dir.mkdir(parents=True, exist_ok=True)
        content = (
            'import type { PlaywrightTestConfig } from \'@playwright/test\'\n'
            f'import base from {json.dumps(str(base_config))}\n'
            'export default {\n'
            '  ...base,\n'
            f'  testDir: {json.dumps(str(base_config.parent))},\n'
            f'  testMatch: {json.dumps([point.spec.split("/")[-1]])},\n'
            '  testIgnore: [],\n'
            '  webServer: undefined,\n'
            + timeout_line +
            f'  outputDir: {json.dumps(str(playwright_dir / f"{point.id}-results"))},\n'
            '  reporter: [["json", { outputFile: '
            f'{json.dumps(str(playwright_dir / f"results-{point.id}.json"))}'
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
        generated = playwright_dir / f'config-{point.id}.ts'
        generated.write_text(content, encoding='utf-8')
        return generated


def _rel_log(ctx: RunContext) -> str:
    """返回当前测试点日志相对报告目录的路径。

    Args:
        ctx: 运行上下文。

    Returns:
        相对路径；不在测试点执行域内时返回空串。
    """
    path = ctx.point_log_path
    if path is None:
        return ''
    return f'logs/{path.name}'


def _apply_failure_policy(ctx: RunContext, point: PointSpec, trigger: str,
                          suite: Suite, results: list[PointResult]) -> bool:
    """按点 on_failure 策略处置失败：标记剩余点并终止调度。

    传递跳过（依赖该点的点）由调度循环逐点判定并记录 ``dep:`` 原因；
    策略在此处置的是**剩余全体**（含与失败点无依赖关系的独立点）：
    abort → aborted（中止不计跳过）；skip → skipped（strategy-skip）。
    """
    policy = point.on_failure
    if policy == 'continue':
        return False
    done = {r.point_id for r in results}
    for other in suite.points:
        if other.id in done:
            continue
        if policy == 'abort':
            results.append(PointResult(
                other.id, other.title, other.kind, POINT_ABORTED,
                f'测试点 {trigger} 失败，策略 abort 终止本轮',
                skip_reason=f'aborted-by:{trigger}'))
        else:  # 其余策略一律按 skip 处理
            results.append(PointResult(
                other.id, other.title, other.kind, POINT_SKIPPED,
                f'测试点 {trigger} 失败，策略 skip 跳过剩余',
                skip_reason=f'strategy-skip:{trigger}'))
        ctx.log(f'[{other.id}] {"aborted" if policy == "abort" else "skipped"}'
                f'（策略 {policy}，触发点 {trigger}）')
    return True


def _root_causes(graph: DependencyGraph, state: Mapping[str, str],
                 blocked: list[str]) -> list[str]:
    """传递跳过中的根因：blocked 中前置无 failed 的点（失败源头）。"""
    roots: list[str] = []
    for dep in blocked:
        upstream = graph.transitive_deps(dep)
        if all(state.get(item) != POINT_FAILED for item in upstream):
            roots.append(dep)
    return roots


# ── Playwright JSON 契约解析 ────────────────────────────────────


def _iter_specs(payload: Mapping[str, Any]):
    """递归遍历 Playwright JSON 的嵌套 suites（specs 位于任意深度）。"""
    for node in payload.get('suites') or []:
        if type(node) is not dict:
            continue
        for spec in node.get('specs') or []:
            if type(spec) is dict:
                yield spec
        yield from _iter_specs(node)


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
    passed = failed = skipped = 0
    for spec in _iter_specs(payload):
        for test in spec.get('tests') or []:
            status = test.get('status')
            # interrupted 与 unexpected/flaky 同属未通过（_failed_names
            # 已计入）：兜底路径下不得从计数消失
            if status in ('unexpected', 'flaky', 'interrupted'):
                failed += 1
            elif status == 'skipped':
                skipped += 1
            elif status == 'expected':
                passed += 1
    return {'passed': passed, 'failed': failed, 'skipped': skipped}


def _failed_names(payload: Mapping[str, Any]) -> list[str]:
    """失败用例清单（test 级 unexpected/flaky/interrupted）。"""
    out: list[str] = []
    for spec in _iter_specs(payload):
        name = spec.get('fullTitle') or spec.get('title') or '?'
        for test in spec.get('tests') or []:
            if test.get('status') in ('unexpected', 'flaky', 'interrupted'):
                out.append(f'{spec.get("file", "?")}:{name}')
    return out


def _test_duration(payload: Mapping[str, Any]) -> float:
    """单用例耗时 = results[].duration 之和（毫秒，含重试）。

    真实 payload 中 spec/test 级 ``duration`` 恒为 None，只有 result 级
    有值，早期版本读 test 级导致明细耗时恒 0.0。
    """
    total = 0.0
    for spec in _iter_specs(payload):
        for test in spec.get('tests') or []:
            for result in test.get('results') or []:
                if type(result) is dict:
                    total += float(result.get('duration') or 0)
    return total


def _stuck_point(payload: Mapping[str, Any]) -> str:
    """失败卡点：最后一个 failed/timedOut result 的 error（file:line + 摘要）。"""
    for spec in _iter_specs(payload):
        for test in spec.get('tests') or []:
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


def _skip_reason(payload: Mapping[str, Any]) -> str:
    """用例内动态跳过的原因（test.skip 的 message）。

    真实契约（Playwright 1.61 JSON）：动态 ``test.skip(cond, '原因')``
    的原因落在 **test 级 annotations**（``type: 'skip'``，原因在
    ``description``）；skipped result 的 ``error`` 为 ``None``。旧实现
    只从 ``results[].error`` 找裸 str，动态跳过原因恒空（真实事件：
    IDOR 点 spec 内 ``test.skip(true, 'dev1 账号缺失：...')`` 带原因，
    报告却显示「用例内跳过（设计内跳过）」）。error 提取保留为兜底，
    覆盖 ``--grep`` 预置跳过等以 error 形态落原因的场景。
    """
    for spec in _iter_specs(payload):
        for test in spec.get('tests') or []:
            if test.get('status') != 'skipped':
                continue
            for annotation in test.get('annotations') or []:
                if type(annotation) is dict and annotation.get('type') == 'skip':
                    description = annotation.get('description')
                    if type(description) is str and description:
                        return ' '.join(description.split())[:200]
            for result in test.get('results') or []:
                if type(result) is not dict:
                    continue
                error = result.get('error')
                if type(error) is str and error:
                    return ' '.join(error.split())[:200]
                if type(error) is dict:
                    message = error.get('message')
                    if type(message) is str and message:
                        return ' '.join(message.split())[:200]
    return ''


def _read_page_loads(path: Path) -> tuple[PageLoad, ...]:
    """读取页面加载采集 JSONL（spec 侧 pageTiming fixture 写入）。

    文件缺失/空/行损坏均不报错（采集是增强信息，不得拖垮验收）。
    """
    loads: list[PageLoad] = []
    if not path.is_file():
        return tuple(loads)
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except OSError:
        return tuple(loads)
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
        try:
            ms = int(entry.get('ms') or 0)
        except (TypeError, ValueError):
            ms = 0
        loads.append(PageLoad(url=str(entry.get('url') or ''),
                              wait_until=str(entry.get('wait_until') or 'load'),
                              ms=ms, at=str(entry.get('at') or '')))
    return tuple(loads)


def _collect_artifacts(output_dir: Path, cap: int = 20) -> tuple[str, ...]:
    """收集 Playwright 产物（trace/截图/视频/错误上下文），相对报告目录。"""
    if not output_dir.is_dir():
        return ()
    out: list[str] = []
    for path in sorted(output_dir.rglob('*')):
        if path.is_file():
            out.append(str(path.relative_to(output_dir.parent.parent)))
        if len(out) >= cap:
            break
    return tuple(out)


def _read_point_result(ctx: RunContext, point: PointSpec) -> dict[str, Any]:
    """读取浏览器点运行期产出 JSONL（pointResult fixture 写入；仅通过用例
    有 produced 值——fixture 侧已按状态过滤）。"""
    path = ctx.report_dir / f'point-result-{point.id}.jsonl'
    if not path.is_file():
        return {}
    produced: dict[str, Any] = {}
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except OSError:
        return {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if type(entry) is not dict or entry.get('status') != 'passed':
            continue
        for key, value in (entry.get('produced') or {}).items():
            produced[str(key)] = value
    return produced
