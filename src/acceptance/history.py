"""跨 run 验收历史：本地 JSONL 索引（不引入 DB）。

索引文件 ``<repo_root>/.acceptance/history/index.jsonl``（0600），每轮 run
结束追加一行::

    {"run_id": "20261215-101010", "run_name": "acc1215", "profile": "test-stack",
     "suite_id": "host", "started_at": "...", "finished_at": "...",
     "duration_sec": 612.4, "verdict": "passed",
     "summary": {"total": 17, "passed": 15, "failed": 0, "skipped": 2, "aborted": 0},
     "report_dir": "/abs/repo/.acceptance/runs/acc1215/20261215-101010",
     "git": {"branch": "main", "sha": "4387bbe2"},
     "points": {"auth_login": "passed", "s3_degrade": "passed", ...}}

索引与每轮运行证据同锚仓库根 ``.acceptance/``（.gitignore 忽略，不入库）：
工作层 ``work/`` 是清理/回收目标，而运行证据（截图/trace/日志/报告）不可
再生、跨轮历史必须比单轮工作目录活得久，故两者都落在记录层。

用途：回归对比（``acceptance history diff A B`` 逐点状态迁移）、趋势
审阅（``history list``）。坏行安全跳过（索引是辅助信息，不得拖垮
``report`` 命令）。
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping

from src.acceptance.evidence import (
    _duration_sec, compute_summary, compute_verdict, PointResult,
)


def index_path(repo_root: Path) -> Path:
    """历史索引固定锚定仓库根（不随运行目录清理而丢失）。"""
    return Path(repo_root) / '.acceptance' / 'history' / 'index.jsonl'


def _git_context(repo_root: Path) -> dict[str, str]:
    """best-effort 取 git 分支/短 SHA（非 git 目录或执行失败返回空）。"""
    try:
        branch = subprocess.run(
            ['git', 'rev-parse', '--abbrev-ref', 'HEAD'], cwd=str(repo_root),
            capture_output=True, text=True, timeout=10, check=False).stdout.strip()
        sha = subprocess.run(
            ['git', 'rev-parse', '--short', 'HEAD'], cwd=str(repo_root),
            capture_output=True, text=True, timeout=10, check=False).stdout.strip()
        return {'branch': branch, 'sha': sha}
    except (OSError, subprocess.SubprocessError):
        return {}


def append_entry(repo_root: Path, run_id: str,
                 points: list[PointResult], report_dir: Path,
                 suite_id: str, run_name: str, profile: str,
                 started_at: str) -> Path:
    """run 结束追加历史索引行（0600；写失败不阻断——报告本体已落盘）。"""
    path = index_path(repo_root)
    summary = compute_summary(points)
    finished_raw = time.strftime('%Y-%m-%d %H:%M:%S%z')
    entry: dict[str, Any] = {
        'run_id': run_id,
        'run_name': run_name,
        'profile': profile,
        'suite_id': suite_id,
        'started_at': started_at,
        'finished_at': finished_raw,
        'duration_sec': _duration_sec(started_at, finished_raw),
        'verdict': compute_verdict(summary),
        'summary': summary,
        'report_dir': str(report_dir),
        'git': _git_context(repo_root),
        'points': {p.point_id: p.status for p in points},
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, 'a', encoding='utf-8') as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + '\n')
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        return path
    return path


def load_entries(repo_root: Path) -> list[dict[str, Any]]:
    """读取历史索引（坏行跳过；文件缺失返回空）。"""
    path = index_path(repo_root)
    if not path.is_file():
        return []
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except OSError:
        return []
    entries: list[dict[str, Any]] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if type(entry) is dict and entry.get('run_id'):
            entries.append(entry)
    return entries


def list_runs(entries: list[dict[str, Any]], limit: int = 20,
              suite: str | None = None) -> list[dict[str, Any]]:
    """最近 N 轮（倒序）；可选按套件过滤。"""
    picked = [e for e in entries if suite is None or e.get('suite_id') == suite]
    return list(reversed(picked))[:max(1, limit)]


def diff_runs(entries: list[dict[str, Any]], run_a: str,
              run_b: str) -> tuple[dict[str, Any], dict[str, Any],
                                   list[dict[str, str]]]:
    """对比两轮 run 的逐点状态迁移。

    Returns:
        (较早轮, 较新一轮, 迁移清单)；迁移项
        ``{'point', 'from', 'to'}``（状态不同 / 单侧缺失记 ``-``）。

    Raises:
        KeyError: run_id 不存在。
    """
    by_id = {str(e.get('run_id')): e for e in entries}
    if run_a not in by_id or run_b not in by_id:
        missing = [item for item in (run_a, run_b) if item not in by_id]
        raise KeyError(f'历史索引未找到 run：{", ".join(missing)}')
    a, b = by_id[run_a], by_id[run_b]
    if str(a.get('started_at') or '') > str(b.get('started_at') or ''):
        a, b = b, a
    points_a: Mapping[str, str] = a.get('points') or {}
    points_b: Mapping[str, str] = b.get('points') or {}
    changes: list[dict[str, str]] = []
    for name in sorted(set(points_a) | set(points_b)):
        status_a = str(points_a.get(name) or '-')
        status_b = str(points_b.get(name) or '-')
        if status_a != status_b:
            changes.append({'point': name, 'from': status_a, 'to': status_b})
    return a, b, changes
