#!/usr/bin/env python3
"""校验数据库迁移文件已随源码入库，避免发布包缺少迁移导致容器启动失败。

检查项：迁移文件已入库、未被 `.gitignore` 忽略（含已跟踪文件）、迁移包带有
已入库的 `__init__.py`、已入库的迁移文件仍在磁盘、子模块已检出。忽略规则按
所属仓库分别执行 `git check-ignore`，因此子模块内的插件迁移同样受检。
本脚本不依赖数据库，也不生成迁移。
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MIGRATION_DIR_NAMES = ("migrations", "plugin_migrations")
SCAN_ROOTS = ("src/apps", "src/plugins")
EXCLUDED_DIR_NAMES = frozenset({"__pycache__", "node_modules", ".venv", "dist", "build", ".git"})
MIGRATION_FILE_PREFIX = "0"
SUBMODULE_MODE = "160000"
GIT_EXIT_OK = 0
GIT_EXIT_NO_MATCH = 1
SUBMODULE_SCAN_PREFIXES = tuple(f"{scan_root}/" for scan_root in SCAN_ROOTS)


@dataclass(frozen=True)
class MigrationShipCheck:
    """迁移入库检查结果。"""

    name: str
    status: str
    findings: list[str] = field(default_factory=list)
    metadata: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class IgnoreScan:
    """迁移文件忽略规则扫描结果。"""

    ignored: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _run_git(root: Path, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    """在指定仓库根目录执行 git 命令。

    Args:
        root: git 仓库根目录。
        args: 传给 git 的参数序列。
        stdin: 需要写入标准输入的内容，None 表示不写入。

    Returns:
        命令执行结果（含返回码、标准输出与标准错误）。
    """
    return subprocess.run(
        ["git", *args],
        cwd=root,
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )


def _tracked_files(root: Path) -> set[str]:
    """返回 git 索引中的全部文件路径（含已填充子模块，相对仓库根目录）。

    Args:
        root: git 仓库根目录。

    Returns:
        以 POSIX 分隔符表示的相对路径集合；非 git 仓库返回空集合。
    """
    result = _run_git(root, "ls-files", "-z", "--recurse-submodules")
    if result.returncode != 0:
        return set()
    return {item for item in result.stdout.split("\0") if item}


def discover_migration_files(root: Path) -> list[Path]:
    """发现宿主与内置插件源码中所有迁移文件。

    Args:
        root: 仓库根目录。

    Returns:
        迁移文件路径列表（按路径排序）。`migrations` 与 `plugin_migrations`
        目录下以 `0` 开头的 `.py` 文件都计入。
    """
    discovered: list[Path] = []
    for scan_root in SCAN_ROOTS:
        base = root / scan_root
        if not base.is_dir():
            continue
        for path in base.rglob("*.py"):
            if not path.name.startswith(MIGRATION_FILE_PREFIX):
                continue
            if path.parent.name not in MIGRATION_DIR_NAMES:
                continue
            if EXCLUDED_DIR_NAMES.intersection(path.parts):
                continue
            discovered.append(path)
    return sorted(discovered)


def _is_migration_path(relative: str) -> bool:
    """判断 git 路径是否属于迁移文件。

    Args:
        relative: 相对仓库根目录的 POSIX 路径。

    Returns:
        路径位于 `migrations` 或 `plugin_migrations` 目录下且以 `0` 开头的
        `.py` 文件时返回 True。
    """
    parts = relative.split("/")
    if len(parts) < 3 or not relative.endswith(".py"):
        return False
    if parts[-2] not in MIGRATION_DIR_NAMES:
        return False
    return parts[-1].startswith(MIGRATION_FILE_PREFIX)


def _relative(root: Path, path: Path) -> str:
    """把绝对路径转换为相对仓库根目录的 POSIX 路径。

    Args:
        root: 仓库根目录路径。
        path: 待转换的绝对路径。

    Returns:
        相对 ``root`` 的 POSIX 路径；不在 ``root`` 下时返回 ``path.as_posix()``。
    """
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _repository_root(root: Path, path: Path) -> Path:
    """返回迁移文件所属 git 仓库的根目录。

    Args:
        root: 被检查的仓库根目录。
        path: 迁移文件的绝对路径。

    Returns:
        最近的、包含 `.git` 的祖先目录；找不到时返回 `root`。
    """
    for candidate in path.parents:
        if (candidate / ".git").exists():
            return candidate
        if candidate == root:
            break
    return root


def _submodule_gitlinks(root: Path) -> list[str]:
    """返回扫描范围内的子模块路径。

    Args:
        root: git 仓库根目录。

    Returns:
        相对仓库根目录的子模块路径列表；git 不可用时为空列表。
    """
    result = _run_git(root, "ls-files", "-s", "-z")
    if result.returncode != GIT_EXIT_OK:
        return []
    links: list[str] = []
    for record in result.stdout.split("\0"):
        if not record:
            continue
        head, _, relative = record.partition("\t")
        fields = head.split()
        if fields and fields[0] == SUBMODULE_MODE and relative.startswith(SUBMODULE_SCAN_PREFIXES):
            links.append(relative)
    return sorted(links)


def _unchecked_submodules(root: Path) -> list[str]:
    """返回未检出、因此无法验证迁移的子模块路径。

    Args:
        root: git 仓库根目录。

    Returns:
        缺少 `.git` 的子模块路径列表。
    """
    return [relative for relative in _submodule_gitlinks(root) if not (root / relative / ".git").exists()]


def _ignored_migrations(root: Path, migrations: list[Path]) -> IgnoreScan:
    """返回被 `.gitignore` 规则忽略的迁移文件。

    子模块内的路径必须在该子模块仓库中检查：父仓库对子模块工作区路径既不
    命中忽略规则也不报错，直接检查会静默漏掉插件迁移。

    Args:
        root: 被检查的仓库根目录。
        migrations: 迁移文件的绝对路径列表。

    Returns:
        命中忽略规则的路径（相对 `root`）与检查失败信息。
    """
    grouped: dict[Path, list[tuple[str, str]]] = {}
    for path in migrations:
        repository = _repository_root(root, path)
        entry = (path.relative_to(repository).as_posix(), _relative(root, path))
        grouped.setdefault(repository, []).append(entry)

    scan = IgnoreScan()
    for repository in sorted(grouped):
        entries = grouped[repository]
        stdin = "".join(f"{inner}\0" for inner, _ in entries)
        result = _run_git(repository, "check-ignore", "-z", "--stdin", "--no-index", stdin=stdin)
        if result.returncode == GIT_EXIT_NO_MATCH:
            continue
        if result.returncode != GIT_EXIT_OK:
            detail = result.stderr.strip() or result.stdout.strip() or "unknown error"
            scan.errors.append(f"git check-ignore failed in {repository.as_posix()}: {detail.splitlines()[0]}")
            continue
        matched = {item for item in result.stdout.split("\0") if item}
        scan.ignored.extend(outer for inner, outer in entries if inner in matched)
    scan.ignored.sort()
    return scan


def check_migrations(root: Path = ROOT, *, require_submodules: bool = False) -> MigrationShipCheck:
    """校验迁移文件全部已入库且未被忽略。

    Args:
        root: 仓库根目录，默认当前仓库。
        require_submodules: 子模块未检出时是否判定失败；发布校验需要，
            无法拉取子模块的环境（子模块地址仅在本机可用）保持非阻断但列出跳过项。

    Returns:
        检查结果；`status` 为 `ok` 或 `fail`。
    """
    migrations = discover_migration_files(root)
    relatives = [_relative(root, path) for path in migrations]
    tracked = _tracked_files(root)

    findings: list[str] = []
    if not tracked:
        findings.append("git 索引不可用：无法确认迁移文件是否入库")

    untracked = [relative for relative in relatives if relative not in tracked]
    findings.extend(f"migration file not tracked by git: {relative}" for relative in untracked)

    present = set(relatives)
    tracked_migrations = {path for path in tracked if _is_migration_path(path)}
    missing = sorted(tracked_migrations - present)
    findings.extend(f"tracked migration file missing on disk: {relative}" for relative in missing)

    unchecked = _unchecked_submodules(root)
    if require_submodules:
        findings.extend(f"submodule not checked out, migrations unverified: {relative}" for relative in unchecked)

    ignore_scan = _ignored_migrations(root, migrations)
    findings.extend(f"migration file ignored by .gitignore: {relative}" for relative in ignore_scan.ignored)
    findings.extend(ignore_scan.errors)

    package_dirs = sorted({path.parent for path in migrations})
    for package_dir in package_dirs:
        init_relative = _relative(root, package_dir / "__init__.py")
        if init_relative not in tracked:
            findings.append(f"migration package missing tracked __init__.py: {init_relative}")

    per_app: dict[str, int] = {}
    for relative in relatives:
        app = relative.split("/migrations/")[0].split("/plugin_migrations/")[0]
        per_app[app] = per_app.get(app, 0) + 1

    return MigrationShipCheck(
        name="migrations-shipped",
        status="ok" if not findings else "fail",
        findings=findings,
        metadata={
            "migration_count": len(relatives),
            "tracked_count": len(relatives) - len(untracked),
            "missing_count": len(missing),
            "ignored_count": len(ignore_scan.ignored),
            "unchecked_submodule_count": len(unchecked),
            "unchecked_submodules": unchecked,
            "package_count": len(package_dirs),
            "apps": dict(sorted(per_app.items())),
        },
    )


def main(argv: list[str] | None = None) -> int:
    """脚本入口。

    Args:
        argv: 命令行参数，None 表示读取 `sys.argv`。

    Returns:
        进程退出码：0 表示通过（或 `--report-only`），1 表示存在缺口，2 表示参数错误。
    """
    parser = argparse.ArgumentParser(description="校验数据库迁移文件已随源码入库")
    parser.add_argument("--repository-root", default=str(ROOT), help="仓库根目录")
    parser.add_argument("--report-only", action="store_true", help="仅输出报告，总是返回成功")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出报告")
    parser.add_argument("--require-submodules", action="store_true", help="子模块未检出时判定失败")
    args = parser.parse_args(argv)

    check = check_migrations(Path(args.repository_root).resolve(), require_submodules=args.require_submodules)
    report = {"status": check.status, "checks": [asdict(check)]}

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"[{check.status}] {check.name}")
        metadata = check.metadata
        print(
            "  迁移文件 {migration_count} 个 / 已入库 {tracked_count} 个 / 被忽略 {ignored_count} 个 / "
            "迁移包 {package_count} 个".format(**metadata)
        )
        for relative in metadata["unchecked_submodules"]:
            print(f"  ! 子模块未检出，其迁移未验证：{relative}")
        for finding in check.findings:
            print(f"  - {finding}")

    if args.report_only:
        return 0
    return 0 if check.status == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
