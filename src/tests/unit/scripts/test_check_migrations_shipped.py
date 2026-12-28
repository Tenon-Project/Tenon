"""check_migrations_shipped.py 脚本单元测试

覆盖迁移入库检查的正向路径（迁移已入库）与反向路径（未入库、被忽略、
缺少包初始化、已入库文件缺失、子模块未检出、git 执行失败、非 git 目录），
并验证 CLI 退出码语义与多文件批量检查。
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from django.test import TestCase

from scripts.check_migrations_shipped import check_migrations, discover_migration_files, main


def _git(root: Path, *args: str) -> None:
    """在临时仓库中执行 git 命令，失败即断言错误。"""
    result = subprocess.run(
        ["git", *args],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} 失败: {result.stderr}")


def _init_repo(root: Path) -> None:
    """初始化带提交身份的临时 git 仓库。"""
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "ci@example.com")
    _git(root, "config", "user.name", "CI")
    _git(root, "config", "commit.gpgsign", "false")


def _write_migration(root: Path, relative: str, body: str = "") -> Path:
    """写入迁移文件与包初始化文件，返回迁移文件路径。"""
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    (target.parent / "__init__.py").write_text("", encoding="utf-8")
    target.write_text(body or "class Migration:\n    pass\n", encoding="utf-8")
    return target


def _commit_all(root: Path, message: str) -> None:
    """提交仓库中的全部变更。"""
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", message)


def _init_submodule_origin(root: Path, ignore_rules: str = "") -> Path:
    """创建供真实子模块引用的源仓库，返回其路径。"""
    origin = root / "sub-origin"
    origin.mkdir(parents=True)
    _init_repo(origin)
    if ignore_rules:
        (origin / ".gitignore").write_text(ignore_rules, encoding="utf-8")
    _git(origin, "add", "-A")
    _git(origin, "commit", "-q", "--allow-empty", "-m", "origin")
    return origin


def _add_submodule(root: Path, origin: Path, relative: str) -> Path:
    """将源仓库作为真实子模块加入仓库并提交，返回子模块工作区路径。"""
    _git(root, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(origin), relative)
    _git(root, "commit", "-q", "-m", "add submodule")
    # git clone/submodule add does not inherit the origin's local identity.
    # Keep test-only commit identity local to the disposable submodule.
    submodule = root / relative
    _git(submodule, "config", "user.email", "ci@example.com")
    _git(submodule, "config", "user.name", "CI")
    _git(submodule, "config", "commit.gpgsign", "false")
    return submodule


def _check_ignore(root: Path, relative: str) -> subprocess.CompletedProcess[str]:
    """在指定仓库中对单个路径执行 git check-ignore（默认模式）。"""
    return subprocess.run(
        ["git", "check-ignore", "-z", "--stdin"],
        cwd=root,
        input=f"{relative}\0",
        capture_output=True,
        text=True,
        check=False,
    )


class MigrationShipCheckTest(TestCase):
    """迁移入库检查的单元测试。"""

    def test_tracked_migrations_pass(self):
        """迁移文件与包初始化均入库时检查通过"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "add migrations")

            check = check_migrations(root)

            self.assertEqual(check.status, "ok", check.findings)
            self.assertEqual(check.findings, [])
            self.assertEqual(check.metadata["migration_count"], 1)
            self.assertEqual(check.metadata["tracked_count"], 1)
            self.assertEqual(check.metadata["missing_count"], 0)

    def test_untracked_migration_fails(self):
        """存在未入库迁移文件时检查失败并指名路径"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            tracked = _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _git(root, "add", tracked.parent / "__init__.py")
            _write_migration(root, "src/apps/alpha/migrations/0002_more.py")
            _git(root, "add", "src/apps/alpha/migrations/0001_initial.py")
            _git(root, "commit", "-q", "-m", "partial")

            check = check_migrations(root)

            self.assertEqual(check.status, "fail")
            self.assertIn(
                "migration file not tracked by git: src/apps/alpha/migrations/0002_more.py",
                check.findings,
            )
            self.assertEqual(check.metadata["tracked_count"], 1)
            self.assertEqual(check.metadata["migration_count"], 2)

    def test_ignored_migration_rule_fails(self):
        """`.gitignore` 忽略迁移目录时检查失败"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            (root / ".gitignore").write_text("**/migrations/0*\n", encoding="utf-8")
            _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _git(root, "add", ".gitignore")
            _git(root, "add", "-f", "src/apps/alpha/migrations/0001_initial.py")
            _git(root, "add", "-f", "src/apps/alpha/migrations/__init__.py")
            _git(root, "commit", "-q", "-m", "ignored")

            check = check_migrations(root)

            self.assertEqual(check.status, "fail")
            self.assertIn(
                "migration file ignored by .gitignore: src/apps/alpha/migrations/0001_initial.py",
                check.findings,
            )
            self.assertEqual(check.metadata["ignored_count"], 1)

    def test_ignored_batch_reports_tracked_and_untracked(self):
        """批量检查同时报出被忽略的已跟踪与未跟踪迁移文件"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            (root / ".gitignore").write_text("**/migrations/0*\n", encoding="utf-8")
            tracked = [
                "src/apps/alpha/migrations/0001_initial.py",
                "src/apps/beta/migrations/0002_more.py",
            ]
            untracked = [
                "src/apps/alpha/migrations/0003_added.py",
                "src/apps/gamma/migrations/0004_more.py",
            ]
            for relative in tracked + untracked:
                _write_migration(root, relative)
            _git(root, "add", ".gitignore")
            for relative in tracked:
                _git(root, "add", "-f", f"{Path(relative).parent.as_posix()}/__init__.py")
                _git(root, "add", "-f", relative)
            _git(root, "commit", "-q", "-m", "tracked migrations")

            check = check_migrations(root)

            ignored = [finding for finding in check.findings if finding.startswith("migration file ignored")]
            self.assertEqual(check.status, "fail")
            self.assertEqual(
                ignored,
                [f"migration file ignored by .gitignore: {relative}" for relative in sorted(tracked + untracked)],
            )
            self.assertEqual(check.metadata["ignored_count"], 4)

            without_index = _check_ignore(root, tracked[0])
            self.assertEqual(without_index.returncode, 1, without_index.stdout)

    def test_unmatched_ignore_rule_reports_nothing(self):
        """忽略规则未命中迁移文件时不误报"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            (root / ".gitignore").write_text("*.log\n", encoding="utf-8")
            for index in range(1, 4):
                _write_migration(root, f"src/apps/alpha/migrations/000{index}_step.py")
            _commit_all(root, "migrations")

            check = check_migrations(root)

            self.assertEqual(check.status, "ok", check.findings)
            self.assertEqual(check.metadata["ignored_count"], 0)

    def test_submodule_migrations_checked_in_their_own_repository(self):
        """子模块内的迁移按子模块仓库规则检查"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _commit_all(root, "host")
            origin = _init_submodule_origin(root, "backend/plugin_migrations/0*\n")
            submodule = _add_submodule(root, origin, "src/plugins/gamma")
            relative = "src/plugins/gamma/backend/plugin_migrations/0001_auto_20260101_000000.py"
            _write_migration(submodule, "backend/plugin_migrations/0001_auto_20260101_000000.py")
            _git(submodule, "add", "backend/plugin_migrations/__init__.py")
            _git(submodule, "commit", "-q", "-m", "package")

            parent_result = _check_ignore(root, relative)

            check = check_migrations(root)

            self.assertEqual(parent_result.returncode, 128)
            self.assertIn("is in submodule", parent_result.stderr)
            self.assertIn(f"migration file ignored by .gitignore: {relative}", check.findings)

    def test_tracked_submodule_migrations_pass(self):
        """子模块迁移已入库且未被忽略时检查通过"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _commit_all(root, "host")
            origin = _init_submodule_origin(root)
            submodule = _add_submodule(root, origin, "src/plugins/gamma")
            _write_migration(submodule, "backend/plugin_migrations/0001_auto_20260101_000000.py")
            _commit_all(submodule, "plugin migration")

            check = check_migrations(root)

            self.assertEqual(check.status, "ok", check.findings)
            self.assertEqual(check.metadata["migration_count"], 2)
            self.assertEqual(check.metadata["tracked_count"], 2)
            self.assertEqual(check.metadata["unchecked_submodules"], [])

    def test_unchecked_submodule_fails_when_required(self):
        """要求校验子模块时，未检出子模块会导致检查失败"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _commit_all(root, "host")
            origin = _init_submodule_origin(root)
            submodule = _add_submodule(root, origin, "src/plugins/gamma")
            shutil.rmtree(submodule)

            check = check_migrations(root, require_submodules=True)

            self.assertEqual(check.status, "fail")
            self.assertIn("submodule not checked out, migrations unverified: src/plugins/gamma", check.findings)
            self.assertEqual(check.metadata["unchecked_submodule_count"], 1)

    def test_unchecked_submodule_reported_without_blocking(self):
        """未检出子模块默认不阻断，但必须列出跳过项而非静默忽略"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _commit_all(root, "host")
            origin = _init_submodule_origin(root)
            submodule = _add_submodule(root, origin, "src/plugins/gamma")
            shutil.rmtree(submodule)

            check = check_migrations(root)

            self.assertEqual(check.status, "ok", check.findings)
            self.assertEqual(check.metadata["unchecked_submodules"], ["src/plugins/gamma"])
            self.assertEqual(main(["--repository-root", str(root), "--report-only"]), 0)

    def test_git_failure_is_reported_not_treated_as_ignored(self):
        """git check-ignore 执行失败时报告错误，不当作零命中"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _commit_all(root, "host")
            broken = root / "src/plugins/gamma"
            _write_migration(broken, "backend/plugin_migrations/0001_auto_20260101_000000.py")
            (broken / ".git").write_text("gitdir: /nonexistent/objects\n", encoding="utf-8")

            check = check_migrations(root)

            errors = [finding for finding in check.findings if finding.startswith("git check-ignore failed in")]
            self.assertEqual(check.status, "fail")
            self.assertEqual(len(errors), 1, check.findings)
            self.assertEqual(check.metadata["ignored_count"], 0)

    def test_missing_package_init_fails(self):
        """迁移包缺少已入库的 __init__.py 时检查失败"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            target = root / "src/apps/alpha/migrations/0001_initial.py"
            target.parent.mkdir(parents=True)
            target.write_text("class Migration:\n    pass\n", encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "no init")

            check = check_migrations(root)

            self.assertEqual(check.status, "fail")
            self.assertIn(
                "migration package missing tracked __init__.py: src/apps/alpha/migrations/__init__.py",
                check.findings,
            )

    def test_tracked_migration_missing_on_disk_fails(self):
        """已入库迁移文件在工作区缺失时检查失败"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            target = _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "add")
            target.unlink()

            check = check_migrations(root)

            self.assertEqual(check.status, "fail")
            self.assertIn(
                "tracked migration file missing on disk: src/apps/alpha/migrations/0001_initial.py",
                check.findings,
            )
            self.assertEqual(check.metadata["missing_count"], 1)

    def test_non_git_directory_fails(self):
        """非 git 目录无法确认入库状态时检查失败"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")

            check = check_migrations(root)

            self.assertEqual(check.status, "fail")
            self.assertIn("git 索引不可用：无法确认迁移文件是否入库", check.findings)

    def test_discover_skips_non_migration_packages(self):
        """只收集 migrations 目录下以 0 开头的迁移文件"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _write_migration(root, "src/apps/alpha/migrations/helpers.py", "VALUE = 1\n")
            _write_migration(root, "src/apps/alpha/services/0001_modules.py")
            (root / "src/apps/alpha/migrations/__pycache__").mkdir(parents=True)
            (root / "src/apps/alpha/migrations/__pycache__/0009_x.py").write_text("", encoding="utf-8")

            discovered = [path.name for path in discover_migration_files(root)]

            self.assertEqual(discovered, ["0001_initial.py"])

    def test_cli_exit_codes(self):
        """通过时退出码为 0，失败时退出码为 1，report-only 恒为 0"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            _init_repo(root)
            _write_migration(root, "src/apps/alpha/migrations/0001_initial.py")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "add")

            self.assertEqual(main(["--repository-root", str(root), "--json"]), 0)

            _write_migration(root, "src/apps/alpha/migrations/0002_more.py")
            self.assertEqual(main(["--repository-root", str(root), "--json"]), 1)
            self.assertEqual(main(["--repository-root", str(root), "--json", "--report-only"]), 0)

    def test_current_repository_ships_migrations(self):
        """当前仓库的迁移文件已全部入库且未被忽略"""
        result = subprocess.run(
            [sys.executable, "scripts/check_migrations_shipped.py", "--json"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn('"status": "ok"', result.stdout)
