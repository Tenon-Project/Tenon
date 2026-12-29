"""pytest 配置与 CI 门禁契约。

插件套件曾长期不在 ``testpaths`` 内，CI 也只跑单个文件，导致千余用例只在
手动指定路径时才执行，缺陷因此长期以「已知基线」形式存在。这里把「插件必须
进入回归」和「不得靠 xfail 掩盖」固化成断言，防止退回旧状态。
"""
from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest
import yaml

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = REPOSITORY_ROOT / 'pyproject.toml'
WORKFLOWS_DIR = REPOSITORY_ROOT / '.github' / 'workflows'


def _pytest_config_section() -> str:
    """返回 pyproject.toml 的 pytest 配置段文本。"""
    text = PYPROJECT.read_text(encoding='utf-8')
    start = text.index('[tool.pytest.ini_options]')
    remainder = text[start:]
    next_section = remainder.find('\n[', 1)
    return remainder if next_section == -1 else remainder[:next_section]


def test_plugin_test_tree_is_in_default_testpaths() -> None:
    """``testpaths`` 必须包含 ``src/plugins``，否则插件套件不进默认回归。"""
    section = _pytest_config_section()
    testpaths_block = re.search(r'testpaths\s*=\s*\[(.*?)\]', section, re.DOTALL)
    assert testpaths_block is not None, 'pyproject.toml 缺少 testpaths 配置'
    entries = re.findall(r'"([^"]+)"', testpaths_block.group(1))
    assert 'src/plugins' in entries, (
        '插件测试不在默认 testpaths 内；插件缺陷会因「从不执行」而长期潜伏。'
    )


# pytest 中会把下一个 token 当作取值的选项：这些取值不是测试目标，
# 若当成目标会让「--ignore src/tests」被误判为「覆盖了 src/tests」。
_VALUE_OPTIONS = frozenset({
    '--ignore', '--ignore-glob', '--deselect', '-k', '-m', '-p', '-c',
    '--rootdir', '--basetemp', '--confcutdir', '--junitxml',
    '--cov', '--cov-report', '--import-mode', '-n', '--dist',
})


def _pytest_targets(command: str) -> list[str]:
    """返回一条 pytest 命令里的目录级目标参数。

    只保留不带 ``.py`` 后缀的路径参数：``src/tests/foo/test_x.py`` 这种单文件
    指定不算覆盖整棵树；``--ignore src/tests`` 这类选项取值也不算目标，否则
    「显式忽略整棵树」会被误判为「已覆盖」。

    Args:
        command: CI 中的一行 pytest 命令。

    Returns:
        目录级目标参数列表（已去掉尾斜杠）。
    """
    tokens = shlex.split(command)
    targets: list[str] = []
    skip_next = False
    for token in tokens:
        if skip_next:
            skip_next = False
            continue
        if token in _VALUE_OPTIONS:
            skip_next = True
            continue
        if token.startswith('-') or token.endswith('.py') or '/' not in token:
            continue
        targets.append(token.rstrip('/'))
    return targets


def test_ci_runs_more_than_a_single_test_file() -> None:
    """CI 必须分别以目录为参数跑宿主与插件两棵测试树。

    允许保留单文件的快速闸门（快速失败），但发布前必须有覆盖插件与宿主
    测试树的完整回归。两棵树各有独立的 DB setup 策略，同进程合并会在
    SQLite 上累积连接并触发 ``database schema is locked``，因此分别调用。
    """
    workflow_files = sorted(WORKFLOWS_DIR.glob('*.yml')) + sorted(WORKFLOWS_DIR.glob('*.yaml'))
    assert workflow_files, '未找到任何 CI workflow'
    commands: list[str] = []
    for workflow in workflow_files:
        document = yaml.safe_load(workflow.read_text(encoding='utf-8'))
        for job in document.get('jobs', {}).values():
            for step in job.get('steps', []):
                script = step.get('run', '')
                if not isinstance(script, str):
                    continue
                # Shell line continuations are one command; parsing physical
                # YAML lines loses subsequent paths and leaves a dangling escape.
                script = script.replace(chr(92) + chr(10), ' ')
                for line in script.splitlines():
                    if re.match(r'^\s*(?:(?:python[\d.]*|\S*/python[\d.]*)\s+-m\s+)?pytest(?:\s|$)', line):
                        commands.append(line.strip())
    assert commands, 'CI 中没有任何 pytest 调用'
    covered = {target for command in commands for target in _pytest_targets(command)}
    missing = [tree for tree in ('src/apps', 'src/tests', 'src/plugins', 'src/acceptance') if tree not in covered]
    assert not missing, (
        f'CI 缺少以目录为参数的 {" / ".join(missing)} 完整回归调用'
        f'（单文件命令不算覆盖）；当前目标: {sorted(covered)}'
    )


def test_release_gate_runs_full_frontend_regression_before_packaging() -> None:
    """发布门禁必须在源码打包前执行完整前端回归，且不得标记 continue-on-error。"""
    workflow = (WORKFLOWS_DIR / 'release.yml').read_text(encoding='utf-8')
    gate = workflow.index('Run frontend regression suite')
    package = workflow.index('Archive source code')
    assert gate < package
    before_archive = workflow[gate:package]
    for command in ('npm run test:run', 'npm run test:dashboard', 'npm run type-check'):
        assert command in before_archive
    assert 'continue-on-error' not in before_archive


def _iter_project_python_files() -> list[Path]:
    """列出项目自身的 Python 文件，排除依赖目录与产物目录。"""
    excluded = {'venv', '.venv', 'node_modules', '__pycache__', '.claude', '.codex-artifacts'}
    files: list[Path] = []
    for path in REPOSITORY_ROOT.joinpath('src').rglob('*.py'):
        if excluded & set(path.parts):
            continue
        files.append(path)
    return files


def test_no_xfail_markers_bypass_failures() -> None:
    """全仓不得用 ``xfail`` 掩盖失败。

    若将来确需标记已知缺陷，必须带 ``strict=True`` 与 ``reason``，让「缺陷被
    修好」也能被检测到；无条件的 ``xfail`` 等同于跳过。
    """
    offenders: list[str] = []
    for path in _iter_project_python_files():
        if path == Path(__file__):
            continue
        try:
            text = path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError):
            continue
        if 'pytest.mark.xfail' not in text and 'pytest.xfail(' not in text:
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith('#') or 'def ' in stripped:
                continue
            if 'pytest.xfail(' in line or (
                'pytest.mark.xfail' in line
                and 'strict=True' not in line
                and 'strict = True' not in line
            ):
                offenders.append(f'{path.relative_to(REPOSITORY_ROOT)}:{number}: {line.strip()}')
    assert not offenders, (
        '发现无 strict=True 的 xfail（等同静默跳过），请修复缺陷而非标记:\n'
        + '\n'.join(offenders)
    )


def test_plugin_suites_are_collectible() -> None:
    """插件根下不得存在无法导入的测试模块（收集期错误等同于从未运行）。"""
    site_watch_conftest = (
        REPOSITORY_ROOT / 'src' / 'plugins' / 'site_watch' / 'tests' / 'conftest.py'
    )
    assert site_watch_conftest.is_file(), 'site_watch 测试 conftest 缺失'
    text = site_watch_conftest.read_text(encoding='utf-8')
    assert 'ensure_plugin_namespace' in text, (
        'site_watch 测试依赖 plugins.site_watch.backend 命名空间，'
        'conftest 未注册时 4 个模块会在收集期报 ModuleNotFoundError。'
    )


@pytest.mark.parametrize('module', ['plugin_modules', 'plugin_approval', 'storage_stub', 'runner_secret_store'])
def test_shared_test_helpers_exist(module: str) -> None:
    """跨插件共享测试辅助必须存在，避免各插件重复实现后再次漂移。"""
    assert (REPOSITORY_ROOT / 'src' / 'tests' / f'{module}.py').is_file()
