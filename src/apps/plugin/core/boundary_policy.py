"""插件与宿主双向依赖边界审计。"""
from __future__ import annotations

import ast
import hashlib
import os
import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

_HOST_SOURCE_ROOTS = (
    'Tenon',
    'src/apps',
    'src/middleware',
    'src/plugin_sdk',
    'src/util',
    'apps',
    'middleware',
    'scripts',
    'util',
)
_BOUNDARY_FILE_SUFFIXES = frozenset({
    '.html', '.js', '.json', '.mjs', '.py', '.sh', '.toml', '.ts', '.tsx',
    '.vue', '.yaml', '.yml',
})
_BOUNDARY_SPECIAL_FILES = frozenset({'.env.example', 'pyproject.toml'})
_ROOT_PLUGIN_ORCHESTRATION_FILES = frozenset({
    'docker-compose.yml',
    'docker-compose.lite.yml',
    'docker-compose.test.yml',
    'docker-compose.loongarch.yml',
})
_BOUNDARY_SCAN_ROOTS = (
    'src/apps', 'src/middleware', 'src/plugin_sdk', 'src/util',
    'Tenon', 'apps', 'consumers', 'middleware', 'node_agent', 'plugins',
    'scripts', 'tests', 'util', 'utils',
    'web_develop/pre_view', 'web_develop/src', 'web_develop/tests',
)
# 注：内置插件根 src/plugins 有意不进入扫描面。内置插件按组作为 git 子模块
# 交付，组内插件之间存在大量合法的相互引用（跨家族 test_dependencies），
# 按家族词扫描会产生海量误报；插件实现目录本身即为其领域标识的合法持有点，
# 子模块各自的守护测试负责自身边界。下面的路径形态判定仍同时接受
# src/plugins 形态，供伴生仓库扫描与 git ls-files 解析使用。
_BOUNDARY_EXCLUDED_PARTS = frozenset({
    '.git', '.idea', '.venv', '__pycache__', 'dist', 'logs', 'media',
    'node_modules', 'output', 'reports', 'static', 'test-results', 'venv',
})
_FORBIDDEN_PLUGIN_RUNTIME_IMPORTS = (
    'from django.db',
    'import django.db',
    'from django.core.cache',
    'import redis',
    'from redis',
)


@dataclass(frozen=True)
class HostPluginBoundaryViolation:
    """宿主生产代码出现具体插件领域标识时的审计发现。"""

    plugin_id: str
    path: str
    line: int
    token: str

    def to_dict(self) -> dict[str, object]:
        """转换为可供 CLI 与 CI 消费的稳定 JSON 结构。"""
        return {
            'plugin_id': self.plugin_id,
            'path': self.path,
            'line': self.line,
            'token': self.token,
        }


def _nested_plugin_dirs(plugins_root: Path) -> list[Path]:
    """嵌套感知的插件目录本地扫描（与 PluginLoader.discover_plugin_dirs 同语义）。

    边界审计以独立脚本运行在无 Django 环境下，无法导入加载器；此时使用该
    本地回退实现，保证平铺（``根/<plugin-id>/plugin.yaml``）与一层分组
    （``根/<group>/<plugin-id>/plugin.yaml``）两种布局的发现结果一致。
    """
    if not plugins_root.is_dir():
        return []
    dirs: list[Path] = []
    for entry in sorted(plugins_root.iterdir()):
        if not entry.is_dir() or '.' in entry.name:
            continue
        if (entry / 'plugin.yaml').is_file():
            dirs.append(entry)
            continue
        # 一层分组目录：组内再扫一层
        for sub_entry in sorted(entry.iterdir()):
            if (
                sub_entry.is_dir()
                and '.' not in sub_entry.name
                and (sub_entry / 'plugin.yaml').is_file()
            ):
                dirs.append(sub_entry)
    return dirs


def _discover_plugin_dirs(plugins_root: Path) -> list[Path]:
    """单个插件根下的嵌套感知发现：优先复用加载器，无 Django 环境时本地回退。"""
    try:
        from src.apps.plugin.core.loader import PluginLoader

        return [Path(path) for path in PluginLoader().discover_plugin_dirs(str(plugins_root))]
    except Exception:
        return _nested_plugin_dirs(plugins_root)


@lru_cache(maxsize=16)
def _discover_plugin_roots_dirs(repository_root: Path) -> tuple[tuple[str, Path], ...]:
    """在两个插件根（内置根 src/plugins + 外置根 plugins）下发现插件目录。

    返回 ``(plugin_id, 插件目录)`` 列表，内置根优先、同根内按目录名排序；
    plugin_id 取插件目录 basename。
    """
    root = repository_root.resolve()
    found: list[tuple[str, Path]] = []
    for plugins_root in (root / 'src' / 'plugins', root / 'plugins'):
        for plugin_dir in _discover_plugin_dirs(plugins_root):
            found.append((plugin_dir.name, plugin_dir))
    return tuple(found)


def _plugin_dirs_by_id(repository_root: Path) -> dict[str, Path]:
    """按 plugin_id 索引已发现的插件目录；同名时内置根优先。"""
    mapping: dict[str, Path] = {}
    for plugin_id, plugin_dir in _discover_plugin_roots_dirs(repository_root):
        mapping.setdefault(plugin_id, plugin_dir)
    return mapping


@lru_cache(maxsize=16)
def discover_plugin_ids(repository_root: Path) -> tuple[str, ...]:
    """发现两个插件根下需要被宿主隔离的领域插件标识（目录 basename）。"""
    return tuple(sorted({plugin_id for plugin_id, _ in _discover_plugin_roots_dirs(repository_root)}))


def _plugin_dir_index(parts: tuple[str, ...], known_ids: frozenset[str] | tuple[str, ...]) -> int:
    """解析插件根内相对路径中插件目录所在下标；非插件路径返回 -1。

    接受三种形态：外置根平铺 ``plugins/<plugin-id>/...``、内置根平铺
    ``src/plugins/<plugin-id>/...`` 与内置根分组嵌套
    ``src/plugins/<group>/<plugin-id>/...``。组目录与插件目录的区分依赖
    已发现的插件目录名集合。
    """
    if len(parts) >= 2 and parts[0] == 'plugins':
        return 1
    if len(parts) >= 3 and parts[0] == 'src' and parts[1] == 'plugins':
        if parts[2] in known_ids or len(parts) == 3:
            return 2
        if len(parts) >= 4:
            return 3
    return -1


def _plugin_tokens(plugin_id: str) -> tuple[str, ...]:
    """生成 Python 模块、任务前缀和文本引用中可能出现的插件标识形式。"""
    normalized = plugin_id.replace('-', '_')
    return (plugin_id, normalized, f'plugins.{normalized}')


def _is_family_plugin_path(relative_path: Path, family: str, known_ids: frozenset[str] | tuple[str, ...]) -> bool:
    """判断路径是否位于当前领域家族自己的插件目录（内置根或外置根）。"""
    index = _plugin_dir_index(relative_path.parts, known_ids)
    if index < 0:
        return False
    plugin_dir = relative_path.parts[index].lower().replace('_', '-')
    normalized_family = family.lower().replace('_', '-')
    return plugin_dir == normalized_family or plugin_dir.startswith(f'{normalized_family}-')


def _is_owner_plugin_path(relative_path: Path, plugin_id: str, known_ids: frozenset[str] | tuple[str, ...]) -> bool:
    """判断路径是否位于声明 boundary token 的插件目录（内置根或外置根）。"""
    index = _plugin_dir_index(relative_path.parts, known_ids)
    if index < 0:
        return False
    return relative_path.parts[index].lower().replace('_', '-') == plugin_id.lower().replace('_', '-')


def _is_boundary_candidate(relative_path: Path) -> bool:
    """判断文件是否属于必须执行领域隔离审计的代码、测试或配置。"""
    if any(part in _BOUNDARY_EXCLUDED_PARTS for part in relative_path.parts):
        return False
    name = relative_path.name
    return (
        name in _BOUNDARY_SPECIAL_FILES
        or name.startswith('Dockerfile')
        or relative_path.suffix.lower() in _BOUNDARY_FILE_SUFFIXES
    )


# A historical, host-owned persisted authorization transition was already applied
# to production. Its content is immutable and may reference its exact domain.
# Permit only the reviewed migration bytes in the host migration directory;
# never exempt arbitrary migration files, tests, or future changes.
_HISTORICAL_CONTRACT_MIGRATION_SHA256 = {
    '0037': '6bf48d36ecd9c787f9ef4be9e9f9e9173fabffb6d4dde2eb77625b7f3cc16239',
}
_HISTORICAL_MIGRATION_DEP_LINE_RE = re.compile(
    r"""^\s*\(\s*['"]plugin['"]\s*,\s*['"](0037_[A-Za-z0-9_]+)['"]\s*\)\s*,?\s*$"""
)


def _is_frozen_historical_contract_migration(root: Path, relative_path: Path) -> bool:
    """判断文件是否为已评审冻结的历史契约迁移（字节级 SHA-256 精确匹配）。"""
    if relative_path.parent != Path('src/apps/plugin/migrations') or relative_path.suffix != '.py':
        return False
    expected = _HISTORICAL_CONTRACT_MIGRATION_SHA256.get(relative_path.name.split('_', 1)[0])
    if expected is None:
        return False
    try:
        return hashlib.sha256((root / relative_path).read_bytes()).hexdigest() == expected
    except OSError:
        return False


def _is_frozen_historical_migration_dependency_line(
    root: Path,
    relative_path: Path,
    line: str,
) -> bool:
    """判断宿主迁移文件中的行是否仅为指向已校验冻结历史迁移的线性依赖边。"""
    if relative_path.parent != Path('src/apps/plugin/migrations') or relative_path.suffix != '.py':
        return False
    match = _HISTORICAL_MIGRATION_DEP_LINE_RE.fullmatch(line)
    if match is None:
        return False
    target_rel = Path('src/apps/plugin/migrations') / f"{match.group(1)}.py"
    return _is_frozen_historical_contract_migration(root, target_rel)


def _is_root_plugin_orchestration_file(relative_path: Path) -> bool:
    """根 Compose 只负责装配插件资产，不拥有插件实现。"""
    return len(relative_path.parts) == 1 and relative_path.name in _ROOT_PLUGIN_ORCHESTRATION_FILES


def _is_plugin_manifest_file(relative_path: Path) -> bool:
    """插件清单是领域声明面，允许记录自身与协作插件的标识。

    同时接受外置根平铺（``plugins/<id>/plugin.yaml``）、内置根平铺
    （``src/plugins/<id>/plugin.yaml``）与内置根分组嵌套
    （``src/plugins/<group>/<id>/plugin.yaml``）三种形态。
    """
    parts = relative_path.parts
    manifest_names = {'plugin.yaml', 'plugin.json'}
    if len(parts) == 3 and parts[0] == 'plugins' and parts[2] in manifest_names:
        return True
    if len(parts) == 4 and parts[0] == 'src' and parts[1] == 'plugins' and parts[3] in manifest_names:
        return True
    return (
        len(parts) == 5
        and parts[0] == 'src'
        and parts[1] == 'plugins'
        and parts[4] in manifest_names
    )


@lru_cache(maxsize=128)
def _manifest_test_dependencies(repository_root: Path, plugin_id: str) -> frozenset[str]:
    """读取插件声明的跨插件测试资产依赖，不影响运行时依赖图。

    插件目录按双根解析（内置根优先）；目录不存在时视为无声明。
    """
    plugin_dir = _plugin_dirs_by_id(repository_root).get(plugin_id)
    if plugin_dir is None:
        return frozenset()
    manifest_path = plugin_dir / 'plugin.yaml'
    if not manifest_path.is_file():
        return frozenset()
    try:
        manifest = yaml.safe_load(manifest_path.read_text(encoding='utf-8')) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return frozenset()
    if not isinstance(manifest, dict):
        return frozenset()
    dependencies = manifest.get('test_dependencies') or []
    if not isinstance(dependencies, list):
        return frozenset()
    return frozenset(
        str(item.get('id') or '').strip()
        for item in dependencies
        if isinstance(item, dict) and str(item.get('id') or '').strip()
    )


def _is_declared_plugin_test_reference(
    repository_root: Path,
    relative_path: Path,
    *,
    referenced_plugin_id: str = '',
    referenced_family: str = '',
) -> bool:
    """仅允许插件测试使用其清单声明的另一个插件的测试/部署资产。

    源插件目录同时支持外置根平铺、内置根平铺与内置根分组嵌套三种形态。
    """
    index = _plugin_dir_index(relative_path.parts, discover_plugin_ids(repository_root))
    if index < 0 or len(relative_path.parts) <= index + 1:
        return False
    source_plugin_id = relative_path.parts[index]
    if 'tests' not in relative_path.parts[index + 1:]:
        return False
    dependencies = _manifest_test_dependencies(repository_root, source_plugin_id)
    if referenced_plugin_id:
        return referenced_plugin_id in dependencies
    return bool(referenced_family) and any(
        dependency == referenced_family
        or dependency.startswith(f'{referenced_family}-')
        for dependency in dependencies
    )


def _iter_repository_boundary_files(repository_root: Path) -> tuple[Path, ...]:
    """枚举仓库中会进入运行、测试或安全配置面的文件。"""
    files: set[Path] = set()
    for root_name in _BOUNDARY_SCAN_ROOTS:
        source_root = repository_root / root_name
        if not source_root.is_dir():
            continue
        files.update(path for path in source_root.rglob('*') if path.is_file())
    for candidate in repository_root.iterdir():
        if not candidate.is_file():
            continue
        if (
            candidate.name in _BOUNDARY_SPECIAL_FILES
            or candidate.name.startswith('Dockerfile')
            or candidate.name.startswith('docker-compose')
            or candidate.name.startswith('config.')
        ):
            files.add(candidate)
    return tuple(sorted(files))


def _manifest_group_words(repository_root: Path) -> frozenset[str]:
    """读取宿主插件清单分组白名单（支持无 Django 环境 AST 回退）。"""
    try:
        from src.apps.plugin.core.loader import MANIFEST_GROUP_WHITELIST

        return frozenset(
            str(word).strip().lower()
            for word in MANIFEST_GROUP_WHITELIST
            if str(word).strip()
        )
    except Exception:
        pass

    for candidate in (
        repository_root / 'src' / 'apps' / 'plugin' / 'core' / 'loader.py',
        repository_root / 'apps' / 'plugin' / 'core' / 'loader.py',
        Path(__file__).resolve().with_name('loader.py'),
    ):
        if not candidate.is_file():
            continue
        try:
            tree = ast.parse(candidate.read_text(encoding='utf-8'), filename=str(candidate))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        for node in tree.body:
            if not isinstance(node, ast.Assign):
                continue
            if not any(
                isinstance(target, ast.Name) and target.id == 'MANIFEST_GROUP_WHITELIST'
                for target in node.targets
            ):
                continue
            value = node.value
            if (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Name)
                and value.func.id in {'frozenset', 'set'}
                and len(value.args) == 1
            ):
                value = value.args[0]
            try:
                raw_words = ast.literal_eval(value)
            except (ValueError, SyntaxError):
                continue
            if isinstance(raw_words, (set, frozenset, list, tuple)):
                return frozenset(
                    str(word).strip().lower()
                    for word in raw_words
                    if str(word).strip()
                )
    return frozenset()


def _host_menu_section_words(repository_root: Path) -> frozenset[str]:
    """读取宿主侧边栏与插件清单分组白名单，作为边界扫描中的宿主中性词汇。

    分组名（如某个与插件领域家族同形的词）由宿主菜单契约
    （apps/plugin/core/menu_policy.py）与清单分组白名单
    （apps/plugin/core/loader.py）定义并供插件声明引用，可能与同词根
    的插件领域家族词形重合；独立出现的分组词属于宿主自有契约而非插件反向
    依赖。
    """
    words: set[str] = set()
    try:
        from src.apps.plugin.core.menu_policy import MENU_SECTION_WHITELIST

        words.update(
            str(word).strip().lower()
            for word in MENU_SECTION_WHITELIST
            if str(word).strip()
        )
    except Exception:
        pass
    words.update(_manifest_group_words(repository_root))
    return frozenset(words)


def _line_matches_only_neutral_words(
    line: str,
    pattern: re.Pattern[str],
    neutral_words: frozenset[str],
) -> bool:
    """判断一行对家族词的全部命中是否都是宿主菜单分组的独立词汇。

    独立指前后都不与字母数字、下划线、连字符相连，且后面不跟 ``.`` ——
    ``demo-core``、``demo_scheduler``、``demo.scheduler`` 等真实插件引用
    依旧会被拦截，而 ``menu_section="<分组词>"``、
    ``navigation.sections.<分组词>`` 这类宿主分组契约不再误报。
    """
    if not neutral_words:
        return False
    matches = list(pattern.finditer(line))
    if not matches:
        return False
    for match in matches:
        word = match.group(0).lower()
        if word not in neutral_words:
            return False
        start, end = match.span()
        before = line[start - 1] if start > 0 else ''
        after = line[end] if end < len(line) else ''
        if before and (before.isalnum() or before in '_-'):
            return False
        # 粘连检查先于豁免：'<家族名>_runner' 这类粘连词哪怕紧跟引号
        # （SAFE_FLAG = '<家族名>_runner'）也是真实泄漏，不走分组契约豁免。
        if after and (after.isalnum() or after in '_-'):
            return False
        # 后跟点号是 ``<家族名>.scheduler`` / ``<家族名>.job`` 这类真实
        # 命名空间引用（如权限键 required_permission='<家族名>.xxx'），
        # 不属于分组契约豁免范围，必须拦截。
        if after == '.':
            return False
        # 宿主分组契约的形态是开引号取值
        # （menu_section="<分组词>"）、点号命名空间成员
        # （navigation.sections.<分组词>）或 i18n/导航映射的对象 key
        # （<分组词>: '标题'）。闭合引号不算取值上下文——路径片段
        # （如 '/var/lib/<家族名>'）里的同形词是真实的领域泄漏，不豁免。
        in_quoted_value = before in ('"', "'")
        in_dotted_namespace = before == '.'
        is_mapping_key = after == ':'
        if not (in_quoted_value or in_dotted_namespace or is_mapping_key):
            return False
    return True


def _compile_family_pattern(family: str) -> re.Pattern[str]:
    """构造标识符与词边界敏感的领域家族匹配正则。

    避免短家族词在英文复数或复合词（如 ``groups``、``backups``、``setup``、
    ``lookups``、``upsert``、``cups``、``startups``、``dedupSaved``）
    中产生子串误报；同时拦截 kebab/snake/命名空间引用（``demo-core``、
    ``demo_device``、``demo.alert``、``demo/``）及驼峰/全大写标识符
    （``DemoDevice``、``getDemoStatus``、``DEMOClient``、``DEMO_DEVICE``）。
    """
    lower_family = family.lower()
    upper_family = family.upper()
    title_family = re.sub(
        r'[A-Za-z]+',
        lambda match: match.group(0).capitalize(),
        lower_family,
    )
    tail_guard = r'(?![a-z0-9])' if family[-1].isdigit() else r'(?![a-z])'
    upper_tail_guard = (
        r'(?=$|[^A-Za-z0-9]|[A-Z][a-z])'
        if family[-1].isdigit()
        else r'(?=$|[^A-Za-z]|[A-Z][a-z])'
    )
    branches: list[str] = [
        rf'(?<![A-Za-z0-9]){re.escape(lower_family)}{tail_guard}',
    ]
    if title_family != lower_family:
        branches.append(rf'(?<![A-Z0-9]){re.escape(title_family)}{tail_guard}')
    if upper_family not in {lower_family, title_family}:
        branches.append(rf'(?<![A-Z0-9]){re.escape(upper_family)}{upper_tail_guard}')
    return re.compile('|'.join(branches))


def find_repository_family_violations(
    repository_root: Path,
    *,
    family: str,
    owner: str,
) -> tuple[HostPluginBoundaryViolation, ...]:
    """检查任意仓库中是否把领域家族实现放在所属插件目录之外。

    该检查覆盖生产代码、测试、前端源码和安全配置；文档、构建产物、虚拟
    环境及运行时目录不参与扫描。具体插件目录 ``plugins/<family>-*`` 是
    唯一允许出现该领域标识的位置；宿主菜单分组白名单中的独立分组词视为
    宿主中性契约，不构成反向依赖。
    """
    root = repository_root.resolve()
    if not root.is_dir():
        return ()
    normalized_family = str(family or '').strip()
    if not normalized_family:
        return ()
    pattern = _compile_family_pattern(normalized_family)
    neutral_words = _host_menu_section_words(root)
    known_ids = discover_plugin_ids(root)
    violations: list[HostPluginBoundaryViolation] = []
    for candidate in _iter_repository_boundary_files(root):
        relative_path = candidate.relative_to(root)
        if _is_family_plugin_path(relative_path, normalized_family, known_ids):
            continue
        if not _is_boundary_candidate(relative_path):
            continue
        if _is_plugin_manifest_file(relative_path):
            continue
        if _is_root_plugin_orchestration_file(relative_path):
            continue
        if _is_frozen_historical_contract_migration(root, relative_path):
            continue
        if _is_declared_plugin_test_reference(
            root,
            relative_path,
            referenced_plugin_id=(
                normalized_family
                if normalized_family in known_ids
                else ''
            ),
            referenced_family=(
                normalized_family
                if normalized_family not in known_ids
                else ''
            ),
        ):
            continue
        if pattern.search(candidate.name):
            violations.append(HostPluginBoundaryViolation(
                plugin_id=owner,
                path=str(relative_path),
                line=1,
                token=normalized_family,
            ))
            continue
        try:
            lines = candidate.read_text(encoding='utf-8').splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for line_number, line in enumerate(lines, start=1):
            if _is_frozen_historical_migration_dependency_line(root, relative_path, line):
                continue
            if pattern.search(line) and not _line_matches_only_neutral_words(
                line, pattern, neutral_words,
            ):
                violations.append(HostPluginBoundaryViolation(
                    plugin_id=owner,
                    path=str(relative_path),
                    line=line_number,
                    token=normalized_family,
                ))
    return tuple(violations)


def discover_plugin_test_placement_ids(repository_root: Path) -> tuple[str, ...]:
    """发现声明必须将领域测试放在插件目录的插件。"""
    plugin_ids: list[str] = []
    for plugin_id, plugin_dir in sorted(_plugin_dirs_by_id(repository_root).items()):
        manifest_path = plugin_dir / 'plugin.yaml'
        manifest = yaml.safe_load(manifest_path.read_text(encoding='utf-8')) or {}
        if (
            isinstance(manifest, dict)
            and manifest.get('test_placement') == 'plugin_only'
            and manifest.get('test_fixture') is not True
        ):
            plugin_ids.append(plugin_id)
    return tuple(plugin_ids)


def discover_test_fixture_plugin_ids(repository_root: Path) -> tuple[str, ...]:
    """发现只允许作为宿主测试夹具使用的声明式插件。"""
    plugin_ids: list[str] = []
    for plugin_id, plugin_dir in sorted(_plugin_dirs_by_id(repository_root).items()):
        manifest_path = plugin_dir / 'plugin.yaml'
        manifest = yaml.safe_load(manifest_path.read_text(encoding='utf-8')) or {}
        if isinstance(manifest, dict) and manifest.get('test_fixture') is True:
            plugin_ids.append(plugin_id)
    return tuple(plugin_ids)


def discover_plugin_boundary_families(
    repository_root: Path,
) -> tuple[tuple[str, str], ...]:
    """返回需要执行跨仓库隔离审计的领域家族及责任插件。"""
    families: dict[str, list[str]] = {}
    for plugin_id in discover_plugin_test_placement_ids(repository_root):
        family = plugin_id.split('-', 1)[0].strip()
        if family:
            families.setdefault(family, []).append(plugin_id)
    return tuple(
        (
            (
                plugin_ids[0]
                if len(plugin_ids) == 1
                and (
                    (
                        repository_root
                        / 'src'
                        / 'apps'
                        / 'plugin'
                        / 'ports'
                        / f"{family.replace('-', '_')}.py"
                    ).is_file()
                    or (
                        repository_root
                        / 'apps'
                        / 'plugin'
                        / 'ports'
                        / f"{family.replace('-', '_')}.py"
                    ).is_file()
                )
                else family
            ),
            f'{family}-*' if len(plugin_ids) > 1 else plugin_ids[0],
        )
        for family, plugin_ids in sorted(families.items())
    )


def _iter_plugin_manifest_dirs(repository_root: Path) -> list[Path]:
    """枚举两个插件根下所有可能携带清单（plugin.yaml / plugin.json）的插件目录。

    与纯 plugin.yaml 发现不同，这里还需覆盖仅携带 plugin.json 的节点式插件
    目录（伴生仓库审计依赖其 boundary_tokens 声明）；内置根支持一层分组嵌套。
    """
    root = repository_root.resolve()
    dirs: list[Path] = []
    for plugins_root in (root / 'src' / 'plugins', root / 'plugins'):
        if not plugins_root.is_dir():
            continue
        for entry in sorted(plugins_root.iterdir()):
            if not entry.is_dir():
                continue
            if (entry / 'plugin.yaml').is_file() or (entry / 'plugin.json').is_file():
                dirs.append(entry)
                continue
            # 一层分组目录：组内再扫一层
            for sub_entry in sorted(entry.iterdir()):
                if sub_entry.is_dir() and (
                    (sub_entry / 'plugin.yaml').is_file() or (sub_entry / 'plugin.json').is_file()
                ):
                    dirs.append(sub_entry)
    return dirs


def discover_manifest_boundary_tokens(
    repository_root: Path,
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """发现插件 manifest 显式声明的低层领域边界 token。"""
    declarations: list[tuple[str, tuple[str, ...]]] = []
    for plugin_dir in _iter_plugin_manifest_dirs(repository_root):
        manifest_path = next(
            (path for path in (plugin_dir / 'plugin.yaml', plugin_dir / 'plugin.json') if path.is_file()),
            None,
        )
        if manifest_path is None:
            continue
        try:
            manifest = yaml.safe_load(manifest_path.read_text(encoding='utf-8')) or {}
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            continue
        if not isinstance(manifest, dict):
            continue
        plugin_id = str(manifest.get('id') or plugin_dir.name).strip()
        raw_tokens = manifest.get('boundary_tokens') or []
        if not isinstance(raw_tokens, list):
            continue
        tokens = tuple(dict.fromkeys(
            str(token).strip()
            for token in raw_tokens
            if isinstance(token, str) and len(str(token).strip()) >= 3
        ))
        if plugin_id and tokens:
            declarations.append((plugin_id, tokens))
    return tuple(declarations)


def find_repository_token_violations(
    repository_root: Path,
    *,
    plugin_id: str,
    tokens: Iterable[str],
) -> tuple[HostPluginBoundaryViolation, ...]:
    """检查插件声明的低层领域 token 是否泄漏到所属目录之外。"""
    root = repository_root.resolve()
    patterns = tuple(
        (token, re.compile(re.escape(token), re.IGNORECASE))
        for token in tokens
        if str(token or '').strip()
    )
    known_ids = discover_plugin_ids(root)
    violations: list[HostPluginBoundaryViolation] = []
    for candidate in _iter_repository_boundary_files(root):
        relative_path = candidate.relative_to(root)
        if _is_owner_plugin_path(relative_path, plugin_id, known_ids) or not _is_boundary_candidate(relative_path):
            continue
        if _is_plugin_manifest_file(relative_path):
            continue
        if _is_root_plugin_orchestration_file(relative_path):
            continue
        if _is_frozen_historical_contract_migration(root, relative_path):
            continue
        if _is_declared_plugin_test_reference(
            root,
            relative_path,
            referenced_plugin_id=plugin_id,
        ):
            continue
        matched_name = next(
            ((token, pattern) for token, pattern in patterns if pattern.search(candidate.name)),
            None,
        )
        if matched_name is not None:
            violations.append(HostPluginBoundaryViolation(
                plugin_id=plugin_id,
                path=str(relative_path),
                line=1,
                token=matched_name[0],
            ))
            continue
        try:
            lines = candidate.read_text(encoding='utf-8').splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for line_number, line in enumerate(lines, start=1):
            matched_line = next(
                ((token, pattern) for token, pattern in patterns if pattern.search(line)),
                None,
            )
            if matched_line is not None:
                violations.append(HostPluginBoundaryViolation(
                    plugin_id=plugin_id,
                    path=str(relative_path),
                    line=line_number,
                    token=matched_line[0],
                ))
    return tuple(violations)


def find_companion_plugin_boundary_violations(
    repository_root: Path,
    *,
    companion_roots: Iterable[Path],
) -> tuple[HostPluginBoundaryViolation, ...]:
    """按主仓插件声明检查 Node 等伴生仓库的领域实现泄漏。"""
    violations: list[HostPluginBoundaryViolation] = []
    for companion_root in companion_roots:
        resolved_root = Path(companion_root).resolve()
        if not resolved_root.is_dir():
            continue
        for finding in find_committed_node_plugin_source_violations(resolved_root):
            violations.append(HostPluginBoundaryViolation(
                plugin_id=finding.plugin_id,
                path=f'{resolved_root.name}/{finding.path}',
                line=finding.line,
                token=finding.token,
            ))
        for family, owner in discover_plugin_boundary_families(repository_root):
            for finding in find_repository_family_violations(
                resolved_root,
                family=family,
                owner=owner,
            ):
                violations.append(HostPluginBoundaryViolation(
                    plugin_id=finding.plugin_id,
                    path=f'{resolved_root.name}/{finding.path}',
                    line=finding.line,
                    token=finding.token,
                ))
        for plugin_id, tokens in discover_manifest_boundary_tokens(resolved_root):
            for finding in find_repository_token_violations(
                resolved_root,
                plugin_id=plugin_id,
                tokens=tokens,
            ):
                violations.append(HostPluginBoundaryViolation(
                    plugin_id=finding.plugin_id,
                    path=f'{resolved_root.name}/{finding.path}',
                    line=finding.line,
                    token=finding.token,
                ))
    return tuple(violations)


def find_committed_node_plugin_source_violations(
    repository_root: Path,
    *,
    tracked_files: Iterable[str] | None = None,
) -> tuple[HostPluginBoundaryViolation, ...]:
    """禁止 Node 源码仓提交具体插件实现，运行时目录由 Panel 下发填充。"""
    root = repository_root.resolve()
    inspect_worktree = tracked_files is None
    if inspect_worktree:
        try:
            result = subprocess.run(
                # 同时覆盖外置根 plugins 与内置根 src/plugins 两种插件目录布局
                ['git', '-C', str(root), 'ls-files', '--', 'plugins', 'src/plugins'],
                check=True,
                capture_output=True,
                text=True,
            )
            candidates = tuple(line.strip() for line in result.stdout.splitlines() if line.strip())
        except (OSError, subprocess.CalledProcessError):
            candidates = ()
    else:
        candidates = tuple(str(path).strip() for path in tracked_files if str(path).strip())

    known_ids = discover_plugin_ids(root)
    violations: list[HostPluginBoundaryViolation] = []
    for candidate in candidates:
        relative_path = Path(candidate)
        index = _plugin_dir_index(relative_path.parts, known_ids)
        if index < 0 or len(relative_path.parts) <= index + 1:
            continue
        if inspect_worktree and not (root / relative_path).is_file():
            continue
        plugin_id = relative_path.parts[index]
        violations.append(HostPluginBoundaryViolation(
            plugin_id=plugin_id,
            path=relative_path.as_posix(),
            line=1,
            token='panel-delivered-node-plugin',
        ))
    return tuple(violations)


def _iter_host_source_files(repository_root: Path) -> tuple[Path, ...]:
    """枚举宿主生产 Python 文件，排除测试与迁移快照。"""
    files: list[Path] = []
    for root_name in _HOST_SOURCE_ROOTS:
        source_root = repository_root / root_name
        if not source_root.is_dir():
            continue
        for path in source_root.rglob('*.py'):
            if path.name == 'tests.py' or 'migrations' in path.parts or 'tests' in path.parts:
                continue
            files.append(path)
    return tuple(sorted(files))


def _iter_host_test_files(repository_root: Path) -> tuple[Path, ...]:
    """枚举宿主与公共 SDK 的测试文件，不进入任何插件目录。"""
    files: set[Path] = set()
    root_tests = repository_root / 'tests'
    if root_tests.is_dir():
        files.update(
            path
            for path in root_tests.rglob('*')
            if path.is_file() and path.suffix in {'.py', '.sh'}
        )
    for root_name in _HOST_SOURCE_ROOTS:
        source_root = repository_root / root_name
        if not source_root.is_dir():
            continue
        for path in source_root.rglob('*'):
            if not path.is_file() or path.suffix not in {'.py', '.sh'}:
                continue
            relative_parts = path.relative_to(source_root).parts
            if path.name == 'tests.py' or path.name.startswith('test_') or 'tests' in relative_parts:
                files.add(path)
    return tuple(sorted(files))


def _plugin_test_tokens(repository_root: Path) -> tuple[tuple[str, str], ...]:
    """返回宿主测试中禁止出现的领域标识及其责任插件。"""
    plugin_ids = discover_plugin_test_placement_ids(repository_root)
    token_owners: dict[str, str] = {}
    families: dict[str, list[str]] = {}
    for plugin_id in plugin_ids:
        for token in _plugin_tokens(plugin_id):
            token_owners[token] = plugin_id
        family = plugin_id.split('-', 1)[0].strip()
        if family:
            families.setdefault(family, []).append(plugin_id)
    for family, family_plugins in families.items():
        neutral_port_src = (
            repository_root
            / 'src'
            / 'apps'
            / 'plugin'
            / 'ports'
            / f"{family.replace('-', '_')}.py"
        )
        neutral_port = (
            repository_root
            / 'apps'
            / 'plugin'
            / 'ports'
            / f"{family.replace('-', '_')}.py"
        )
        if len(family_plugins) < 2 and (neutral_port_src.is_file() or neutral_port.is_file()):
            continue
        owner = f'{family}-*' if len(family_plugins) > 1 else family_plugins[0]
        token_owners[f'{family}.'] = owner
        token_owners[f'{family}_'] = owner
    return tuple(sorted(token_owners.items(), key=lambda item: (-len(item[0]), item[0])))


def find_host_plugin_boundary_violations(repository_root: Path) -> tuple[HostPluginBoundaryViolation, ...]:
    """检查宿主生产代码是否硬编码了任一插件的领域标识。

    宿主只能提供通用 Port、事件和注册表；任何具体插件 ID、下划线模块名或
    ``plugins.<id>`` 导入都属于反向依赖，必须迁回插件实现。
    """
    root = repository_root.resolve()
    violations: list[HostPluginBoundaryViolation] = []
    for family, owner in discover_plugin_boundary_families(root):
        violations.extend(find_repository_family_violations(
            root,
            family=family,
            owner=owner,
        ))
    for plugin_id, tokens in discover_manifest_boundary_tokens(root):
        violations.extend(find_repository_token_violations(
            root,
            plugin_id=plugin_id,
            tokens=tokens,
        ))
    for plugin_id in discover_test_fixture_plugin_ids(root):
        tokens = _plugin_tokens(plugin_id)
        for source_file in _iter_host_source_files(root):
            relative_path = source_file.relative_to(root)
            try:
                lines = source_file.read_text(encoding='utf-8').splitlines()
            except UnicodeDecodeError:
                continue
            for line_number, line in enumerate(lines, start=1):
                token = next((candidate for candidate in tokens if candidate in line), None)
                if token is not None:
                    violations.append(HostPluginBoundaryViolation(
                        plugin_id=plugin_id,
                        path=str(relative_path),
                        line=line_number,
                        token=token,
                    ))
    return tuple(violations)


def find_plugin_test_placement_violations(repository_root: Path) -> tuple[HostPluginBoundaryViolation, ...]:
    """检查宿主测试文件名或正文是否包含插件领域实现细节。"""
    root = repository_root.resolve()
    forbidden_tokens = _plugin_test_tokens(root)
    if not forbidden_tokens:
        return ()
    name_patterns = tuple(
        (token, owner, re.compile(rf'(?<![a-z0-9]){re.escape(token.replace("-", "_").lower())}'))
        for token, owner in forbidden_tokens
    )
    line_patterns = tuple(
        (token, owner, re.compile(rf'(?<![A-Za-z0-9]){re.escape(token)}'))
        for token, owner in forbidden_tokens
    )
    violations: list[HostPluginBoundaryViolation] = []
    for test_file in _iter_host_test_files(root):
        relative_path = str(test_file.relative_to(root))
        normalized_name = test_file.name.lower().replace('-', '_')
        matched_name = next(
            ((token, owner) for token, owner, pat in name_patterns if pat.search(normalized_name)),
            None,
        )
        if matched_name is not None:
            token, owner = matched_name
            violations.append(HostPluginBoundaryViolation(
                plugin_id=owner,
                path=relative_path,
                line=1,
                token=token,
            ))
            continue
        try:
            lines = test_file.read_text(encoding='utf-8').splitlines()
        except UnicodeDecodeError:
            continue
        for line_number, line in enumerate(lines, start=1):
            matched_line = next(
                ((token, owner) for token, owner, pat in line_patterns if pat.search(line)),
                None,
            )
            if matched_line is not None:
                token, owner = matched_line
                violations.append(HostPluginBoundaryViolation(
                    plugin_id=owner,
                    path=relative_path,
                    line=line_number,
                    token=token,
                ))
    return tuple(violations)


def find_plugin_direct_host_access_violations(repository_root: Path) -> tuple[HostPluginBoundaryViolation, ...]:
    """检查插件运行时服务是否绕过 SDK 直接访问宿主数据库、缓存或 Redis。

    插件模型声明和 Django management command 属于框架装载边界，不是业务
    服务运行时；其余 backend 生产代码必须经 SDK 的数据库、Port、Hook 或
    plugin_api 能力访问宿主资源。
    """
    root = repository_root.resolve()
    violations: list[HostPluginBoundaryViolation] = []
    for plugin_id, plugin_dir in sorted(_plugin_dirs_by_id(root).items()):
        backend_root = plugin_dir / 'backend'
        if not backend_root.is_dir():
            continue
        for source_file in backend_root.rglob('*.py'):
            relative_parts = source_file.relative_to(backend_root).parts
            if (
                'tests' in relative_parts
                or 'migrations' in relative_parts
                or 'plugin_migrations' in relative_parts
                or 'management' in relative_parts
                or source_file.name == 'models.py'
            ):
                continue
            try:
                lines = source_file.read_text(encoding='utf-8').splitlines()
            except UnicodeDecodeError:
                continue
            for line_number, line in enumerate(lines, start=1):
                stripped = line.strip()
                for token in _FORBIDDEN_PLUGIN_RUNTIME_IMPORTS:
                    if stripped.startswith(token):
                        violations.append(HostPluginBoundaryViolation(
                            plugin_id=plugin_id,
                            path=str(source_file.relative_to(root)),
                            line=line_number,
                            token=token,
                        ))
    return tuple(violations)


def find_plugin_help_documentation_violations(
    repository_root: Path,
) -> tuple[HostPluginBoundaryViolation, ...]:
    """检查所有插件声明的 Markdown 文档目录是否满足安全注册契约。"""

    from src.apps.plugin.core.help_manifest import build_plugin_docs_bundle

    root = repository_root.resolve()
    violations: list[HostPluginBoundaryViolation] = []
    for plugin_id, plugin_dir in sorted(_plugin_dirs_by_id(root).items()):
        manifest_path = plugin_dir / 'plugin.yaml'
        try:
            manifest = yaml.safe_load(manifest_path.read_text(encoding='utf-8')) or {}
            if not isinstance(manifest, dict):
                raise ValueError('插件清单必须是对象')
            declared_plugin_id = str(manifest.get('id') or plugin_id).strip()
            raw_docs = manifest.get('docs')
            if raw_docs in (None, ''):
                continue
            build_plugin_docs_bundle(declared_plugin_id, str(plugin_dir), raw_docs)
        except (OSError, UnicodeDecodeError, ValueError, TypeError, yaml.YAMLError) as exc:
            violations.append(HostPluginBoundaryViolation(
                plugin_id=plugin_id,
                path=str(manifest_path.relative_to(root)),
                line=1,
                token=f'docs.directory:{str(exc)[:180]}',
            ))
    return tuple(violations)


def find_plugin_guard_contract_violations(
    repository_root: Path,
) -> tuple[HostPluginBoundaryViolation, ...]:
    """检查插件 ``guard`` 声明的命名空间、schema 文件与跨插件引用。"""
    from src.apps.plugin.core.manifest_v2 import normalize_api_v2_guard_contract

    root = repository_root.resolve()
    violations: list[HostPluginBoundaryViolation] = []
    for plugin_id, plugin_dir in sorted(_plugin_dirs_by_id(root).items()):
        manifest_path = plugin_dir / 'plugin.yaml'
        try:
            manifest = yaml.safe_load(manifest_path.read_text(encoding='utf-8')) or {}
            if not isinstance(manifest, dict):
                raise ValueError('插件清单必须是对象')
            contract = normalize_api_v2_guard_contract(manifest, plugin_id=plugin_id)
            own_prefix = f'plugin:{plugin_id}/'
            declared_scopes = {f'{own_prefix}{scope.kind}' for scope in contract.scopes}
            declared_assessors = {assessor.id for assessor in contract.assessors}
            for kind in contract.kinds:
                full_kind_id = f'{own_prefix}{kind.id}'
                if not full_kind_id.startswith('plugin:'):
                    violations.append(HostPluginBoundaryViolation(
                        plugin_id=plugin_id,
                        path=str(manifest_path.relative_to(root)),
                        line=1,
                        token=f'guard.kind.namespace:{full_kind_id}',
                    ))
                if kind.scope_kind != 'system' and kind.scope_kind not in declared_scopes:
                    violations.append(HostPluginBoundaryViolation(
                        plugin_id=plugin_id,
                        path=str(manifest_path.relative_to(root)),
                        line=1,
                        token=f'guard.scope.undeclared:{kind.scope_kind}',
                    ))
                for assessor_id in kind.assessors:
                    if assessor_id not in declared_assessors:
                        violations.append(HostPluginBoundaryViolation(
                            plugin_id=plugin_id,
                            path=str(manifest_path.relative_to(root)),
                            line=1,
                            token=f'guard.assessor.undeclared:{assessor_id}',
                        ))
                schema_path = (plugin_dir / kind.payload_schema).resolve()
                if plugin_dir.resolve() not in schema_path.parents or not schema_path.is_file():
                    violations.append(HostPluginBoundaryViolation(
                        plugin_id=plugin_id,
                        path=str(manifest_path.relative_to(root)),
                        line=1,
                        token=f'guard.kind.schema_missing:{kind.payload_schema}',
                    ))
                if kind.ui_component:
                    ui_path = (plugin_dir / kind.ui_component).resolve()
                    if plugin_dir.resolve() not in ui_path.parents or not ui_path.is_file():
                        violations.append(HostPluginBoundaryViolation(
                            plugin_id=plugin_id,
                            path=str(manifest_path.relative_to(root)),
                            line=1,
                            token=f'guard.kind.ui_missing:{kind.ui_component}',
                        ))
        except (OSError, UnicodeDecodeError, ValueError, TypeError, yaml.YAMLError) as exc:
            violations.append(HostPluginBoundaryViolation(
                plugin_id=plugin_id,
                path=str(manifest_path.relative_to(root)),
                line=1,
                token=f'guard.contract:{str(exc)[:180]}',
            ))
    return tuple(violations)


def find_plugin_path_violations(repository_root: Path) -> Iterable[HostPluginBoundaryViolation]:
    """检查插件目录内经 ``Path(__file__)`` 或 web 相对导入越出插件根的引用。

    Args:
        repository_root: 仓库根目录。

    Yields:
        逐条越界引用发现（插件名、相对路径、行号与命中文本）。
    """
    python_path = re.compile(
        r'Path\(__file__\)(?:\.resolve\(\))?'
        r'(?:\.parents\[(?P<index>\d+)\]|(?P<chain>(?:\.parent)+(?![A-Za-z0-9_])))'
    )
    web_path = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|vi\.(?:doMock|mock)\(\s*)['"](?:\.\./){3}""")
    ignored = {'.git', 'data', 'venv', '.venv', 'node_modules', 'dist', '__pycache__', 'coverage'}
    root = repository_root.resolve()
    for plugin in _iter_plugin_manifest_dirs(root):
        plugin_resolved = plugin.resolve()
        for directory, dirs, files in os.walk(plugin):
            dirs[:] = [name for name in dirs if name not in ignored]
            for name in files:
                path = Path(directory) / name
                if path.suffix not in {'.py', '.ts', '.js', '.vue', '.mjs', '.tsx'} or path.is_symlink():
                    continue
                pattern = python_path if path.suffix == '.py' else web_path
                for line, value in enumerate(path.read_text(encoding='utf-8', errors='replace').splitlines(), 1):
                    for match in pattern.finditer(value):
                        if path.suffix == '.py':
                            # Path(__file__).parents[0] 即文件所在目录；
                            # 上跳步数不得超过文件相对插件根的目录深度。
                            depth = len(path.relative_to(plugin_resolved).parts)
                            index = match.group('index')
                            steps = int(index) + 1 if index is not None else match.group('chain').count('.parent')
                            if steps <= depth:
                                continue
                        # web 相对导入 `../../../` 只在其会越过插件根时才算越界。
                        # 文件目录相对插件根的层级 ≥3 时，3 层上跳最多落到插件根，
                        # 属于插件内部引用（如 `tests/…/unit/` 引 `frontend/`），
                        # 不是越界；层级 <3 才会越出插件根，判违规。
                        if path.suffix != '.py':
                            try:
                                depth = len(path.parent.relative_to(plugin_resolved).parts)
                            except ValueError:
                                depth = 0
                            if depth >= 3:
                                continue
                        yield HostPluginBoundaryViolation(plugin.name, str(path.relative_to(root)), line, match[0])


def find_plugin_boundary_violations(repository_root: Path) -> tuple[HostPluginBoundaryViolation, ...]:
    """汇总宿主反向依赖、测试错位、插件直连和文档目录边界问题。"""
    findings = (
        *find_host_plugin_boundary_violations(repository_root),
        *find_plugin_test_placement_violations(repository_root),
        *find_plugin_direct_host_access_violations(repository_root),
        *find_plugin_help_documentation_violations(repository_root),
        *find_plugin_guard_contract_violations(repository_root),
        *find_plugin_path_violations(repository_root),
    )
    unique: dict[tuple[str, str, int, str], HostPluginBoundaryViolation] = {}
    for finding in findings:
        key = (finding.plugin_id, finding.path, finding.line, finding.token)
        unique[key] = finding
    return tuple(unique[key] for key in sorted(unique))
