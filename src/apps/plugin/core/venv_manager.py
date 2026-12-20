import os
from pathlib import Path
import re
import sys
import subprocess
import json
import hashlib
import importlib.metadata
import threading
import shutil
import time
from contextlib import contextmanager
from typing import Dict, List, Tuple

from src.util.logger import Log
from django.conf import settings

# 安全限制：禁止危险的 pip 安装来源
_DANGEROUS_PATTERNS = [
    re.compile(r'^\s*-r\s', re.IGNORECASE),  # -r 引用其他文件
    re.compile(r'^\s*-c\s', re.IGNORECASE),  # -c 约束文件
    re.compile(r'^\s*--extra-index-url', re.IGNORECASE),
    re.compile(r'^\s*--find-links', re.IGNORECASE),
    re.compile(r'^\s*--index-url', re.IGNORECASE),
    re.compile(r'^\s*--trusted-host', re.IGNORECASE),
    re.compile(r'^\s*--process-dependency-links', re.IGNORECASE),
    re.compile(r'\+'),  # VCS URL (git+https://, svn+://, etc.)
    re.compile(r'^\s*file://', re.IGNORECASE),  # 本地文件路径
    re.compile(r'^\s*/'),  # 绝对路径
    re.compile(r'^\s*\.\.?[/\\]'),  # 相对路径
]

# 仅允许 PyPI 标准包名格式：name[extras] @ https://... (可选)
_SAFE_PACKAGE_RE = re.compile(
    r'^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?(\[.+?\])?\s*(@\s*https?://\S+)?\s*([=<>!~]+\S+)?$'
)


class PluginVenvManager:
    _instance = None
    _instance_lock = threading.Lock()

    REQUIREMENTS_FILE = 'requirements.txt'
    METADATA_FILE = 'package_metadata.json'
    INSTALL_RETRY_DELAY = 30

    def __new__(cls):
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._plugin_paths: Dict[str, List[str]] = {}
                    cls._instance._configured_root = str(
                        os.environ.get('PLUGIN_VENV_ROOT') or ''
                    ).strip()
        return cls._instance

    @classmethod
    def reset(cls):
        with cls._instance_lock:
            cls._instance = None

    def _persistent_root(self) -> str:
        """返回持久化插件环境根目录。

        插件沙箱会清空环境变量，宿主启动期缓存的根目录作为回退，避免
        Worker 内解析本地服务入口时退回 ``<plugin>/venv``。
        """
        configured_root = str(os.environ.get('PLUGIN_VENV_ROOT') or '').strip()
        return configured_root or self._configured_root or os.path.join(settings.DATA_DIR, "plugin-venvs")

    def get_venv_dir(self, plugin_dir: str) -> str:
        configured_root = self._persistent_root()
        if not os.path.isabs(configured_root):
            raise ValueError('PLUGIN_VENV_ROOT 必须是绝对路径')
        plugin_id = os.path.basename(os.path.realpath(plugin_dir))
        if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,99}', plugin_id) or plugin_id.endswith('.'):
            raise ValueError('插件目录名不能用于持久化虚拟环境')
        target = os.path.join(os.path.realpath(configured_root), plugin_id)
        roots = (plugin_dir, settings.BUILTIN_PLUGINS_DIR, settings.PLUGINS_DIR)
        if os.path.islink(target) or any(Path(target).is_relative_to(os.path.realpath(root)) for root in roots):
            raise ValueError('虚拟环境必须独立于插件源码目录')
        return target

    @contextmanager
    def dependency_lock(self, plugin_dir: str):
        """Serialize venv mutation across web/worker/scheduler processes."""
        import fcntl

        venv_dir = self.get_venv_dir(plugin_dir)
        os.makedirs(os.path.dirname(venv_dir), mode=0o700, exist_ok=True)
        lock_path = f'{venv_dir}.install.lock'
        with open(lock_path, 'a+b') as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def site_packages_dir(self, plugin_dir: str) -> str:
        venv_dir = self.get_venv_dir(plugin_dir)
        python_dir = f'python{sys.version_info.major}.{sys.version_info.minor}'
        return os.path.join(venv_dir, 'lib', python_dir, 'site-packages')

    def has_venv(self, plugin_dir: str) -> bool:
        venv_dir = self.get_venv_dir(plugin_dir)
        return os.path.isfile(os.path.join(venv_dir, 'bin', 'python'))

    def validate_requirements(self, plugin_dir: str) -> Tuple[bool, str]:
        """校验 requirements.txt 内容安全性，拒绝危险来源。"""
        requirements_path = os.path.join(plugin_dir, self.REQUIREMENTS_FILE)
        if not os.path.isfile(requirements_path):
            return True, "无 requirements.txt"
        try:
            with open(requirements_path, 'r', encoding='utf-8') as f:
                for line_num, line in enumerate(f, 1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith('#'):
                        continue
                    for pattern in _DANGEROUS_PATTERNS:
                        if pattern.search(stripped):
                            return False, f"requirements.txt 第 {line_num} 行包含不安全内容: {stripped}"
                    pkg_part = stripped.split('==')[0].split('>=')[0].split('<=')[0].split('~=')[0].split('!=')[0].split('<')[0].split('>')[0].split('[')[0].strip()
                    if pkg_part and not _SAFE_PACKAGE_RE.match(stripped):
                        # 仅警告，不阻止（允许一些合法的复杂格式）
                        Log.warning(f"[PluginVenv] requirements.txt 第 {line_num} 行格式不常见: {stripped}")
            return True, "校验通过"
        except Exception as e:
            return False, f"读取 requirements.txt 失败: {e}"

    def create_venv(self, plugin_dir: str) -> Tuple[bool, str]:
        venv_dir = self.get_venv_dir(plugin_dir)
        if self.has_venv(plugin_dir):
            return True, venv_dir
        if os.path.isdir(venv_dir):
            Log.warning(f"[PluginVenv] 插件虚拟环境损坏，准备重建: {venv_dir}")
            shutil.rmtree(venv_dir)

        try:
            result = subprocess.run(
                [sys.executable, '-m', 'venv', venv_dir],
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode != 0:
                Log.error(f"[PluginVenv] 创建插件虚拟环境失败: {result.stderr}")
                return False, result.stderr

            pip_path = os.path.join(venv_dir, 'bin', 'pip')
            result = subprocess.run(
                [pip_path, 'install', '--upgrade', 'pip'],
                capture_output=True, text=True, timeout=120,
            )

            Log.success(f"[PluginVenv] 插件虚拟环境创建成功: {venv_dir}")
            return True, venv_dir
        except subprocess.TimeoutExpired:
            Log.error("[PluginVenv] 创建插件虚拟环境超时")
            return False, "创建虚拟环境超时"
        except Exception as e:
            Log.error(f"[PluginVenv] 创建插件虚拟环境失败: {e}")
            return False, str(e)

    def install_requirements(self, plugin_dir: str) -> Tuple[bool, str]:
        requirements_path = os.path.join(plugin_dir, self.REQUIREMENTS_FILE)
        if not os.path.isfile(requirements_path):
            return True, "无 requirements.txt"

        valid, msg = self.validate_requirements(plugin_dir)
        if not valid:
            Log.error(f"[PluginVenv] 插件依赖安全校验失败: {msg}")
            return False, msg

        had_venv = self.has_venv(plugin_dir)
        if not had_venv:
            ok, msg = self.create_venv(plugin_dir)
            if not ok:
                return False, msg

        venv_dir = self.get_venv_dir(plugin_dir)
        pip_path = os.path.join(venv_dir, 'bin', 'pip')
        requirements_hash = self._requirements_hash(requirements_path)
        required_packages = self._parse_requirements(requirements_path)
        metadata = self._read_metadata(plugin_dir)

        if not required_packages:
            metadata['installed_packages'] = []
            metadata['requirements_hash'] = requirements_hash
            self._write_metadata(plugin_dir, metadata)
            Log.info(f"[PluginVenv] 插件 requirements 无有效依赖，跳过安装: {requirements_path}")
            return True, "无有效依赖，跳过安装"

        venv_satisfied = had_venv and self._requirements_satisfied_in_venv(
            plugin_dir,
            required_packages,
        )
        if venv_satisfied and metadata.get('requirements_hash') == requirements_hash:
            Log.info(f"[PluginVenv] 插件依赖未变化，跳过安装: {requirements_path}")
            return True, "依赖未变化，跳过安装"

        if venv_satisfied and self._requirements_satisfied_by_metadata(required_packages, metadata):
            metadata['installed_packages'] = required_packages
            metadata['requirements_hash'] = requirements_hash
            self._write_metadata(plugin_dir, metadata)
            Log.info(f"[PluginVenv] 插件依赖已满足，记录 hash 并跳过安装: {requirements_path}")
            return True, "依赖已满足，跳过安装"

        retry = metadata.get('install_retry')
        if isinstance(retry, dict) and retry.get('requirements_hash') == requirements_hash:
            retry_at = retry.get('after')
            if type(retry_at) in (int, float) and 0 < retry_at - time.time() <= self.INSTALL_RETRY_DELAY:
                return False, "插件依赖安装刚刚失败，请稍后重试"
        try:
            # T13: 经中央代理受控执行——环境级剥离继承源配置并注入受控入口。
            # 中央代理未接线（无默认源组/入口配置）时回落既有直连路径，
            # 保证插件启用在旧环境不因新组件缺配置而失败。
            result = None
            try:
                from src.apps.package_proxy.services.pip_execution import (
                    PipExecutionError,
                    install_requirements_controlled,
                )
                controlled = install_requirements_controlled(
                    requirements_path,
                    plugin_id=os.path.basename(plugin_dir.rstrip('/')) if plugin_dir else '',
                    timeout=600,
                )
                Log.info("[PluginVenv] 插件依赖安装经中央代理受控入口完成")
                result = subprocess.CompletedProcess(
                    args=[pip_path], returncode=0,
                    stdout=controlled.stdout, stderr=controlled.stderr,
                )
            except PipExecutionError as pip_exc:
                if '无可用的 pip 索引入口' in str(pip_exc):
                    Log.warning(f"[PluginVenv] 中央代理入口未配置，回落直连安装: {pip_exc}")
                else:
                    Log.error(f"[PluginVenv] 受控安装插件依赖失败: {pip_exc}")
                    self._record_install_retry(plugin_dir, metadata, requirements_hash)
                    return False, str(pip_exc)
            except ImportError:
                Log.warning("[PluginVenv] pip_execution 不可用，回落直连安装")
            if result is None:
                result = subprocess.run(
                    [pip_path, 'install', '-r', requirements_path, '--no-cache-dir'],
                    capture_output=True, text=True, timeout=600, check=False,
                )
            if result.returncode != 0:
                Log.error(f"[PluginVenv] 安装插件依赖失败: {result.stderr}")
                self._record_install_retry(plugin_dir, metadata, requirements_hash)
                return False, result.stderr

            metadata = self._read_metadata(plugin_dir)
            metadata.pop('install_retry', None)
            metadata['installed_packages'] = required_packages
            metadata['requirements_hash'] = requirements_hash
            self._write_metadata(plugin_dir, metadata)

            Log.success(f"[PluginVenv] 插件依赖安装成功: {requirements_path}")
            return True, result.stdout
        except subprocess.TimeoutExpired:
            Log.error("[PluginVenv] 安装插件依赖超时")
            self._record_install_retry(plugin_dir, metadata, requirements_hash)
            return False, "安装依赖超时"
        except Exception as e:
            Log.error(f"[PluginVenv] 安装插件依赖失败: {e}")
            self._record_install_retry(plugin_dir, metadata, requirements_hash)
            return False, str(e)

    def _record_install_retry(self, plugin_dir: str, metadata: dict, requirements_hash: str) -> None:
        try:
            self._write_metadata(plugin_dir, {
                **metadata,
                'install_retry': {'requirements_hash': requirements_hash, 'after': time.time() + self.INSTALL_RETRY_DELAY},
            })
        except OSError as exc:
            Log.warning(f"[PluginVenv] 无法记录依赖安装重试时间: {exc}")

    def install_package(self, plugin_dir: str, package_name: str) -> Tuple[bool, str]:
        if not self.has_venv(plugin_dir):
            ok, msg = self.create_venv(plugin_dir)
            if not ok:
                return False, msg

        venv_dir = self.get_venv_dir(plugin_dir)
        pip_path = os.path.join(venv_dir, 'bin', 'pip')

        try:
            result = subprocess.run(
                [pip_path, 'install', package_name, '--no-cache-dir'],
                capture_output=True, text=True, timeout=300,
            )
            if result.returncode != 0:
                Log.error(f"[PluginVenv] 安装插件包失败: {result.stderr}")
                return False, result.stderr

            metadata = self._read_metadata(plugin_dir)
            if 'installed_packages' not in metadata:
                metadata['installed_packages'] = []
            if package_name not in metadata['installed_packages']:
                metadata['installed_packages'].append(package_name)
            self._write_metadata(plugin_dir, metadata)

            Log.success(f"[PluginVenv] 插件包安装成功: {package_name}")
            return True, result.stdout
        except subprocess.TimeoutExpired:
            return False, f"安装包 {package_name} 超时"
        except Exception as e:
            return False, str(e)

    def uninstall_package(self, plugin_dir: str, package_name: str) -> Tuple[bool, str]:
        if not self.has_venv(plugin_dir):
            return False, "虚拟环境不存在"

        venv_dir = self.get_venv_dir(plugin_dir)
        pip_path = os.path.join(venv_dir, 'bin', 'pip')

        try:
            subprocess.run(
                [pip_path, 'uninstall', '-y', package_name],
                capture_output=True, text=True, timeout=120,
            )

            metadata = self._read_metadata(plugin_dir)
            if 'installed_packages' in metadata:
                metadata['installed_packages'] = [
                    p for p in metadata['installed_packages'] if p != package_name
                ]
                self._write_metadata(plugin_dir, metadata)

            return True, f"已卸载 {package_name}"
        except Exception as e:
            return False, str(e)

    def list_installed_packages(self, plugin_dir: str) -> List[Dict]:
        if not self.has_venv(plugin_dir):
            return []

        venv_dir = self.get_venv_dir(plugin_dir)
        pip_path = os.path.join(venv_dir, 'bin', 'pip')

        try:
            result = subprocess.run(
                [pip_path, 'list', '--format=json'],
                capture_output=True, text=True, timeout=30,
            )
            if result.returncode == 0:
                return json.loads(result.stdout)
            return []
        except Exception as exc:
            Log.warning(f"[PluginVenv] 读取插件虚拟环境包列表失败 {plugin_dir}: {exc}")
            return []

    def add_to_path(self, plugin_id: str, plugin_dir: str):
        site_pkg = self.site_packages_dir(plugin_dir)
        if os.path.isdir(site_pkg) and site_pkg not in sys.path:
            sys.path.insert(0, site_pkg)
            if plugin_id not in self._plugin_paths:
                self._plugin_paths[plugin_id] = []
            self._plugin_paths[plugin_id].append(site_pkg)
            Log.info(f"[PluginVenv] 插件 {plugin_id} 隔离包路径已添加: {site_pkg}")

    def remove_from_path(self, plugin_id: str, plugin_dir: str):
        paths_to_remove = self._plugin_paths.pop(plugin_id, [])
        for path in paths_to_remove:
            if path in sys.path:
                sys.path.remove(path)
        Log.info(f"[PluginVenv] 插件 {plugin_id} 隔离包路径已移除")

    def destroy_venv(self, plugin_dir: str):
        import shutil
        venv_dir = self.get_venv_dir(plugin_dir)
        if os.path.isdir(venv_dir):
            shutil.rmtree(venv_dir)
            Log.info(f"[PluginVenv] 插件虚拟环境已删除: {venv_dir}")

    def _read_metadata(self, plugin_dir: str) -> Dict:
        metadata_path = self._metadata_path(plugin_dir)
        if os.path.isfile(metadata_path):
            f = None
            try:
                f = open(metadata_path, 'r', encoding='utf-8')
                return json.load(f)
            except Exception as exc:
                Log.warning(f"[PluginVenv] 读取插件依赖元数据失败 {metadata_path}: {exc}")
            finally:
                if f is not None:
                    f.close()
        return {'installed_packages': []}

    def _write_metadata(self, plugin_dir: str, metadata: Dict):
        metadata_path = self._metadata_path(plugin_dir)
        os.makedirs(os.path.dirname(metadata_path), mode=0o700, exist_ok=True)
        with open(metadata_path, 'w', encoding='utf-8') as f:
            json.dump(metadata, f, ensure_ascii=False, indent=2)
            f.write('\n')

    def _metadata_path(self, plugin_dir: str) -> str:
        return os.path.join(self.get_venv_dir(plugin_dir), self.METADATA_FILE)

    def _requirements_hash(self, requirements_path: str) -> str:
        digest = hashlib.sha256()
        with open(requirements_path, 'rb') as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b''):
                digest.update(chunk)
        return digest.hexdigest()

    def _requirements_satisfied_by_metadata(self, required_packages: List[str], metadata: Dict) -> bool:
        installed_packages = metadata.get('installed_packages') or []
        installed = {
            self._normalize_requirement_name(package)
            for package in installed_packages
            if isinstance(package, str)
        }
        return all(self._normalize_requirement_name(package) in installed for package in required_packages)

    def _requirements_satisfied_in_venv(
        self,
        plugin_dir: str,
        required_packages: List[str],
    ) -> bool:
        """校验虚拟环境中的真实发行包，不信任脱离环境生命周期的元数据。

        发行包名直接取 ``.dist-info`` 目录名（PEP 427：pip 安装的发行包必有
        dist-info 目录，名字形如 ``{name}-{version}.dist-info``，其中 name 的
        连字符已转义为下划线，``_normalize_requirement_name`` 恰好把下划线
        归一回连字符）。不解析每个发行包的 METADATA——tensorboard 等重依赖
        的 venv 有数百个发行包，逐包读取 metadata 会让每次启动白付数十秒。
        """
        site_packages = self.site_packages_dir(plugin_dir)
        if not os.path.isdir(site_packages):
            return False
        try:
            installed = set()
            for entry in os.listdir(site_packages):
                if entry.endswith('.dist-info'):
                    # {name}-{version}.dist-info：版本号不含连字符，从右侧取一次
                    name = entry[:-len('.dist-info')].rsplit('-', 1)[0]
                    installed.add(self._normalize_requirement_name(name))
                elif entry.endswith('.egg-info'):
                    name = entry[:-len('.egg-info')].rsplit('-', 1)[0]
                    installed.add(self._normalize_requirement_name(name))
        except OSError as exc:
            Log.warning(f"[PluginVenv] 读取插件虚拟环境发行包失败 {plugin_dir}: {exc}")
            return False
        return all(
            self._normalize_requirement_name(package) in installed
            for package in required_packages
        )

    def _normalize_requirement_name(self, package: str) -> str:
        return package.strip().split('[', 1)[0].lower().replace('_', '-')

    def _parse_requirements(self, requirements_path: str) -> List[str]:
        packages = []
        f = None
        try:
            f = open(requirements_path, 'r', encoding='utf-8')
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    pkg = line.split('==')[0].split('>=')[0].split('<=')[0].split('~=')[0].split('!=')[0].split('<')[0].split('>')[0]
                    packages.append(pkg.strip())
        except Exception as exc:
            Log.warning(f"[PluginVenv] 解析插件依赖文件失败 {requirements_path}: {exc}")
        finally:
            if f is not None:
                f.close()
        return packages


plugin_venv_manager = PluginVenvManager()
