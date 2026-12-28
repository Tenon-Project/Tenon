"""check_architecture.py 脚本单元测试"""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from django.test import TestCase

from scripts.check_architecture import find_declared_data_dynamic_attribute_violations


class CheckArchitectureTest(TestCase):
    """check_architecture 脚本的子命令与动态属性禁令检查测试。"""

    def test_runs_without_error(self):
        """脚本可以正常运行"""
        result = subprocess.run(
            [sys.executable, "scripts/check_architecture.py", "all", "--report-only"],
            capture_output=True, text=True, timeout=300
        )
        self.assertEqual(result.returncode, 0)

    def test_validation_subcommand(self):
        """validation 子命令可运行"""
        result = subprocess.run(
            [sys.executable, "scripts/check_architecture.py", "validation", "--report-only"],
            capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 0)

    def test_transactions_subcommand(self):
        """transactions 子命令可运行"""
        result = subprocess.run(
            [sys.executable, "scripts/check_architecture.py", "transactions", "--report-only"],
            capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 0)

    def test_declared_data_boundary_rejects_dynamic_attribute_access(self):
        """SDK 3.x 声明式数据边界不得引入反射属性调用。"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source_path = root / "src" / "plugin_sdk" / "data.py"
            source_path.parent.mkdir(parents=True)
            source_path.write_text(
                "import builtins\n"
                "from builtins import setattr as write_attribute\n"
                "class UnsafeRecord:\n"
                "    def read(self, value):\n"
                "        builtins.getattr(value, 'token')\n"
                "        write_attribute(value, 'token', 'tampered')\n",
                encoding="utf-8",
            )

            findings = find_declared_data_dynamic_attribute_violations(root)

        self.assertEqual(
            findings,
            [
                "src/plugin_sdk/data.py:5 禁止动态属性访问: getattr",
                "src/plugin_sdk/data.py:6 禁止动态属性访问: setattr",
            ],
        )

    def test_declared_data_security_fixtures_reject_dynamic_attribute_access(self):
        """数据仓储安全替身也不得用反射属性模拟 ORM。"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source_path = root / "src" / "tests" / "security" / "plugin" / "test_plugin_data_repository.py"
            source_path.parent.mkdir(parents=True)
            source_path.write_text(
                "import builtins\n"
                "class UnsafeRecord:\n"
                "    def __setattr__(self, name, value):\n"
                "        return None\n"
                "    def read(self, value):\n"
                "        return builtins.getattr(value, 'token')\n",
                encoding="utf-8",
            )

            findings = find_declared_data_dynamic_attribute_violations(root)

        self.assertEqual(
            findings,
            [
                "src/tests/security/plugin/test_plugin_data_repository.py:3 禁止动态属性访问: __setattr__",
                "src/tests/security/plugin/test_plugin_data_repository.py:6 禁止动态属性访问: getattr",
            ],
        )

    def test_class_methods_reject_dynamic_attribute_calls_and_dunder_calls(self):
        """类和 dataclass 的属性访问必须保持静态、可审计。"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source_path = root / "src" / "plugin_sdk" / "data.py"
            source_path.parent.mkdir(parents=True)
            source_path.write_text(
                "from dataclasses import dataclass\n"
                "@dataclass\n"
                "class UnsafeDto:\n"
                "    token: str\n"
                "    def rewrite(self, target):\n"
                "        setattr(target, 'token', self.token)\n"
                "        return target.__getattr__('token')\n",
                encoding="utf-8",
            )

            findings = find_declared_data_dynamic_attribute_violations(root)

        self.assertEqual(
            findings,
            [
                "src/plugin_sdk/data.py:6 禁止动态属性访问: setattr",
                "src/plugin_sdk/data.py:7 禁止动态属性访问: __getattr__",
            ],
        )

    def test_sdk_and_declared_host_sources_reject_alias_and_dunder_attribute_access(self):
        """公开 SDK 与声明式宿主实现不能通过别名或双下划线绕过禁令。"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            sdk_source = root / "src" / "plugin_sdk" / "request.py"
            host_source = root / "src" / "apps" / "plugin" / "core" / "plugin_data.py"
            sdk_source.parent.mkdir(parents=True)
            host_source.parent.mkdir(parents=True)
            sdk_source.write_text(
                "import builtins as builtin_module\n"
                "read_attribute = builtin_module.getattr\n"
                "class UnsafeRequest:\n"
                "    def read(self, value):\n"
                "        return read_attribute(value, 'token')\n",
                encoding="utf-8",
            )
            host_source.write_text(
                "class UnsafeRecord:\n"
                "    def write(self, value):\n"
                "        object.__setattr__(value, 'token', 'tampered')\n",
                encoding="utf-8",
            )

            findings = find_declared_data_dynamic_attribute_violations(root)

        self.assertEqual(
            sorted(findings),
            sorted([
                "src/plugin_sdk/request.py:5 禁止动态属性访问: getattr",
                "src/apps/plugin/core/plugin_data.py:3 禁止动态属性访问: __setattr__",
            ]),
        )

    def test_all_plugin_production_classes_reject_dynamic_attribute_access(self):
        """插件宿主的所有生产类，包括 dataclass，都必须使用静态属性访问。"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source_path = root / "apps" / "plugin" / "base.py"
            source_path.parent.mkdir(parents=True)
            source_path.write_text(
                "from builtins import getattr as read_attribute\n"
                "from dataclasses import dataclass\n"
                "@dataclass\n"
                "class UnsafeContext:\n"
                "    token: str\n"
                "    def read(self, target):\n"
                "        return read_attribute(target, 'token')\n"
                "    def write(self, target):\n"
                "        object.__setattr__(target, 'token', self.token)\n"
                "    def __getattr__(self, name):\n"
                "        return name\n"
                "    def __setattr__(self, name, value):\n"
                "        return None\n",
                encoding="utf-8",
            )

            findings = find_declared_data_dynamic_attribute_violations(root)

        self.assertEqual(
            findings,
            [
                "apps/plugin/base.py:7 禁止动态属性访问: getattr",
                "apps/plugin/base.py:9 禁止动态属性访问: __setattr__",
                "apps/plugin/base.py:10 禁止动态属性访问: __getattr__",
                "apps/plugin/base.py:12 禁止动态属性访问: __setattr__",
            ],
        )

    def test_plugin_repository_and_v3_service_paths_use_generic_dynamic_attribute_guard(self):
        """插件数据代码按目录约定纳入检查，不依赖任何具体插件标识。"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            repository_source = root / "plugins" / "sample" / "backend" / "repositories" / "records.py"
            service_source = root / "plugins" / "sample" / "backend" / "services" / "records_v3.py"
            repository_source.parent.mkdir(parents=True)
            service_source.parent.mkdir(parents=True)
            repository_source.write_text(
                "class UnsafeRepository:\n"
                "    def read(self, record):\n"
                "        return getattr(record, 'id')\n",
                encoding="utf-8",
            )
            service_source.write_text(
                "class UnsafeService:\n"
                "    def update(self, record):\n"
                "        setattr(record, 'state', 'ready')\n",
                encoding="utf-8",
            )

            findings = find_declared_data_dynamic_attribute_violations(root)

        self.assertEqual(
            sorted(findings),
            sorted([
                "plugins/sample/backend/repositories/records.py:3 禁止动态属性访问: getattr",
                "plugins/sample/backend/services/records_v3.py:3 禁止动态属性访问: setattr",
            ]),
        )

    def test_plugin_backend_classes_reject_dynamic_attribute_access(self):
        """所有插件后端类都不得绕过静态属性边界。"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source_path = root / "plugins" / "sample" / "backend" / "services" / "adapter.py"
            source_path.parent.mkdir(parents=True)
            source_path.write_text(
                "class UnsafeAdapter:\n"
                "    def resolve(self, target):\n"
                "        return getattr(target, 'token')\n",
                encoding="utf-8",
            )

            findings = find_declared_data_dynamic_attribute_violations(root)

        self.assertEqual(
            findings,
            ["plugins/sample/backend/services/adapter.py:3 禁止动态属性访问: getattr"],
        )

    def test_sandbox_getattr_interceptor_exemption_is_strictly_scoped(self):
        """仅允许 sandbox._guarded_getattr 委托 ORIGINAL_GETATTR，同文件其他函数仍被拦截。"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source_path = root / "src" / "apps" / "plugin" / "core" / "sandbox.py"
            source_path.parent.mkdir(parents=True)
            source_path.write_text(
                "import builtins\n"
                "ORIGINAL_GETATTR = builtins.getattr\n"
                "def _guarded_getattr(obj, name, *default):\n"
                "    return ORIGINAL_GETATTR(obj, name, *default)\n"
                "def other_helper(obj, name):\n"
                "    return ORIGINAL_GETATTR(obj, name)\n",
                encoding="utf-8",
            )

            findings = find_declared_data_dynamic_attribute_violations(root)

        self.assertEqual(
            findings,
            ["src/apps/plugin/core/sandbox.py:6 禁止动态属性访问: getattr"],
        )
