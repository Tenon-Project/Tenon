"""检查 pip 预热目标的兼容性。"""
from contextlib import nullcontext
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile

from django.test import TestCase
from packaging.utils import parse_wheel_filename
from pip._internal.utils.compatibility_tags import get_supported

from src.apps.package_proxy.api.serializers import ValidationError, parse_preheat_input
from src.apps.package_proxy.services.preheat_diagnostics import resolver_diagnostic
from src.apps.package_proxy.services.preheats import PreheatError
from src.apps.package_proxy.services.requirements import parse_requirements_text
from src.apps.package_proxy.services.resolver import _MARKER_BOOTSTRAP, resolve_target_files
from src.apps.plugin.core.packages_capability import _target_marker_overrides

_CU128 = "torch-2.7.1+cu128-cp311-cp311-manylinux_2_28_x86_64.whl"
_TARGET = {"platform": "linux", "architecture": "x86_64", "python_version": "3.11"}


class LinuxPreheatTargetTests(TestCase):
    """校验 Linux 预热目标平台与 Python marker 解析。"""

    def test_real_pip_resolves_target_platform_and_python_markers(self):
        """真实 pip 解析目标平台与 Python 版本 marker。"""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()

            def wheel(name, requires=()):
                """在源目录构造带依赖声明的最小 wheel。"""
                normalized = name.replace("-", "_")
                dist = f"{normalized}-1.0.dist-info"
                with ZipFile(source / f"{normalized}-1.0-py3-none-any.whl", "w") as archive:
                    metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n"
                    metadata += "".join(f"Requires-Dist: {dependency}\n" for dependency in requires)
                    archive.writestr(dist + "/METADATA", metadata + "\n")
                    archive.writestr(dist + "/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
                    archive.writestr(dist + "/RECORD", "")

            wheel("marker-plain", ["marker-plain-child"])
            for name in ("marker-plain-child", "marker-linux", "marker-python", "marker-machine"):
                wheel(name)
            wheel("marker-parent", [
                'marker-linux; platform_system == "Linux"',
                'marker-python; python_version == "3.12"',
                'marker-machine; platform_machine == "x86_64"',
                'marker-absent; platform_system == "Windows"',
                'marker-absent; python_version == "3.11"',
                'marker-absent; platform_machine == "aarch64"',
            ])
            overrides = _target_marker_overrides("linux", "x86_64", "3.12")
            env = {**os.environ, "PIP_CONFIG_FILE": os.devnull, "PIP_NO_INDEX": "1"}

            def pip(bootstrap, package, dest):
                """以注入 marker 覆盖的引导脚本执行 pip download。"""
                dest.mkdir()
                return subprocess.run([
                    sys.executable, "-c", bootstrap, json.dumps(overrides), "download", "--no-index",
                    "--disable-pip-version-check", "--no-cache-dir", "--find-links", str(source),
                    "--dest", str(dest), "--only-binary=:all:", "--platform", "manylinux_2_35_x86_64",
                    "--python-version", "3.12", package,
                ], env=env, capture_output=True, text=True, timeout=30)

            for package, expected in (
                ("marker-plain", {"marker_plain", "marker_plain_child"}),
                ("marker-parent", {"marker_parent", "marker_linux", "marker_python", "marker_machine"}),
            ):
                with self.subTest(package=package):
                    dest = root / package
                    result = pip(_MARKER_BOOTSTRAP, package, dest)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual({path.name.split("-")[0] for path in dest.glob("*.whl")}, expected)

            broken = _MARKER_BOOTSTRAP.replace("return environment", "return _patched_environment")
            result = pip(broken, "marker-parent", root / "old-bootstrap")
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("TypeError: _patched_environment()", result.stderr)
            diagnostic = resolver_diagnostic(
                result.stderr + "\nERROR: https://secret:password@example.test/pkg", result.returncode,
            )
            self.assertEqual(diagnostic, {"kind": "resolver_failed", "terms": ["TypeError"], "exit_code": 2})

    def _resolve(self, target):
        """以模拟 pip 解析指定目标的可下载文件集合。"""
        def emulate_pip(_job, cmd, **kwargs):
            """按平台标签匹配度模拟 pip 解析并产出假 wheel 文件。"""
            platforms = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "--platform"]
            supported = {str(tag) for tag in get_supported(version="311", platforms=platforms)}
            wheel_tags = {str(tag) for tag in parse_wheel_filename(_CU128)[3]}
            if wheel_tags.isdisjoint(supported):
                return SimpleNamespace(returncode=1, stderr="No matching distribution found", stdout="")
            Path(cmd[cmd.index("-d") + 1], _CU128).write_bytes(b"wheel")
            return SimpleNamespace(returncode=0, stderr="", stdout="")

        mirror = SimpleNamespace(index_url="https://example.test/simple/")
        job = SimpleNamespace(target=target)
        parsed = parse_requirements_text("torch==2.7.1+cu128")
        with (
            patch("src.apps.package_proxy.services.resolver.select_mirror", return_value=mirror),
            patch("src.apps.package_proxy.services.preheat_index.local_index",
                  return_value=nullcontext(("http://127.0.0.1:1/simple/", {}))),
            patch("src.apps.package_proxy.services.resolver.update_progress"),
            patch("src.apps.package_proxy.services.resolver.attempt_active", return_value=True),
            patch("src.apps.package_proxy.services.resolver.run_owned_pip", side_effect=emulate_pip),
        ):
            outcome = resolve_target_files(job, parsed, SimpleNamespace(name="Test"))
        from shutil import rmtree
        self.addCleanup(rmtree, outcome.work_dir)
        return outcome

    def test_modern_linux_target_accepts_actual_cuda_wheel_tag(self):
        """现代 Linux 目标接受实际 CUDA wheel 标签。"""
        result = self._resolve({**_TARGET, "glibc_version": "2.35"})
        self.assertEqual(result.files[0].filename, _CU128)

    def test_legacy_target_does_not_accept_newer_wheel(self):
        """旧目标不接受更新的 wheel。"""
        for target in (_TARGET, {**_TARGET, "glibc_version": "2.27"}):
            with self.subTest(target=target), self.assertRaises(PreheatError):
                self._resolve(target)

    def test_api_validates_glibc_target(self):
        """校验 API 的 glibc 目标字段。"""
        payload = {"requirements_text": "torch==2.7.1+cu128", "idempotency_key": "target"}
        target = {**_TARGET, "glibc_version": "2.35"}
        self.assertEqual(parse_preheat_input({**payload, "target": target})["target"], target)
        for invalid in ({**target, "glibc_version": "2.35 --extra-index-url x"},
                        {**target, "glibc_version": "2.999"},
                        {**target, "platform": "windows"}):
            with self.subTest(target=invalid), self.assertRaises(ValidationError):
                parse_preheat_input({**payload, "target": invalid})
