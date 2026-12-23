"""Compatibility checks for pip preheat targets."""
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.test import TestCase
from packaging.utils import parse_wheel_filename
from pip._internal.utils.compatibility_tags import get_supported

from src.apps.package_proxy.api.serializers import ValidationError, parse_preheat_input
from src.apps.package_proxy.services.preheats import PreheatError
from src.apps.package_proxy.services.requirements import parse_requirements_text
from src.apps.package_proxy.services.resolver import resolve_target_files

_CU128 = "torch-2.7.1+cu128-cp311-cp311-manylinux_2_28_x86_64.whl"
_TARGET = {"platform": "linux", "architecture": "x86_64", "python_version": "3.11"}


class LinuxPreheatTargetTests(TestCase):
    def _resolve(self, target):
        def emulate_pip(cmd, **kwargs):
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
            patch("src.apps.package_proxy.services.resolver.subprocess.run", side_effect=emulate_pip),
        ):
            outcome = resolve_target_files(job, parsed, object())
        from shutil import rmtree
        self.addCleanup(rmtree, outcome.work_dir)
        return outcome

    def test_modern_linux_target_accepts_actual_cuda_wheel_tag(self):
        result = self._resolve({**_TARGET, "glibc_version": "2.35"})
        self.assertEqual(result.files[0].filename, _CU128)

    def test_legacy_target_does_not_accept_newer_wheel(self):
        for target in (_TARGET, {**_TARGET, "glibc_version": "2.27"}):
            with self.subTest(target=target), self.assertRaises(PreheatError):
                self._resolve(target)

    def test_api_validates_glibc_target(self):
        payload = {"requirements_text": "torch==2.7.1+cu128", "idempotency_key": "target"}
        target = {**_TARGET, "glibc_version": "2.35"}
        self.assertEqual(parse_preheat_input({**payload, "target": target})["target"], target)
        for invalid in ({**target, "glibc_version": "2.35 --extra-index-url x"},
                        {**target, "glibc_version": "2.999"},
                        {**target, "platform": "windows"}):
            with self.subTest(target=invalid), self.assertRaises(ValidationError):
                parse_preheat_input({**payload, "target": invalid})
