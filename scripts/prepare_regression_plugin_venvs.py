#!/usr/bin/env python3
"""为发布测试运行器准备隔离的插件依赖虚拟环境。

本脚本仅用于 CI 夹具，绝不替代生产环境受管 pip 代理；在正常 venv 加载器复用
元数据前会校验全部已安装的发行包。
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from packaging.requirements import Requirement


def main() -> None:
    """为所有内置插件的依赖文件创建并校验隔离虚拟环境。

    Raises:
        RuntimeError: 非 GitHub Actions 环境执行或已安装包不满足版本约束时抛出。
        ValueError: 插件目录名非法或依赖文件含不安全 URL/环境标记时抛出。
    """
    if os.environ.get("GITHUB_ACTIONS") != "true" or not os.environ.get("RUNNER_TEMP"):
        raise RuntimeError("regression dependency setup is restricted to GitHub Actions")
    repository = Path(__file__).resolve().parents[1]
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    root = temp / "tenon-regression-plugin-venvs"
    root.mkdir(mode=0o700, exist_ok=False)
    requirements = sorted(
        p for p in (repository / "src/plugins").glob("**/requirements.txt")
        if (p.parent / "plugin.yaml").is_file()
    )
    for path in requirements:
        plugin_id = path.parent.name
        if not plugin_id or "/" in plugin_id or plugin_id in (".", ".."):
            raise ValueError("invalid plugin fixture identity")
        env_path = root / plugin_id
        raw = path.read_bytes()
        required = [
            Requirement(line.strip()) for line in raw.decode("utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if any(item.url is not None or item.marker is not None for item in required):
            raise ValueError(f"unsafe or conditional CI requirements for {plugin_id}")
        subprocess.run([sys.executable, "-m", "venv", str(env_path)], check=True)
        python = str(env_path / "bin/python")
        if required:
            subprocess.run([python, "-m", "pip", "--isolated", "install", "-r", str(path)], check=True)
        subprocess.run([python, "-m", "pip", "check"], check=True)
        installed = json.loads(subprocess.check_output([
            python, "-c", "import importlib.metadata as m,json; print(json.dumps({d.metadata['Name']:d.version for d in m.distributions()}))",
        ], text=True))
        from packaging.utils import canonicalize_name
        versions = {canonicalize_name(name): version for name, version in installed.items()}
        for requirement in required:
            actual = versions.get(canonicalize_name(requirement.name))
            if actual is None or not requirement.specifier.contains(actual, prereleases=True):
                raise RuntimeError(f"CI dependency not satisfied: {plugin_id}: {requirement.name}")
        (env_path / "package_metadata.json").write_text(json.dumps({
            "installed_packages": [item.name for item in required],
            "requirements_hash": hashlib.sha256(raw).hexdigest(),
        }), encoding="utf-8")
        print(f"Verified {plugin_id}: {len(required)} direct dependencies", flush=True)
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as output:
        output.write(f"PLUGIN_VENV_ROOT={root}\n")


if __name__ == "__main__":
    main()
