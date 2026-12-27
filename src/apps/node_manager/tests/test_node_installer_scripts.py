"""节点安装/升级脚本 pip 索引源与网络重试契约测试。

``install.sh`` 与 ``upgrade.sh`` 均支持 ``--pip-index-url``，解析顺序为
参数 > 环境变量 ``PIP_INDEX_URL`` > 内置国内镜像（清华）默认，避免国内节点
直连海外 PyPI 下载中断（pip 报 hash 失配 / IncompleteRead）。
两个脚本的网络下载与 pip install 均经 ``download_with_retry`` /
``pip_install_with_retry`` 自动重试（次数与间隔可用 ``TENON_*`` 环境变量调整）。
脚本被 source 时只执行参数解析与校验（main 仅在直接执行时运行），
本测试在子进程中真实 source 脚本，断言最终解析值与重试行为。
"""
from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
SCRIPTS_DIR = REPO_ROOT / "node" / "scripts"
INSTALL_SH = SCRIPTS_DIR / "install.sh"
UPGRADE_SH = SCRIPTS_DIR / "upgrade.sh"
DEFAULT_PIP_INDEX = "https://pypi.tuna.tsinghua.edu.cn/simple"
ENV_PIP_INDEX = "https://mirrors.example/pypi/simple"
ARG_PIP_INDEX = "https://arg.example/pypi/simple"

_INSTALL_REQUIRED = [
    "--install-dir", "/tmp/tenon-script-test",
    "--source-url", "https://panel.example/src.tar.gz",
    "--source-sha256", "a" * 64,
    "--requirements-url", "https://panel.example/requirements.txt",
    "--requirements-sha256", "b" * 64,
]

_UPGRADE_REQUEST_ID = "0123456789abcdef0123456789abcdef0123"


def _bash_source(
    script: Path,
    extra_args: list[str],
    statements: str,
    *,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """在子进程中 source 脚本完成参数解析后执行给定语句，返回执行结果。"""
    code = (
        f"source {shlex.quote(str(script))} "
        f"{' '.join(shlex.quote(arg) for arg in extra_args)}; "
        f"{statements}"
    )
    env = dict(os.environ)
    env.pop("PIP_INDEX_URL", None)
    for key, value in (env_extra or {}).items():
        env[key] = value
    return subprocess.run(["bash", "-c", code], capture_output=True, text=True, env=env)


def _source_resolve(script: Path, extra_args: list[str], *, env_index: str | None) -> str:
    """source 脚本完成参数解析，返回最终解析的 PIP_INDEX_URL。"""
    statements = 'printf "%s" "$PIP_INDEX_URL"'
    env_extra = {"PIP_INDEX_URL": env_index} if env_index is not None else None
    result = _bash_source(script, extra_args, statements, env_extra=env_extra)
    if result.returncode != 0:
        raise AssertionError(f"source {script.name} 失败 (exit {result.returncode}): {result.stderr}")
    return result.stdout


def _run_script(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    """直接执行脚本并返回执行结果。"""
    return subprocess.run(["bash", str(script), *args], capture_output=True, text=True)


def test_scripts_syntax_check() -> None:
    """install.sh 与 upgrade.sh 均通过 bash -n 语法检查。"""
    for script in (INSTALL_SH, UPGRADE_SH):
        result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert result.returncode == 0, f"{script.name} 语法检查失败: {result.stderr}"


class TestInstallScriptPipIndex:
    """install.sh：--pip-index-url 解析顺序与 pip/下载命令接线。"""

    def test_default_index_is_domestic_mirror(self) -> None:
        """无参数无环境变量时取内置国内镜像默认。"""
        assert _source_resolve(INSTALL_SH, _INSTALL_REQUIRED, env_index=None) == DEFAULT_PIP_INDEX

    def test_env_index_used_when_no_arg(self) -> None:
        """仅环境变量时取 PIP_INDEX_URL。"""
        assert _source_resolve(INSTALL_SH, _INSTALL_REQUIRED, env_index=ENV_PIP_INDEX) == ENV_PIP_INDEX

    def test_arg_wins_over_env(self) -> None:
        """参数优先级高于环境变量。"""
        args = [*_INSTALL_REQUIRED, "--pip-index-url", ARG_PIP_INDEX]
        assert _source_resolve(INSTALL_SH, args, env_index=ENV_PIP_INDEX) == ARG_PIP_INDEX

    def test_help_lists_pip_index_url(self) -> None:
        """--help 输出包含 --pip-index-url 选项。"""
        result = _run_script(INSTALL_SH, ["--help"])
        assert result.returncode == 0
        assert "--pip-index-url" in result.stdout

    def test_unsupported_arg_still_rejected(self) -> None:
        """未知参数仍以退出码 2 拒绝并提示 Unsupported argument。"""
        result = _run_script(INSTALL_SH, ["--bogus-flag"])
        assert result.returncode == 2
        assert "Unsupported argument" in result.stderr

    def test_pip_and_download_commands_wired_to_retry_helpers(self) -> None:
        """pip 自升级仅在线模式执行（离线 wheelhouse 不联网升级）；下载与 pip 全部经重试助手。"""
        text = INSTALL_SH.read_text(encoding="utf-8")
        # 纯离线 wheelhouse 安装不产生联网升级（T15 修复：升级曾先于 wheelhouse 判断）
        assert 'if [[ -z "$WHEELHOUSE_URL" ]]' in text
        assert '跳过 pip 联网自升级' in text
        # 在线模式升级与在线装依赖显式走解析后的索引源
        assert 'pip_install_with_retry --upgrade pip --index-url "$PIP_INDEX_URL"' in text
        assert 'pip_install_with_retry --index-url "$PIP_INDEX_URL" -r "$req_file"' in text
        assert "--no-index --find-links" in text
        assert 'download_with_retry redirect-follow "$REQUIREMENTS_URL"' in text
        assert 'download_with_retry redirect-follow "$SOURCE_URL"' in text
        assert 'download_with_retry redirect-follow "$WHEELHOUSE_URL"' in text


class TestUpgradeScriptPipIndex:
    """upgrade.sh：同一解析契约与 no-redirect 安全语义保持。"""

    @staticmethod
    def _fake_venv_python(tmp_path: Path) -> None:
        """在 tmp_path 下伪造 venv 的可执行 python，供脚本参数解析使用。"""
        venv_bin = tmp_path / "node-client" / "venv" / "bin"
        venv_bin.mkdir(parents=True)
        python = venv_bin / "python"
        python.write_text("#!/bin/sh\n", encoding="utf-8")
        python.chmod(0o755)

    @staticmethod
    def _upgrade_args(tmp_path: Path) -> list[str]:
        """构造 upgrade.sh 的完整必选参数列表。"""
        return [
            "--install-dir", str(tmp_path / "node-client"),
            "--request-id", _UPGRADE_REQUEST_ID,
            "--version", "1.0.0",
            "--source-url", "https://panel.example/src.tar.gz",
            "--source-sha256", "a" * 64,
            "--requirements-url", "https://panel.example/requirements.txt",
            "--requirements-sha256", "b" * 64,
        ]

    def test_default_index_is_domestic_mirror(self, tmp_path: Path) -> None:
        """无参数无环境变量时取内置国内镜像默认。"""
        self._fake_venv_python(tmp_path)
        assert _source_resolve(UPGRADE_SH, self._upgrade_args(tmp_path), env_index=None) == DEFAULT_PIP_INDEX

    def test_arg_wins_over_env(self, tmp_path: Path) -> None:
        """参数优先级高于环境变量。"""
        self._fake_venv_python(tmp_path)
        args = [*self._upgrade_args(tmp_path), "--pip-index-url", ARG_PIP_INDEX]
        assert _source_resolve(UPGRADE_SH, args, env_index=ENV_PIP_INDEX) == ARG_PIP_INDEX

    def test_help_lists_pip_index_url(self) -> None:
        """--help 输出包含 --pip-index-url 选项。"""
        result = _run_script(UPGRADE_SH, ["--help"])
        assert result.returncode == 0
        assert "--pip-index-url" in result.stdout

    def test_pip_and_download_commands_wired_to_retry_helpers(self) -> None:
        """升级脚本的 pip 与下载命令全部接线到重试助手。"""
        text = UPGRADE_SH.read_text(encoding="utf-8")
        assert 'pip_install_with_retry --index-url "$PIP_INDEX_URL" -r "$req_file"' in text
        assert "--no-index --find-links" in text
        assert 'download_with_retry no-redirect "$SOURCE_URL"' in text
        assert 'download_with_retry no-redirect "$REQUIREMENTS_URL"' in text
        assert 'download_with_retry no-redirect "$WHEELHOUSE_URL"' in text

    def test_no_redirect_mode_preserved(self) -> None:
        """升级下载必须保持不跟随重定向（安全语义：初始 URL 已预先授权），即 no-redirect 分支用 -fsS 且无 -L。"""
        text = UPGRADE_SH.read_text(encoding="utf-8")
        assert "curl_args=(-fsS --proto =https)" in text
        helper = text[text.index("download_with_retry()"):text.index("pip_install_with_retry()")]
        no_redirect_branch = helper.split("no-redirect", 1)[1].split("elif", 1)[0]
        assert "-L" not in no_redirect_branch


class TestDownloadRetryHelper:
    """download_with_retry / pip_install_with_retry 的真实行为（快参数加速）。"""

    FAST_DOWNLOAD_ENV = {"TENON_DOWNLOAD_MAX_ATTEMPTS": "2", "TENON_DOWNLOAD_RETRY_BASE_SECONDS": "0"}
    FAST_PIP_ENV = {"TENON_PIP_MAX_ATTEMPTS": "2", "TENON_PIP_RETRY_BASE_SECONDS": "0"}

    def test_download_success_first_attempt(self, tmp_path: Path) -> None:
        """下载首次尝试成功：内容完整落盘且无重试日志。"""
        src = tmp_path / "payload.txt"
        src.write_text("hello", encoding="utf-8")
        dest = tmp_path / "out.txt"
        result = _bash_source(
            INSTALL_SH,
            _INSTALL_REQUIRED,
            f'download_with_retry redirect-follow "file://{src}" "{dest}"',
        )
        assert result.returncode == 0, result.stderr
        assert dest.read_text(encoding="utf-8") == "hello"
        assert "重试" not in result.stderr

    def test_download_retries_then_fails(self) -> None:
        """下载持续失败：按参数重试耗尽后以退出码 1 失败。"""
        result = _bash_source(
            INSTALL_SH,
            _INSTALL_REQUIRED,
            'download_with_retry redirect-follow "http://127.0.0.1:9/none" /tmp/tenon-retry-should-not-exist',
            env_extra=self.FAST_DOWNLOAD_ENV,
        )
        assert result.returncode == 1
        assert "下载失败，准备重试 (1/2)" in result.stderr
        assert "下载失败，已重试 2 次" in result.stderr

    def test_download_partial_file_removed_on_failure(self, tmp_path: Path) -> None:
        """下载失败时半成品文件必须删除，避免后续 sha256 校验误用残留。"""
        dest = tmp_path / "partial.bin"
        dest.write_bytes(b"partial")
        result = _bash_source(
            INSTALL_SH,
            _INSTALL_REQUIRED,
            f'download_with_retry redirect-follow "http://127.0.0.1:9/none" "{dest}"',
            env_extra=self.FAST_DOWNLOAD_ENV,
        )
        assert result.returncode == 1
        assert not dest.exists()

    def test_pip_install_retries_then_fails(self) -> None:
        """pip install 失败时按参数重试，最终失败退出。"""
        result = _bash_source(
            INSTALL_SH,
            _INSTALL_REQUIRED,
            'VENV_PYTHON=/usr/bin/false; pip_install_with_retry install some-package',
            env_extra=self.FAST_PIP_ENV,
        )
        assert result.returncode == 1
        assert "pip install 失败，准备重试 (1/2)" in result.stderr
        assert "pip install 重试 2 次后仍失败" in result.stderr

    def test_retry_params_env_override_and_fallback(self) -> None:
        """重试参数：环境变量覆盖生效，非法值或 0 回退默认次数。"""
        statements = 'printf "%s %s" "$DOWNLOAD_MAX_ATTEMPTS" "$PIP_MAX_ATTEMPTS"'
        result = _bash_source(
            INSTALL_SH,
            _INSTALL_REQUIRED,
            statements,
            env_extra={"TENON_DOWNLOAD_MAX_ATTEMPTS": "7", "TENON_PIP_MAX_ATTEMPTS": "9"},
        )
        assert result.stdout == "7 9"
        result = _bash_source(
            INSTALL_SH,
            _INSTALL_REQUIRED,
            statements,
            env_extra={"TENON_DOWNLOAD_MAX_ATTEMPTS": "abc", "TENON_PIP_MAX_ATTEMPTS": ""},
        )
        assert result.stdout == "5 3"
        # 0 会被钳制回默认（「零次尝试直接失败」语义歧义）
        result = _bash_source(
            INSTALL_SH,
            _INSTALL_REQUIRED,
            statements,
            env_extra={"TENON_DOWNLOAD_MAX_ATTEMPTS": "0", "TENON_PIP_MAX_ATTEMPTS": "0"},
        )
        assert result.stdout == "5 3"
