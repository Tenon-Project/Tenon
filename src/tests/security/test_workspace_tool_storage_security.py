"""工作区工具存储（配额计量）的安全回归测试。"""

import os
import stat
import subprocess
import sys

from src.tests.plugin_modules import REPOSITORY_ROOT


def test_workspace_tool_storage_is_declared_in_security_matrix():
    """校验工具存储边界已在安全矩阵中声明所需权限与必覆盖场景。"""
    from scripts.generate_security_matrix import security_matrix

    row = next(
        row for row in security_matrix()
        if row["id"] == "training_workspace.tool_storage_boundary"
    )
    assert row["required_permissions"] == ["plugin.training-workspace.workspace.write"]
    assert any("without following symlinks" in case for case in row["must_cover"])
    assert any("1 MiB" in case for case in row["must_cover"])


def test_workspace_tool_storage_does_not_chmod_user_directory_or_delete_files(tmp_path):
    """校验存储配置函数不会 chmod 用户目录或删除其中既有文件。"""
    home = tmp_path / "home"
    home.mkdir()
    reserved = home / ".tenon-tools"
    reserved.mkdir(mode=0o755)
    marker = reserved / "user-file"
    marker.write_text("keep")
    source = (REPOSITORY_ROOT / (
        "src/plugins/training/training-workspace/deploy/code-server/entrypoint.sh"
    )).read_text()
    start = source.index("configure_workspace_tool_storage() {")
    end = source.index("\n}\n", start) + len("\n}\n")
    # Use the test interpreter, not whichever python3 happens to precede it on PATH.
    interpreter_bin = tmp_path / "bin"
    interpreter_bin.mkdir()
    (interpreter_bin / "python3").symlink_to(sys.executable)
    reserved.chmod(0o755)
    assert stat.S_IMODE(reserved.stat().st_mode) == 0o755
    result = subprocess.run(
        ["sh", "-ec", "workspace_home=$HOME\n" + source[start:end]
         + "\nconfigure_workspace_tool_storage"],
        env={"HOME": str(home), "PATH": str(interpreter_bin) + os.pathsep + os.environ["PATH"]},
        capture_output=True, text=True, timeout=20,
    )
    assert result.returncode != 0
    assert "mode 0700" in result.stderr
    assert stat.S_IMODE(reserved.stat().st_mode) == 0o755
    assert marker.read_text() == "keep"
    assert set(reserved.iterdir()) == {marker}
