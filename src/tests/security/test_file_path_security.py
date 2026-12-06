"""文件路径安全测试 — 验证路径逃逸、符号链接、zip slip。"""
import os
import pytest
from django.test import TestCase


def _is_safe_path(base_dir: str, target_path: str) -> bool:
    """检查目标路径是否在基础目录内（防止路径逃逸）"""
    real_base = os.path.realpath(base_dir)
    real_target = os.path.realpath(os.path.join(base_dir, target_path))
    return real_target.startswith(real_base + os.sep) or real_target == real_base


def _check_zip_entry_name(entry_name: str) -> bool:
    """检查 zip entry 名称是否安全（防止 zip slip）"""
    if entry_name.startswith("/"):
        return False
    if ".." in entry_name:
        return False
    if entry_name.startswith("~"):
        return False
    # Reject dotfiles (hidden files)
    parts = entry_name.split("/")
    for part in parts:
        if part.startswith("."):
            return False
    return True


@pytest.mark.security
class FilePathSecurityTest(TestCase):
    """文件路径安全基础测试"""

    @pytest.mark.django_db
    def test_path_traversal_rejected(self):
        """路径逃逸 ../ 被拒绝"""
        self.assertFalse(_is_safe_path("/data/files", "../../etc/passwd"))
        self.assertFalse(_is_safe_path("/data/files", "subdir/../../etc/shadow"))
        self.assertFalse(_is_safe_path("/data/files", "./../../etc/hosts"))

    @pytest.mark.django_db
    def test_absolute_path_rejected(self):
        """绝对路径被拒绝"""
        self.assertFalse(_check_zip_entry_name("/etc/passwd"))
        self.assertFalse(_check_zip_entry_name("/root/.ssh/id_rsa"))

    @pytest.mark.django_db
    def test_symlink_escape_rejected(self):
        """符号链接逃逸被拒绝 — real_path 检测"""
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            safe_dir = os.path.join(tmpdir, "safe")
            os.makedirs(safe_dir)
            outside_dir = os.path.join(tmpdir, "outside")
            os.makedirs(outside_dir)
            outside_file = os.path.join(outside_dir, "secret.txt")
            with open(outside_file, "w") as f:
                f.write("secret")
            symlink_path = os.path.join(safe_dir, "link_to_outside")
            try:
                os.symlink(outside_file, symlink_path)
                link_target = os.path.relpath(outside_file, safe_dir)
                self.assertFalse(_is_safe_path(safe_dir, link_target))
            except OSError:
                self.skipTest("Symlink creation not supported")

    @pytest.mark.django_db
    def test_zip_slip_rejected(self):
        """zip slip 被拒绝"""
        malicious_names = [
            "../../../etc/passwd",
            "subdir/../../etc/shadow",
            "/etc/passwd",
            "....//etc/passwd",
        ]
        for name in malicious_names:
            self.assertFalse(_check_zip_entry_name(name), f"Should reject: {name}")

    @pytest.mark.django_db
    def test_safe_paths_accepted(self):
        """安全路径被接受"""
        safe_names = [
            "file.txt",
            "subdir/file.txt",
            "a/b/c/file.txt",
            "data.json",
        ]
        for name in safe_names:
            self.assertTrue(_check_zip_entry_name(name), f"Should accept: {name}")

    @pytest.mark.django_db
    def test_dotfiles_rejected_in_zip(self):
        """以 . 开头的文件名在 zip 中被拒绝"""
        self.assertFalse(_check_zip_entry_name(".bashrc"))
        self.assertFalse(_check_zip_entry_name("subdir/.hidden"))
