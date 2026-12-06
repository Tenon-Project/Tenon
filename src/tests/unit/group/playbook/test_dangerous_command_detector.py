"""危险命令检测器单元测试。"""
import pytest

from src.apps.group.playbook.services.dangerous_command_detector import detect, MatchResult


class TestDangerousCommandDetector:
    """危险命令检测器测试。"""


    def test_rm_rf_root(self):
        """rm -rf / 应被检测。"""
        results = detect("rm -rf /")
        assert len(results) >= 1
        assert any(r.pattern_id == "rm_rf_root" for r in results)

    def test_rm_rf_root_with_sudo(self):
        """sudo rm -rf / 应被检测。"""
        results = detect("sudo rm -rf /")
        assert any(r.pattern_id == "rm_rf_root" for r in results)

    def test_rm_rf_root_separate_flags(self):
        """rm -r -f / 应被检测。"""
        results = detect("rm -r -f /")
        assert any(r.pattern_id == "rm_rf_root" for r in results)

    def test_rm_rf_tmp_safe(self):
        """rm -rf /tmp/myapp 不应触发 rm_rf_root。"""
        results = detect("rm -rf /tmp/myapp")
        assert not any(r.pattern_id == "rm_rf_root" for r in results)

    def test_rm_rf_var_log_safe(self):
        """rm -rf /var/log/app 不应触发 rm_rf_root。"""
        results = detect("rm -rf /var/log/app")
        assert not any(r.pattern_id == "rm_rf_root" for r in results)

    def test_rm_rf_root_trailing_space(self):
        """rm -rf /  (带尾部空格) 应被检测。"""
        results = detect("rm -rf /  ")
        assert any(r.pattern_id == "rm_rf_root" for r in results)

    def test_rm_no_force_root(self):
        """rm -r / (无 -f) 也应被检测。"""
        results = detect("rm -r /")
        assert any(r.pattern_id == "rm_rf_root" for r in results)


    def test_mkfs_ext4(self):
        """mkfs.ext4 /dev/sda1 应被检测。"""
        results = detect("mkfs.ext4 /dev/sda1")
        assert any(r.pattern_id == "mkfs" for r in results)

    def test_mkfs_xfs(self):
        """mkfs.xfs /dev/sdb 应被检测。"""
        results = detect("mkfs.xfs /dev/sdb")
        assert any(r.pattern_id == "mkfs" for r in results)

    def test_mkfs_bare(self):
        """mkfs /dev/sda1 应被检测。"""
        results = detect("mkfs /dev/sda1")
        assert any(r.pattern_id == "mkfs" for r in results)

    def test_mkfs_not_in_path(self):
        """包含 mkfs 但不是命令的字符串不应误报。"""
        results = detect("echo 'no mkfs here'")
        assert not any(r.pattern_id == "mkfs" for r in results)


    def test_dd_of_dev_sd(self):
        """dd of=/dev/sda 应被检测。"""
        results = detect("dd if=/dev/zero of=/dev/sda bs=1M")
        assert any(r.pattern_id == "dd_raw_disk" for r in results)

    def test_dd_of_dev_sda1(self):
        """dd of=/dev/sda1 应被检测。"""
        results = detect("dd if=image.iso of=/dev/sda1")
        assert any(r.pattern_id == "dd_raw_disk" for r in results)

    def test_dd_of_dev_nvme(self):
        """dd of=/dev/nvme0n1 应被检测。"""
        results = detect("dd if=/dev/zero of=/dev/nvme0n1")
        assert any(r.pattern_id == "dd_raw_disk" for r in results)

    def test_dd_of_regular_file_safe(self):
        """dd of=/tmp/backup.img 不应触发。"""
        results = detect("dd if=/dev/zero of=/tmp/backup.img bs=1M count=100")
        assert not any(r.pattern_id == "dd_raw_disk" for r in results)


    def test_fork_bomb_classic(self):
        """:(){ :|:& };: 应被检测。"""
        results = detect(":(){ :|:& };:")
        assert any(r.pattern_id == "fork_bomb" for r in results)

    def test_fork_bomb_variant(self):
        """:(){ :|:&};: (无空格) 应被检测。"""
        results = detect(":(){ :|:&};:")
        assert any(r.pattern_id == "fork_bomb" for r in results)

    def test_fork_bomb_named_function(self):
        """fork(){ fork|fork& };fork 应被检测。"""
        results = detect("fork(){ fork|fork& };fork")
        assert any(r.pattern_id == "fork_bomb" for r in results)


    def test_shutdown(self):
        """shutdown -h now 应被检测。"""
        results = detect("shutdown -h now")
        assert any(r.pattern_id == "shutdown_reboot" for r in results)

    def test_reboot(self):
        """reboot 应被检测。"""
        results = detect("reboot")
        assert any(r.pattern_id == "shutdown_reboot" for r in results)

    def test_halt(self):
        """halt 应被检测。"""
        results = detect("halt")
        assert any(r.pattern_id == "shutdown_reboot" for r in results)

    def test_poweroff(self):
        """poweroff 应被检测。"""
        results = detect("poweroff")
        assert any(r.pattern_id == "shutdown_reboot" for r in results)

    def test_shutdown_safe_wrapper(self):
        """systemctl reboot 不应触发（安全包装器）。"""
        results = detect("systemctl reboot")
        assert not any(r.pattern_id == "shutdown_reboot" for r in results)

    def test_shutdown_in_echo_safe(self):
        """echo 'shutdown' 不应触发。"""
        results = detect("echo 'the server will shutdown soon'")
        assert not any(r.pattern_id == "shutdown_reboot" for r in results)

    def test_reboot_in_comment_safe(self):
        """# reboot 不应触发（注释行）。"""
        results = detect("# reboot the server next week")
        assert not any(r.pattern_id == "shutdown_reboot" for r in results)


    def test_chmod_777_root(self):
        """chmod 777 / 应被检测。"""
        results = detect("chmod 777 /")
        assert any(r.pattern_id == "chmod_chown_root" for r in results)

    def test_chmod_777_recursive_root(self):
        """chmod -R 777 / 应被检测。"""
        results = detect("chmod -R 777 /")
        assert any(r.pattern_id == "chmod_chown_root" for r in results)

    def test_chmod_777_var_safe(self):
        """chmod 777 /var/run/app.sock 不应触发。"""
        results = detect("chmod 777 /var/run/app.sock")
        assert not any(r.pattern_id == "chmod_chown_root" for r in results)

    def test_chown_recursive_root(self):
        """chown -R nobody / 应被检测。"""
        results = detect("chown -R nobody /")
        assert any(r.pattern_id == "chmod_chown_root" for r in results)

    def test_chown_recursive_subdir_safe(self):
        """chown -R www-data /var/www 不应触发。"""
        results = detect("chown -R www-data /var/www")
        assert not any(r.pattern_id == "chmod_chown_root" for r in results)


    def test_multiline_script(self):
        """多行脚本应逐行检测。"""
        script = "echo hello\nrm -rf /\necho done"
        results = detect(script)
        assert any(r.pattern_id == "rm_rf_root" for r in results)

    def test_multiline_safe(self):
        """安全多行脚本不应触发。"""
        script = "echo hello\nls -la /var\nrm -rf /tmp/old"
        results = detect(script)
        assert len(results) == 0


    def test_empty_script(self):
        """空脚本不应触发。"""
        results = detect("")
        assert len(results) == 0

    def test_whitespace_only(self):
        """纯空白脚本不应触发。"""
        results = detect("   \n  \t  ")
        assert len(results) == 0


    def test_match_result_has_fields(self):
        """MatchResult 应包含 pattern_id, pattern_name, matched_line, matched_text。"""
        results = detect("rm -rf /")
        assert len(results) >= 1
        r = results[0]
        assert hasattr(r, "pattern_id")
        assert hasattr(r, "pattern_name")
        assert hasattr(r, "matched_line")
        assert hasattr(r, "matched_text")
        assert r.pattern_id == "rm_rf_root"
        assert "rm -rf /" in r.matched_line


    def test_mixed_case_reboot(self):
        """REBOOT (大写) 应被检测。"""
        results = detect("REBOOT")
        assert any(r.pattern_id == "shutdown_reboot" for r in results)

    def test_mixed_case_shutdown(self):
        """Shutdown (混合大小写) 应被检测。"""
        results = detect("Shutdown -h now")
        assert any(r.pattern_id == "shutdown_reboot" for r in results)

    def test_mixed_case_mkfs(self):
        """MKFS.EXT4 (大写) 应被检测。"""
        results = detect("MKFS.EXT4 /dev/sda1")
        assert any(r.pattern_id == "mkfs" for r in results)
