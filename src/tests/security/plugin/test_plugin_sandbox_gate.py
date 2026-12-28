"""插件沙箱静态扫描门的回归测试。"""
import pytest

from src.apps.plugin.core.sandbox import PluginSandbox
from scripts.check_plugin_sandbox import REPOSITORY_ROOT, _merge_scan_results, _scan_plugins


@pytest.mark.security
def test_all_real_plugins_pass_sandbox_scan():
    """仓库内全部启用沙箱的插件都通过静态扫描。"""
    # 双根扫描：内置根（src/plugins，含分组嵌套）+ 外置根（plugins，可能不存在）
    scan_roots = [REPOSITORY_ROOT / "src/plugins", REPOSITORY_ROOT / "plugins"]
    results = [_scan_plugins(root) for root in scan_roots if root.is_dir()]
    result = _merge_scan_results(scan_roots, results)
    assert result["scanned"] > 0, "没有找到启用沙箱的插件"
    assert result["passed"], result["violations"]


@pytest.mark.security
def test_sandbox_rejects_source_that_cannot_be_read(tmp_path):
    """无法解码的源码文件给出明确告警而不是静默跳过。"""
    backend = tmp_path / "backend"
    backend.mkdir()
    source = backend / "invalid_encoding.py"
    source.write_bytes(bytes([255]))

    warnings = PluginSandbox().validate_plugin_code(str(tmp_path), [])

    assert any(str(source) in warning and "UnicodeDecodeError" in warning for warning in warnings)
