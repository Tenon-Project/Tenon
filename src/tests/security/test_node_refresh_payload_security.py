"""节点刷新信息上报载荷的结构与类型校验安全测试。"""

from src.apps.node_manager.services.telemetry_schemas import parse_node_refresh_info_payload


def _valid_payload() -> dict:
    """构造一份字段完整且类型合法的节点刷新信息载荷。"""
    return {
        'system': 'Linux',
        'system_release': '6.0',
        'system_build_version': 'build',
        'hostname': 'node-a',
        'boot_time': '2026-07-14T00:00:00+00:00',
        'cpu': {'architecture': 'x86_64', 'processor': 8, 'core': 4},
        'memory_total': 1024,
        'disks': [],
    }


def test_node_refresh_info_rejects_missing_identity_and_capacity_fields():
    """验证缺失身份标识与容量字段时返回逐字段的缺失错误。"""
    payload = _valid_payload()
    del payload['system']
    del payload['cpu']['architecture']
    del payload['memory_total']

    _, errors = parse_node_refresh_info_payload(payload)

    assert 'system 缺失' in errors
    assert 'cpu.architecture 缺失' in errors
    assert 'memory_total 缺失' in errors


def test_node_refresh_info_accepts_full_system_build_version_and_hostname():
    """验证 255 字符长度的系统构建版本与主机名可正常通过校验。"""
    payload = _valid_payload()
    payload['system_build_version'] = 'v' * 255
    payload['hostname'] = 'n' * 255

    _, errors = parse_node_refresh_info_payload(payload)

    assert errors == []


def test_refresh_profile_accepts_typed_windows_update_state_and_rejects_wrong_types():
    """验证 system_profile 接受类型正确的 Windows 更新状态字段并拒绝类型错误值。"""
    payload = _valid_payload()
    payload["system_profile"] = {
        "os_family": "windows", "product_name": "Windows Server 2025", "version": "11", "build_version": "26100",
        "architecture": "x86_64", "system_role": "server", "linux_id": "", "id_like": [], "version_id": "",
        "version_codename": "", "pretty_name": "", "init_system": "windows", "package_manager": "winget",
        "execution_identity": "SYSTEM", "elevated": True, "supports_sudo": False,
        "capabilities": ["check_system_updates"], "support_state": "supported", "reboot_required": False,
        "windows_update_api_supported": True, "windows_update_service_state": "available",
        "windows_update_policy_state": "wsus_managed", "windows_update_wsus_managed": True,
    }
    _, errors = parse_node_refresh_info_payload(payload)
    assert errors == []

    payload["system_profile"]["windows_update_api_supported"] = "true"
    _, errors = parse_node_refresh_info_payload(payload)
    assert "system_profile.windows_update_api_supported 必须是布尔值" in errors
