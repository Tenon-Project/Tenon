"""面板宿主操作工具的参数校验、幂等与安全边界测试。

工具自身不做权限判断（SYSTEM 级门控由 modes.py 兜底，另行覆盖）；本
文件验证数据层的真实行为：路径规范化、文件读写的实际落盘、命令执行的
禁用列表与超时语义、配置屏蔽清单、幂等键去重与重启派发防护。
"""
from __future__ import annotations

import pytest
from django.core.cache import cache
from django.test import override_settings

from src.apps.agent.tools import host_ops_data
from src.apps.agent.tools.builtin import register_builtin_tools
from src.apps.agent.tools.registry import tool_registry_key
from src.apps.user_manager.models import User


@pytest.fixture(autouse=True)
def _clear_hostops_cache(db) -> None:
    """每个用例清理幂等键缓存，避免跨用例残留。"""
    with override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "hostops-test"}}):
        cache.clear()
        yield
        cache.clear()


@pytest.fixture
def superuser(db) -> User:
    """宿主操作的使用者（绑定超管角色，禁用列表豁免口径与终端一致）。"""
    from src.tests.security.fixtures import make_user_super_admin

    user = User.objects.create(userName="hostops_admin", password="x", passwordSalt="hostops_admin")
    make_user_super_admin(user)
    return user


def _spec(name: str):
    """从注册表取工具声明（注册失败会让用例直接失败）。"""
    register_builtin_tools()
    from src.apps.agent.tools.registry import find_tool

    registered = find_tool(name)
    assert registered is not None, f"工具未注册: {name}"
    return registered.spec


@pytest.mark.django_db(transaction=True)
def test_host_ops_tools_registered_as_system():
    """六个 panel_* 工具全部注册且为 SYSTEM 级、要求 managePanelHost。"""
    for name, expected_timeout in (
        ("panel_read_file", 30),
        ("panel_write_file", 30),
        ("panel_list_dir", 30),
        ("panel_execute_command", 125),
        ("panel_update_config", 30),
        ("panel_restart", 30),
    ):
        spec = _spec(name)
        assert spec.risk_level.value == "system", name
        assert spec.required_permission == "agent.panel_host.manage", name
        assert spec.superuser_only is True
        assert spec.timeout_seconds == expected_timeout, name


@pytest.mark.django_db(transaction=True)
def test_read_file_roundtrip(tmp_path, superuser):
    """读文件返回真实内容与大小；目录与缺失路径明确报错。"""
    target = tmp_path / "panel.conf"
    target.write_text("key=value\n", encoding="utf-8")
    result = host_ops_data.read_host_file(superuser, str(target))
    assert result["content"] == "key=value\n"
    assert result["truncated"] is False
    assert result["size"] == 10

    with pytest.raises(FileNotFoundError):
        host_ops_data.read_host_file(superuser, str(tmp_path / "missing.conf"))
    with pytest.raises(ValueError):
        host_ops_data.read_host_file(superuser, str(tmp_path))


@pytest.mark.django_db(transaction=True)
def test_write_file_persists_and_deduplicates(tmp_path, superuser):
    """写文件真实落盘；同幂等键第二次提交被去重不覆盖。"""
    target = tmp_path / "panel.conf"
    first = host_ops_data.write_host_file(superuser, str(target), "hello", "idem-1")
    assert first["deduplicated"] is False
    assert target.read_text(encoding="utf-8") == "hello"

    second = host_ops_data.write_host_file(superuser, str(target), "hello", "idem-1")
    assert second["deduplicated"] is True
    assert target.read_text(encoding="utf-8") == "hello"

    with pytest.raises(ValueError, match="不同"):
        host_ops_data.write_host_file(superuser, str(target), "overwritten", "idem-1")

    with pytest.raises(ValueError):
        host_ops_data.write_host_file(superuser, str(tmp_path), "x", "idem-2")


@pytest.mark.django_db(transaction=True)
def test_list_dir_bounded(tmp_path, superuser):
    """目录列举返回类型与大小，并标注截断。"""
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.txt").write_text("abc", encoding="utf-8")
    result = host_ops_data.list_host_dir(superuser, str(tmp_path))
    names = {entry["name"]: entry["type"] for entry in result["entries"]}
    assert names == {"sub": "dir", "a.txt": "file"}
    with pytest.raises(ValueError):
        host_ops_data.list_host_dir(superuser, str(tmp_path / "a.txt"))


@pytest.mark.django_db(transaction=True)
def test_execute_command_runs_and_respects_disabled_list(db, monkeypatch, superuser):
    """命令执行返回退出码与输出；普通用户命中禁用命令列表被拦截。"""
    from types import SimpleNamespace

    from src.tests.security.fixtures import grant_user_codes

    plain = User.objects.create(userName="hostops_plain", password="x", passwordSalt="hostops_plain")
    grant_user_codes(plain, "useAgent", group_key="hostops_plain_role", group_name="宿主工具普通用户")

    with pytest.raises(PermissionError):
        host_ops_data.execute_host_command(plain, "echo hostops-ok", 10, "exec-1")
    result = host_ops_data.execute_host_command(superuser, "echo hostops-ok", 10, "exec-1")
    assert result["exit_code"] == 0
    assert "hostops-ok" in result["stdout"]
    assert result["timed_out"] is False

    # 校验内部每次实例化 Config 读取禁用列表；替换工厂模拟管理员已配置
    # 禁用规则的状态（与系统设置页同一数据源）。
    class _FakeConfig:
        """模拟管理员已配置禁用命令列表的系统配置。"""

        def __init__(self) -> None:
            """提供一份带禁用命令列表的配置快照。"""
            self.terminal_audit = SimpleNamespace(disable_command_list="rm -rf")

    monkeypatch.setattr("src.apps.setting.entity.Config.config", _FakeConfig)
    with pytest.raises(PermissionError):
        host_ops_data.execute_host_command(plain, "rm -rf /", 10, "exec-2")


@pytest.mark.django_db(transaction=True)
def test_execute_command_timeout_reports_unknown(superuser):
    """超时命令不伪装完成：exit_code 为空并标记 timed_out。"""
    result = host_ops_data.execute_host_command(superuser, "sleep 5", 1, "exec-timeout")
    assert result["timed_out"] is True
    assert result["exit_code"] is None
    assert result["outcome"] == "failed"


@pytest.mark.django_db(transaction=True)
def test_update_config_applies_and_rejects_undeclared_paths(db, superuser):
    """配置修改真实落库并可回读；未在 Config 中声明的路径一律拒绝。"""
    from django.apps import apps as django_apps

    result = host_ops_data.update_panel_config(superuser, "base.website_name", "宿主工具站点", "cfg-1")
    assert result["applied"] is True
    entity = django_apps.get_app_config("setting").get_config_entity()
    assert entity.get_item("base.website_name").unwrap() == "宿主工具站点"

    with pytest.raises(ValueError):
        host_ops_data.update_panel_config(superuser, "base.server_token", "evil", "cfg-2")
    with pytest.raises(ValueError):
        host_ops_data.update_panel_config(superuser, "base", "x", "cfg-3")


@pytest.mark.django_db(transaction=True)
def test_restart_requires_deployment_control(monkeypatch, superuser):
    """未配置时拒绝；配置控制命令后持久去重，不执行真实重启。"""
    monkeypatch.delenv("TENON_PANEL_RESTART_ARGV", raising=False)
    with pytest.raises(ValueError, match="未配置"):
        host_ops_data.restart_panel(superuser, "restart-0", "测试")
    seen: list[list[str]] = []

    def execute(command: list[str], timeout: int) -> dict[str, object]:
        """模拟已配置部署控制器的返回。"""
        seen.append(command)
        return {"outcome": "success", "exit_code": 0}

    monkeypatch.setenv("TENON_PANEL_RESTART_ARGV", '["/usr/bin/systemctl", "restart", "tenon"]')
    monkeypatch.setattr(host_ops_data, "bounded_host_command", execute)
    result = host_ops_data.restart_panel(superuser, "restart-1", "测试")
    assert result["dispatched"] is True
    assert result["restart_verified"] is False
    assert result["deduplicated"] is False
    cache.clear()
    repeated = host_ops_data.restart_panel(superuser, "restart-1", "测试")
    assert repeated["deduplicated"] is True
    assert len(seen) == 1


@pytest.mark.django_db(transaction=True)
def test_tool_handlers_enforce_idempotency_keys(superuser):
    """写类工具缺幂等键在参数校验层直接拒绝（schema required）。"""
    import asyncio

    from src.apps.agent.tools.base import ToolContext
    from src.apps.agent.tools.gate import execute_tool

    spec = _spec("panel_write_file")
    result = asyncio.run(execute_tool(
        spec,
        {"path": "/tmp/panel-tool-test.conf", "content": "x"},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    ))
    assert result.outcome.value == "failed"
    assert "idempotency_key" in str(result.payload.get("error", ""))
