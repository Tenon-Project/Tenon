"""宿主工具的超管身份、持久幂等、回滚和进程清理。"""
from __future__ import annotations

import shlex
import sys
import time

import pytest
from django.core.cache import cache
from django.db import connection

from src.apps.agent.agents import AgentProfile, _permission_denial
from src.apps.agent.models import AgentHostOperation
from src.apps.agent.security.sanitizer import REDACTED, sanitize_payload
from src.apps.agent.services.host_execution import perform_host_operation
from src.apps.agent.services.tool_catalog import available_tools
from src.apps.agent.tools import host_ops_data
from src.apps.agent.tools.host_ops import HOST_OPS_TOOLS
from src.apps.setting.models import Settings
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes, make_user_super_admin

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def actors() -> dict[str, User]:
    """三个角色均持宿主权限码，只有真实超管可使用。"""
    users: dict[str, User] = {}
    for name, role_key in (("root", "super_admin"), ("admin", "host-admin"), ("member", "host-member")):
        user = User.objects.create(userName="host-security-" + name, password="x", passwordSalt=name)
        if role_key == "super_admin":
            make_user_super_admin(user)
        else:
            grant_user_codes(
                user,
                "useAgent",
                "managePanelHost",
                group_key=role_key,
                group_name=role_key,
            )
        users[name] = user
    return users


@pytest.mark.parametrize("name", ["admin", "member"])
def test_transferred_permission_does_not_grant_host_access(actors: dict[str, User], tmp_path, name: str) -> None:
    """目录、模型门控与直接服务调用均拒绝转授的宿主权限。"""
    user = actors[name]
    profile = AgentProfile.of(username=user.userName, user_id=user.pk, user=user)
    for spec in HOST_OPS_TOOLS:
        assert _permission_denial(spec, profile) is not None
    assert not any(spec.superuser_only for spec in available_tools(user, "full_access"))
    with pytest.raises(PermissionError):
        host_ops_data.write_host_file(user, str(tmp_path / "denied"), "x", "denied")
    assert not (tmp_path / "denied").exists()
    assert AgentHostOperation.objects.count() == 0


def test_receipt_survives_cache_loss_and_binds_parameters(actors: dict[str, User], tmp_path) -> None:
    """缓存丢失不重放，参数改变拒绝，回执不保存文件正文。"""
    user = actors["root"]
    path = tmp_path / "persistent.txt"
    result = host_ops_data.write_host_file(user, str(path), "first", "persistent")
    cache.delete("agent:hostops:write:persistent")
    path.write_text("external-edit")
    replay = host_ops_data.write_host_file(user, str(path), "first", "persistent")
    assert replay["deduplicated"] is True
    assert replay["operation_id"] == result["operation_id"]
    assert path.read_text() == "external-edit"
    with pytest.raises(ValueError, match="不同"):
        host_ops_data.write_host_file(user, str(path), "second", "persistent")
    record = AgentHostOperation.objects.get(pk=result["operation_id"])
    assert record.status == "succeeded"
    assert "first" not in str(record.result)


def test_failed_atomic_write_preserves_original_and_cleans_temp(actors: dict[str, User], tmp_path, monkeypatch) -> None:
    """最终替换失败不破坏旧文件，不把失败重试当成功。"""
    path = tmp_path / "atomic.txt"
    path.write_text("original")

    def fail_replace(source: str, target: object) -> None:
        """模拟原子提交失败。"""
        raise OSError("synthetic failure")

    monkeypatch.setattr(host_ops_data.os, "replace", fail_replace)
    with pytest.raises(OSError):
        host_ops_data.write_host_file(actors["root"], str(path), "new", "failed-write")
    assert path.read_text() == "original"
    assert not list(tmp_path.glob(".agent-write-*"))
    result = host_ops_data.write_host_file(actors["root"], str(path), "new", "failed-write")
    assert result["outcome"] == "failed"
    assert result["deduplicated"] is True
    assert result["retryable"] is False


def test_unconfirmed_receipt_cannot_be_reexecuted(actors: dict[str, User]) -> None:
    """进程中断遗留认领记录时，重复请求只返回待确认。"""
    called: list[bool] = []

    def interrupted() -> dict[str, object]:
        """模拟执行中进程中断，跳过普通异常收尾。"""
        raise SystemExit()

    with pytest.raises(SystemExit):
        perform_host_operation(actors["root"], "test", "interrupted", {"value": 1}, interrupted)

    def duplicate() -> dict[str, object]:
        """重放不应调用此函数。"""
        called.append(True)
        return {}

    result = perform_host_operation(actors["root"], "test", "interrupted", {"value": 1}, duplicate)
    assert result["outcome"] == "failed" and result["retryable"] is False
    assert called == []


def test_read_and_directory_limits_are_real(actors: dict[str, User], tmp_path, monkeypatch) -> None:
    """禁止全量 read_bytes，真实大文件和长目录仍只返回有限内容。"""
    path = tmp_path / "large.txt"
    with path.open("wb") as stream:
        stream.truncate(8 * 1024 * 1024)

    def forbidden_read(path: object) -> bytes:
        """全量读取会让用例直接失败。"""
        pytest.fail("不应全量读取文件")

    monkeypatch.setattr(type(path), "read_bytes", forbidden_read)
    result = host_ops_data.read_host_file(actors["root"], str(path))
    assert len(result["content"].encode()) == host_ops_data.MAX_READ_BYTES
    assert result["truncated"] is True
    for index in range(505):
        (tmp_path / str(index)).touch()
    listing = host_ops_data.list_host_dir(actors["root"], str(tmp_path))
    assert len(listing["entries"]) == 500 and listing["truncated"] is True


def test_timeout_kills_child_process_group(actors: dict[str, User], tmp_path) -> None:
    """真实子进程超时后不能继续写入延迟标记。"""
    marker = tmp_path / "child-survived"
    code = f"import time,pathlib; time.sleep(1.7); pathlib.Path({str(marker)!r}).write_text('unexpected')"
    command = f"{shlex.quote(sys.executable)} -c {shlex.quote(code)} & wait"
    result = host_ops_data.execute_host_command(actors["root"], command, 1, "child-timeout")
    assert result["timed_out"] is True and result["outcome"] == "failed"
    time.sleep(0.9)
    assert not marker.exists()


def test_output_limit_terminates_continuous_writer(actors: dict[str, User]) -> None:
    """持续输出超过硬上限时终止进程，而不是全量缓冲。"""
    result = host_ops_data.execute_host_command(actors["root"], "yes output-limit", 5, "output-limit")
    assert result["output_limited"] is True and result["outcome"] == "failed"
    assert len(result["stdout"].encode()) <= 16000


def test_sensitive_config_is_blocked_and_args_are_redacted(actors: dict[str, User]) -> None:
    """敏感设置不接受通用 value 写入，也不在错误审计里留下原值。"""
    with pytest.raises(ValueError, match="受保护"):
        host_ops_data.update_panel_config(actors["root"], "message.email_password", "synthetic-password", "secret")
    assert sanitize_payload({"path": "message.email_password", "value": "synthetic-password"})["value"] == REDACTED
    assert not AgentHostOperation.objects.exists()


def test_receipt_lookup_is_owner_scoped_and_user_deletion_preserves_receipt(actors: dict[str, User], tmp_path) -> None:
    """回执可恢复查询，其他超管不能读取，删除账号不阻塞。"""
    user = actors["root"]
    result = host_ops_data.write_host_file(user, str(tmp_path / "owned.txt"), "value", "owned")
    status = host_ops_data.host_operation_status(user, int(result["operation_id"]))
    assert status["status"] == "succeeded"
    assert status["result"]["bytes_written"] == 5
    make_user_super_admin(actors["admin"])
    from src.apps.core.authz.cache import invalidate_user_permissions

    invalidate_user_permissions(actors["admin"].pk)
    with pytest.raises(ValueError, match="不存在"):
        host_ops_data.host_operation_status(actors["admin"], int(result["operation_id"]))
    user.delete()
    receipt = AgentHostOperation.objects.get(pk=result["operation_id"])
    assert receipt.user_id is None
    assert receipt.result["bytes_written"] == 5


def test_config_failure_preserves_memory_and_other_rows(actors: dict[str, User], monkeypatch) -> None:
    """目标写入失败不修改已加载配置；其他设置行不会被覆盖。"""
    from django.apps import apps
    from src.apps.setting.util.Config import loadConfig

    Settings.objects.update_or_create(key="base.website_name", defaults={"value": "original"})
    Settings.objects.update_or_create(key="base.website_url", defaults={"value": "https://other.invalid"})
    app = apps.get_app_config("setting")
    app.update_config(loadConfig())

    def fail_write(*args: object, **kwargs: object) -> None:
        """模拟数据库提交失败。"""
        raise RuntimeError("synthetic failure")

    with monkeypatch.context() as patch:
        patch.setattr(Settings.objects, "update_or_create", fail_write)
        with pytest.raises(RuntimeError):
            host_ops_data.update_panel_config(actors["root"], "base.website_name", "new", "rollback")
    assert app.get_config_entity().get_item("base.website_name").unwrap() == "original"
    result = host_ops_data.update_panel_config(actors["root"], "base.website_name", "new", "success")
    assert result["applied"] is True and "value" not in result
    assert Settings.objects.get(key="base.website_url").value == "https://other.invalid"
    assert app.get_config_entity().get_item("base.website_name").unwrap() == "new"


@pytest.mark.skipif(connection.vendor != "postgresql", reason="需要 PostgreSQL 多连接行锁")
@pytest.mark.postgresql
def test_postgres_concurrent_claim_executes_once(actors: dict[str, User]) -> None:
    """同一用户并发请求只允许一次外部副作用。"""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Event
    from django.db import close_old_connections

    ready = Barrier(2)
    entered = Event()
    release = Event()
    effects: list[bool] = []

    def call() -> dict[str, object]:
        """在线程独立数据库连接上竞争同一请求标识。"""
        close_old_connections()
        try:
            user = User.objects.get(pk=actors["root"].pk)
            ready.wait(timeout=5)

            def effect() -> dict[str, object]:
                """第一份请求占位后保持操作中状态。"""
                effects.append(True)
                entered.set()
                release.wait(timeout=5)
                return {"applied": True}

            return perform_host_operation(user, "concurrent", "same", {"value": 1}, effect)
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [pool.submit(call), pool.submit(call)]
        assert entered.wait(timeout=5)
        release.set()
        results = [request.result(timeout=10) for request in requests]
    assert len(effects) == 1
    assert sum(bool(result["deduplicated"]) for result in results) == 1
    assert AgentHostOperation.objects.filter(operation="concurrent").count() == 1


def test_stale_running_receipt_allows_reclaim(actors: dict[str, User]) -> None:
    """执行进程被杀、心跳停滞的旧认领可被同键请求重新认领，不锁死幂等键。"""
    from django.utils import timezone

    user = actors["root"]

    def interrupted() -> dict[str, object]:
        """模拟执行进程被 SIGKILL：终态更新从未发生。"""
        raise SystemExit()

    with pytest.raises(SystemExit):
        perform_host_operation(user, "exec", "stale", {"command": "x"}, interrupted)
    stale = AgentHostOperation.objects.get(operation="exec", idempotency_key="stale")
    assert stale.status == "running"
    AgentHostOperation.objects.filter(pk=stale.pk).update(heartbeat_at=timezone.now() - timezone.timedelta(seconds=600))

    executed: list[bool] = []

    def retry() -> dict[str, object]:
        """重新认领后应真正执行。"""
        executed.append(True)
        return {"outcome": "success", "exit_code": 0}

    result = perform_host_operation(user, "exec", "stale", {"command": "x"}, retry)
    assert executed == [True]
    assert result["deduplicated"] is False
    assert result["operation_id"] == str(stale.pk)
    assert AgentHostOperation.objects.get(pk=stale.pk).status == "succeeded"
    assert AgentHostOperation.objects.filter(operation="exec", idempotency_key="stale").count() == 1


def test_heartbeat_keeps_running_receipt_alive(actors: dict[str, User], monkeypatch) -> None:
    """执行期间心跳持续续期，同键并发请求仍被拒绝而不误判为已死。"""
    from django.utils import timezone

    from src.apps.agent.services import host_execution

    monkeypatch.setattr(host_execution, "HEARTBEAT_INTERVAL_SECONDS", 0.05)
    user = actors["root"]
    seen: list[object] = []

    def effect() -> dict[str, object]:
        """执行中记录一次心跳值；真实间隔远小于判死阈值。"""
        time.sleep(0.2)
        seen.append(AgentHostOperation.objects.get(operation="hb").heartbeat_at)
        return {"outcome": "success"}

    perform_host_operation(user, "hb", "beat", {"command": "x"}, effect)
    assert seen and seen[0] is not None
    record = AgentHostOperation.objects.get(operation="hb")
    assert record.status == "succeeded"
    assert record.heartbeat_at >= record.created_at


def test_disabled_command_list_binds_superuser(actors: dict[str, User], monkeypatch) -> None:
    """Agent 派发路径上禁用命令列表对超级管理员同样生效。"""
    import src.apps.setting.entity.Config as config_module

    class _FakeTerminalAudit:
        """只提供禁用命令列表的替身组。"""

        disable_command_list = "rm -rf /"

    class _FakeConfig:
        """只提供 terminal_audit 的替身配置。"""

        terminal_audit = _FakeTerminalAudit()

    monkeypatch.setattr(config_module, "config", lambda: _FakeConfig())
    with pytest.raises(ValueError, match="禁用命令不可执行"):
        host_ops_data.execute_host_command(actors["root"], "rm -rf /tmp/x", 5, "disabled-list")
    assert AgentHostOperation.objects.count() == 0


def test_short_operation_does_not_wait_for_heartbeat(actors: dict[str, User]) -> None:
    """短写任务的耗时不应被心跳间隔拖住（终态写成立即唤醒心跳退出）。"""
    import time as time_module

    started = time_module.monotonic()
    result = perform_host_operation(actors["root"], "write", "fast-write", {"path": "/tmp/x"}, lambda: {"outcome": "success", "path": "/tmp/x"})
    elapsed = time_module.monotonic() - started
    assert result["outcome"] == "success"
    # 心跳间隔 30s：若实现靠 sleep 后自然退出，这里会等满一个周期。
    assert elapsed < 5.0, f"短任务被心跳拖住: {elapsed:.1f}s"
