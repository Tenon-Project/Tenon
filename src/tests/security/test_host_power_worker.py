"""宿主电源托管（WOL/IPMI）的 worker 身份与网络出口安全测试。"""

import subprocess
import sys

import pytest

from src.apps.core.host_process.contracts import HostIpmiPowerSpec
from src.apps.core.host_process.ipmi_runtime import run_ipmi
from src.apps.plugin.core.invocation import InvocationContextManager, PluginInvocationContext
from src.plugin_sdk.host_process import HostIpmiPowerRequest, HostWolSendRequest
from src.plugin_sdk.errors import PluginPermissionError
from src.tests.security.test_host_process_security import _make_gateway


@pytest.mark.django_db
def test_power_gateway_rejects_http_foreign_workers_and_undeclared_network(tmp_path):
    """电源网关拒绝 HTTP 调用、跨插件 worker 与未声明网络出口。"""
    gateway = _make_gateway(plugin_id="power-example", plugin_dir=tmp_path / "plugin", data_dir=tmp_path / "data", permissions=("host.process.managed", "network.access"))
    for invocation in (None, PluginInvocationContext("power-example", "power-example", "plugin.route", "route", actor_user_id=1), PluginInvocationContext("other", "power-example", "plugin.worker", "worker")):
        context = InvocationContextManager(invocation) if invocation is not None else None
        if context:
            context.__enter__()
        try:
            with pytest.raises(PluginPermissionError):
                gateway.call("host.process.managed.send_wol", HostWolSendRequest("10:20:30:40:50:60"))
        finally:
            if context:
                context.__exit__(None, None, None)
    with InvocationContextManager(PluginInvocationContext("power-example", "power-example", "plugin.worker", "worker")):
        with pytest.raises(PluginPermissionError, match="网络出口"):
            gateway.call("host.process.managed.ipmi_power", HostIpmiPowerRequest("192.168.20.1", "admin", "secret", "on"))
        gateway._egress["bmc"] = {"name": "bmc", "hosts": ["192.168.10.*"], "ports": [623]}
        with pytest.raises(PluginPermissionError, match="范围"):
            gateway.call("host.process.managed.ipmi_power", HostIpmiPowerRequest("192.168.20.1", "admin", "secret", "on"))


def test_ipmi_deadline_kills_subprocess_and_keeps_credentials_off_argv(monkeypatch):
    """IPMI 到期终止子进程，且凭据不落入命令行参数。"""
    real_run = subprocess.run
    observed = []

    def sleeping_child(argv, **kwargs):
        """替身子进程：记录 argv/env 后执行长睡眠命令。"""
        observed.append((argv, kwargs["env"]))
        return real_run([sys.executable, "-c", "import time; time.sleep(30)"], **kwargs)

    monkeypatch.setattr("src.apps.core.host_process.ipmi_runtime.subprocess.run", sleeping_child)
    result = run_ipmi(HostIpmiPowerSpec("sample", "192.168.10.1", "admin", "never-argv-secret", "on", timeout_seconds=1))
    assert result["error_code"] == "ipmi_timeout"
    assert "never-argv-secret" not in repr(observed)
