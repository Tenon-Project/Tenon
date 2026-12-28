"""E6/E8/E24/E27/E31 宿主侧基础设施与队列回归测试。"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


def test_e6_dev_compose_and_rdp_gateway_use_panel_internal():
    """开发编排与 RDP 网关应走 panel-internal 内部地址而非 django_app。"""
    root = Path(__file__).resolve().parents[2]
    dev_compose = (root / "docker-compose.dev.yml").read_text(encoding="utf-8")
    assert "http://django_app:8000" not in dev_compose
    assert "TENON_PANEL_INTERNAL_URL: http://panel-internal:8000" in dev_compose
    assert "PLUGIN_VENV_ROOT:" in dev_compose
    assert "- panel-internal" in dev_compose
    # 仅 django_app 服务应声明 panel-internal 别名，不能污染其余服务
    assert dev_compose.count("- panel-internal") == 1

    rdp_server = (root / "deploy/remote_desktop_gateway/server.js").read_text(encoding="utf-8")
    assert "http://django_app:8000" not in rdp_server
    assert "http://panel-internal:8000/api/nodes/remote-desktop/sessions/verify" in rdp_server


def test_e3_pid_host_documented():
    """部署拓扑与 Node README 必须记录 pid: host 配置要求。"""
    root = Path(__file__).resolve().parents[2]
    topology = (root / "docs/node-deployment-topology.md").read_text(encoding="utf-8")
    node_readme = (root / "node/README.md").read_text(encoding="utf-8")
    assert "pid: host" in topology and "--pid=host" in topology
    assert "--pid=host" in node_readme


def test_e27_venv_manager_records_retry_on_unexpected_exception(tmp_path):
    """venv 依赖安装遇到意外异常时应记录重试元数据而非静默失败。"""
    from src.apps.plugin.core.venv_manager import PluginVenvManager

    manager = PluginVenvManager()
    plugin_dir = tmp_path / "demo_plugin"
    plugin_dir.mkdir()
    req = plugin_dir / "requirements.txt"
    req.write_text("requests==2.32.0\n", encoding="utf-8")
    venv_dir = tmp_path / "venvs" / "demo_plugin"
    (venv_dir / "bin").mkdir(parents=True)
    (venv_dir / "bin" / "pip").write_text("#!/bin/sh\n", encoding="utf-8")

    with patch.object(manager, "has_venv", return_value=True), \
         patch.object(manager, "get_venv_dir", return_value=str(venv_dir)), \
         patch("src.apps.package_proxy.services.pip_execution.install_requirements_controlled", side_effect=OSError("boom")):
        ok, msg = manager.install_requirements(str(plugin_dir))
        # 元数据路径经 get_venv_dir 解析（e3ad2efa 起私有数据迁移到宿主数据目录）：
        # 必须在补丁生效期间读回，否则解析到默认宿主目录而非用例的 venv 目录。
        meta = manager._read_metadata(str(plugin_dir))

    assert ok is False
    assert "boom" in msg
    assert "install_retry" in meta
    assert meta["install_retry"]["after"] > 0


def test_e24_sftpgo_supervisor_stops_after_consecutive_download_failures():
    """SFTPGo 连续下载失败达到上限后应熔断并保留锁存终态。"""
    from src.apps.plugin.core.sftp_gateway import supervisor as sup_mod
    from src.apps.plugin.core.sftp_gateway.provisioning import SftpGoUnavailable
    from src.apps.plugin.core.sftp_gateway.supervisor import SftpGoSupervisor

    sup = SftpGoSupervisor(run_forever=False)
    sup._lock = MagicMock()
    sup._lock.acquire.return_value = True
    sup._lock.refresh.return_value = True
    sup._stop = MagicMock()
    sup._stop.is_set.return_value = False
    sup._stop.wait.return_value = False

    attempts = {"n": 0}
    reasons = ["download_timeout", "checksum_mismatch", "download_failed"]

    def fail_download():
        """按脚本顺序抛出不同类型的下载失败。"""
        reason = reasons[min(attempts["n"], len(reasons) - 1)]
        attempts["n"] += 1
        raise SftpGoUnavailable(reason, "failed")

    sup._run_with_lock = fail_download
    # run_forever=False 在单次失败后会退出，所以用 run_forever=True 且在 latched 循环中通过 stop 退出
    sup._run_forever = True
    waits = {"n": 0}

    def stop_on_latch(interval):
        """终态出现后让 stop 等待立即返回以退出循环。"""
        waits["n"] += 1
        if sup._terminal_status is not None:
            sup._stop.is_set.return_value = True
        return False

    sup._stop.wait.side_effect = stop_on_latch

    with patch("src.apps.plugin.core.sftp_gateway.supervisor._write_runtime_status") as write_status:
        sup._run()

    assert attempts["n"] == SftpGoSupervisor._MAX_CONSECUTIVE_DOWNLOAD_FAILURES
    assert write_status.call_count == SftpGoSupervisor._MAX_CONSECUTIVE_DOWNLOAD_FAILURES
    assert sup._terminal_status is not None
    assert sup._terminal_status.state == "unavailable"
    assert sup._terminal_status.reason == "download_failed"

    # Redis 状态过期返回 None 时，status_snapshot 仍须返回锁存的 unavailable 而非 starting
    with patch.object(sup_mod, "_SUPERVISOR", sup), \
         patch.object(sup_mod, "read_runtime_status", return_value=None), \
         patch.object(sup_mod, "sftpgo_settings", return_value={"ENABLED": True, "MODE": "embedded", "PUBLIC_PORT": 2022}), \
         patch("src.apps.plugin.core.sftp_gateway.config.s3_status", return_value=(True, "")):
        snap = sup_mod.status_snapshot()
    assert snap["available"] is False
    assert snap["reason"] == "download_failed"


def test_e8_plugin_load_failed_publishes_domain_event():
    """插件加载失败应发布脱敏的领域事件，不携带原始异常文本。"""
    from src.apps.plugin.core.manager import PluginManager

    published = []
    with patch("src.apps.core.events.bus.default_event_bus.publish", side_effect=published.append):
        PluginManager._publish_load_failed_event("training-core", RuntimeError("secret synthetic error"))

    assert len(published) == 1
    assert published[0].event_type == "plugin.load_failed"
    assert published[0].payload["plugin_id"] == "training-core"
    assert published[0].payload["reason"] == "load_error"
    assert "secret synthetic error" not in str(published[0].payload)


def test_e31_task_queue_enqueue_and_claim_reclaim_logging():
    """任务队列入队与认领应输出日志，认领时回收过期租约并告警。"""
    from src.apps.workers.task_queue import TaskQueue

    fake_redis = MagicMock()
    payload_bytes = json.dumps({"task_id": "t-1", "task_type": "demo", "payload": {}}).encode("utf-8")
    lease_bytes = (b"a" * 32) + b":" + payload_bytes
    fake_redis.eval.return_value = [lease_bytes, 2]

    with patch("src.apps.workers.task_queue._redis", return_value=fake_redis), \
         patch("src.apps.workers.task_queue.Log") as mock_log:
        task_id = TaskQueue.enqueue("plugin", "demo.task", {"x": 1})
        assert task_id
        assert any("Worker enqueue:" in str(call) for call in mock_log.info.call_args_list)

        delivery = TaskQueue.claim("plugin", timeout=1)
        assert delivery is not None
        assert delivery.task["task_id"] == "t-1"
        assert any("reclaimed 2 expired lease" in str(call) for call in mock_log.warning.call_args_list)
