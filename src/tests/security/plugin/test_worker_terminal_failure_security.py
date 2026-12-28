"""Worker 终态失败处理器的属主固定与清理原子性测试。"""

from __future__ import annotations

import pytest


def test_terminal_failure_handler_owner_is_fixed_and_cleanup_is_atomic():
    """终态失败处理器属主固定，他人无法覆盖，注销按期望处理器原子执行。"""
    from src.apps.workers.task_queue import (
        get_terminal_failure_handler,
        register_handler,
        register_terminal_failure_handler,
        unregister_handler,
    )

    task_type = "security.worker_terminal_failure"

    def handler(_payload):
        """占位任务处理器，用于验证属主注销。"""
        return None

    def terminal_handler(_payload, _failure):
        """占位终态失败处理器。"""
        return None

    register_handler(task_type, handler, owner="owner-plugin")
    try:
        with pytest.raises(PermissionError, match="owner differs"):
            register_terminal_failure_handler(
                task_type,
                terminal_handler,
                owner="attacker-plugin",
            )
        register_terminal_failure_handler(
            task_type,
            terminal_handler,
            owner="owner-plugin",
        )
        assert get_terminal_failure_handler(task_type) is terminal_handler
    finally:
        assert unregister_handler(task_type, expected_handler=handler) is True

    assert get_terminal_failure_handler(task_type) is None


def test_worker_terminal_failure_is_a_release_security_matrix_gate():
    """Worker 终态失败上下文属于发布前安全检查矩阵条目。"""
    from scripts.generate_security_matrix import security_matrix

    assert "plugin_workers.terminal_failure_context" in {
        str(item["id"]) for item in security_matrix()
    }
