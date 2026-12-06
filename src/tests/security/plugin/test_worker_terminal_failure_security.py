from __future__ import annotations

import pytest


def test_terminal_failure_handler_owner_is_fixed_and_cleanup_is_atomic():
    from src.apps.workers.task_queue import (
        get_terminal_failure_handler,
        register_handler,
        register_terminal_failure_handler,
        unregister_handler,
    )

    task_type = "security.worker_terminal_failure"

    def handler(_payload):
        return None

    def terminal_handler(_payload, _failure):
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
    from scripts.generate_security_matrix import security_matrix

    assert "plugin_workers.terminal_failure_context" in {
        str(item["id"]) for item in security_matrix()
    }
