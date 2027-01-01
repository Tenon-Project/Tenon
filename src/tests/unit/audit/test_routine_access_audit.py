"""Routine request audit classification preserves operation and sensitive access."""

from types import SimpleNamespace
from unittest.mock import patch


def test_docker_catalog_and_stats_do_not_write_access_audit():
    from src.apps.node_manager.api.docker_manager import _write_docker_log

    node = SimpleNamespace(name="node", uuid="node-1")
    request = object()
    with patch("src.apps.node_manager.api.docker_manager.default_audit_publisher") as audit, patch(
        "src.apps.node_manager.api.docker_manager.get_user_id_from_request", return_value=1,
    ):
        for op in ("list", "stats", "info", "df", "version", "ps"):
            _write_docker_log(request, node, "container", op, {})
        audit.write_access_log.assert_not_called()
        audit.write_audit.assert_not_called()
        for op in ("inspect", "logs", "config"):
            _write_docker_log(request, node, "container", op, {})
        _write_docker_log(request, node, "container", "list", {}, succeeded=False)
        assert audit.write_access_log.call_count == 4
        _write_docker_log(request, node, "container", "start", {})
        audit.write_audit.assert_called_once()


def test_file_directory_navigation_keeps_content_and_write_audit():
    from src.apps.node_manager.api.file_actions import _write_file_audit

    node = SimpleNamespace(name="node", uuid="node-1")
    request = object()
    with patch("src.apps.node_manager.api.file_actions.default_audit_publisher") as audit:
        _write_file_audit(request, 1, node, "list", {"path": "/"})
        audit.write_access_log.assert_not_called()
        _write_file_audit(request, 1, node, "list", {"path": "/"}, succeeded=False)
        _write_file_audit(request, 1, node, "read", {"path": "/file"})
        assert audit.write_access_log.call_count == 2
        _write_file_audit(request, 1, node, "delete", {"path": "/file"})
        audit.write_audit.assert_called_once()
