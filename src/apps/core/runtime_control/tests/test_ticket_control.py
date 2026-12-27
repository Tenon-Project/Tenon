"""Runtime 票据控制服务单元测试：验证票据签发时读取 Django settings 的最新值。"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings


def test_default_ticket_service_reads_django_runtime_settings_at_issue_time():
    """测试覆盖 settings override，防止导入时冻结 Runtime 票据配置。"""
    from src.apps.core.runtime_control.ticket_control import default_runtime_ticket_service

    private_key = object()
    with override_settings(
        RUNTIME_TICKET_KEY_ID="runtime-control-test-key",
        RUNTIME_TICKET_PRIVATE_KEY_FILE="/private/tmp/runtime-control-test-key.pem",
    ):
        with patch(
            "src.apps.core.runtime_control.ticket_control.load_ticket_private_key",
            return_value=private_key,
        ) as load_key, patch(
            "src.apps.core.runtime_control.ticket_control.GatewayTicketIssuer"
        ) as ticket_issuer:
            default_runtime_ticket_service()

    load_key.assert_called_once_with("/private/tmp/runtime-control-test-key.pem")
    ticket_issuer.assert_called_once_with("runtime-control-test-key", private_key)
