"""install-repair-agent 的 SDK 调用边界测试。"""
from src.tests.plugin_modules import plugin_paths_for
import sys
from pathlib import Path
from src.plugin_sdk.errors import PluginPermissionError
from src.plugin_sdk.system.node_install import RepairCommandResult


PLUGIN_ROOT = plugin_paths_for(__file__).root
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from backend.hooks import invoke_operation


class _NodeInstallClient:
    """伪 node_install 客户端：记录调用参数并可注入异常。"""

    def __init__(self):
        """初始化空的调用记录与异常位。"""
        self.calls = []
        self.error = None

    def execute_repair_command(self, **kwargs):
        """记录调用参数；有注入异常时抛出，否则返回已排队的修复结果。

        Args:
            **kwargs: 修复命令的执行参数。

        Returns:
            状态为 queued 的修复命令结果。

        Raises:
            Exception: 构造时注入的异常对象。
        """
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return RepairCommandResult(
            request_id="repair-request-1",
            state="queued",
            summary="已排队",
        )


def _payload(**overrides):
    """构造合法的 Hook 调用载荷，可按需覆盖字段。

    Args:
        **overrides: 需要覆盖或新增的载荷字段。

    Returns:
        含 operation_id 与 args 的载荷字典。
    """
    payload = {
        "operation_id": "execute_ssh_command",
        "args": {
            "task_id": "install-task-1",
            "command": "systemctl restart sm-agent",
            "idempotency_key": "agent-call-0001",
        },
    }
    payload.update(overrides)
    return payload


def test_hook_submits_only_fixed_sdk_request():
    """Hook 只能向宿主提交固定形态的 SDK 请求，不得附加额外参数。"""
    client = _NodeInstallClient()

    result = invoke_operation(type("Context", (), {"node_install": client})(), _payload())

    assert result["success"] is True
    assert result["result"]["state"] == "queued"
    assert client.calls == [{
        "task_id": "install-task-1",
        "command": "systemctl restart sm-agent",
        "parameters": {},
        "idempotency_key": "agent-call-0001",
    }]


def test_hook_accepts_actor_context_from_host():
    """`actor_context` 是宿主注入的合法字段。

    宿主对 Agent 工具统一发 {operation_id, args, actor_context}；这里若把
    它判非法，插件会在真实链路里 100% 失败（宿主只发一种形态）。
    """
    client = _NodeInstallClient()

    result = invoke_operation(
        type("Context", (), {"node_install": client})(),
        _payload(actor_context={"user_id": 1, "username": "tester", "is_superuser": False}),
    )

    assert result["success"] is True
    assert client.calls[0]["task_id"] == "install-task-1"


def test_hook_rejects_unknown_fields_and_missing_required():
    """仍然拒绝未声明的字段与缺失的必填字段。"""
    ctx = type("Context", (), {"node_install": _NodeInstallClient()})()

    assert invoke_operation(ctx, _payload(legacy_field="x")) == {
        "success": False, "error": "invalid_args", "message": "操作载荷字段无效",
    }
    broken = _payload()
    broken.pop("operation_id")
    assert invoke_operation(ctx, broken) == {
        "success": False, "error": "invalid_args", "message": "操作载荷字段无效",
    }


def test_hook_returns_stable_host_rejection():
    """宿主拒绝（如缺少已审批委托）时必须透传稳定的错误码。"""
    client = _NodeInstallClient()
    client.error = PluginPermissionError("缺少已审批委托")

    result = invoke_operation(type("Context", (), {"node_install": client})(), _payload())

    assert result["success"] is False
    assert result["error"] == "PLUGIN_PERMISSION_DENIED"
