"""面板宿主操作的有界读写与持久执行回执。"""
from __future__ import annotations

import os
import json
import stat
import tempfile
from itertools import islice
from pathlib import Path

from src.apps.agent.services.host_execution import bounded_host_command, perform_host_operation, require_host_admin
from src.apps.user_manager.models import User
from src.util.shell_safety import shell_fingerprint, validate_cluster_shell_command

__all__ = [
    "execute_host_command",
    "list_host_dir",
    "read_host_file",
    "restart_panel",
    "update_panel_config",
    "write_host_file",
    "host_operation_status",
]

#: 配置写入的屏蔽清单：与 `editSetting` 的防护口径一致，由设置层统一裁决。
PROTECTED_CONFIG_PATHS: frozenset[str] = frozenset()

#: 单次命令执行的最大等待秒数（工具声明 timeout_seconds 之外的双保险）。
MAX_COMMAND_TIMEOUT_SECONDS = 120

#: 单次读取文件的最大字节数（超出部分截断并标记）。
MAX_READ_BYTES = 256 * 1024

def _resolve_path(raw: str) -> Path:
    """把用户提供的路径规范化为绝对路径。

    Raises
    ------
    ValueError
        路径为空或解析出空串。
    """
    candidate = str(raw or "").strip()
    if not candidate:
        raise ValueError("必须提供文件路径")
    return Path(candidate).expanduser().resolve()


def read_host_file(user: User, path: str) -> dict[str, object]:
    """读取面板服务器上的一个文件。

    Parameters
    ----------
    path:
        绝对或相对面板工作目录的路径。

    Returns
    -------
    dict
        路径、大小、截断标记与文本内容（UTF-8 解码失败时按替换模式）。
    """
    require_host_admin(user)
    resolved = _resolve_path(path)
    if not resolved.exists():
        raise FileNotFoundError(f"文件不存在: {resolved}")
    if not resolved.is_file():
        raise ValueError(f"不是普通文件: {resolved}")
    descriptor = os.open(resolved, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("不是普通文件")
        size = info.st_size
        content = stream.read(MAX_READ_BYTES)
    return {
        "path": str(resolved),
        "size": size,
        "truncated": size > MAX_READ_BYTES,
        "content": content.decode("utf-8", errors="replace"),
    }


def write_host_file(user: User, path: str, content: str, idempotency_key: str) -> dict[str, object]:
    """写入（覆盖）面板服务器上的一个文件。

    Parameters
    ----------
    path:
        目标文件路径；父目录必须已存在（不隐式建目录，避免误写）。
    content:
        完整文件内容（覆盖语义）。
    idempotency_key:
        同一用户的相同请求只执行一次。

    Returns
    -------
    dict
        写入路径与字节数。
    """
    require_host_admin(user)
    resolved = _resolve_path(path)
    if resolved.is_dir():
        raise ValueError(f"目标是目录: {resolved}")
    payload = str(content or "").encode("utf-8")
    if len(payload) > MAX_READ_BYTES:
        raise ValueError("写入内容超出大小限制")

    def execute() -> dict[str, object]:
        """同目录临时文件完整落盘后原子替换。"""
        descriptor, temporary = tempfile.mkstemp(prefix=".agent-write-", dir=resolved.parent)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
                if resolved.exists():
                    previous = resolved.stat()
                    os.fchown(stream.fileno(), previous.st_uid, previous.st_gid)
                    os.fchmod(stream.fileno(), stat.S_IMODE(previous.st_mode))
            os.replace(temporary, resolved)
            directory = os.open(resolved.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(temporary).unlink(missing_ok=True)
        return {"path": str(resolved), "bytes_written": len(payload)}

    return perform_host_operation(user, "write", idempotency_key, {"path": str(resolved), "content": content}, execute)


def list_host_dir(user: User, path: str) -> dict[str, object]:
    """列出一个目录的直接子项（不做递归，条目有界）。"""
    require_host_admin(user)
    resolved = _resolve_path(path)
    if not resolved.is_dir():
        raise ValueError(f"不是目录: {resolved}")
    entries: list[dict[str, object]] = []
    with os.scandir(resolved) as iterator:
        for child in islice(iterator, 501):
            entries.append({"name": child.name, "type": "link" if child.is_symlink() else "dir" if child.is_dir(follow_symlinks=False) else "file", "size": child.stat(follow_symlinks=False).st_size if child.is_file(follow_symlinks=False) else None})
    return {"path": str(resolved), "entries": sorted(entries[:500], key=lambda item: str(item["name"])), "truncated": len(entries) > 500}


def execute_host_command(user: User, command: str, timeout_seconds: int, idempotency_key: str) -> dict[str, object]:
    """在面板服务器上执行一条 shell 命令。

    Parameters
    ----------
    user:
        最终用户（禁用命令列表校验按同一口径执行）。
    command:
        shell 命令原文。
    timeout_seconds:
        等待秒数（1-120，超出按 120）。
    idempotency_key:
        必填幂等键。

    Returns
    -------
    dict
        退出码、输出与指纹。超时按 exit_code=None 报告，不伪装完成。
    """
    require_host_admin(user)
    text = str(command or "").strip()
    if not text:
        raise ValueError("命令不能为空")
    # Agent 派发路径：禁用命令列表对超管同样生效（该工具唯一合法身份
    # 就是超管，沿用终端豁免等于列表失效）。
    validate_cluster_shell_command(text, user, enforce_for_agent=True)
    timeout = max(1, min(int(timeout_seconds or 30), MAX_COMMAND_TIMEOUT_SECONDS))

    def execute() -> dict[str, object]:
        """返回真实退出码和有界输出。"""
        return {**bounded_host_command(text, timeout), "command_fingerprint": shell_fingerprint(text)}

    return perform_host_operation(user, "exec", idempotency_key, {"command": text, "timeout": timeout}, execute)


def update_panel_config(user: User, path: str, value: str, idempotency_key: str) -> dict[str, object]:
    """修改一条系统配置（``section.key`` 点分路径）。

    复用设置字段校验，只更新单个数据库字段，提交后刷新内存配置。
    """
    from src.apps.core.config.registry import get_field_spec, is_sensitive
    from src.apps.setting.services.settings_writer import update_setting_value

    require_host_admin(user)
    normalized = str(path or "").strip()
    if not normalized or "." not in normalized:
        raise ValueError("配置路径必须是 section.key 形式")
    if normalized in PROTECTED_CONFIG_PATHS or is_sensitive(normalized):
        raise ValueError(f"配置项 {normalized} 受保护，不允许通过工具修改")
    if get_field_spec(normalized) is None:
        raise ValueError("配置项不存在或不可通过此工具修改")

    def execute() -> dict[str, object]:
        """原子更新目标设置，不向模型回显配置值。"""
        update_setting_value(user, normalized, value)
        return {"path": normalized, "applied": True}

    return perform_host_operation(user, "config", idempotency_key, {"path": normalized, "value": value}, execute)


def restart_panel(user: User, idempotency_key: str, reason: str) -> dict[str, object]:
    """派发面板主进程重启。

    只运行部署层明确配置的控制命令，不从共享 pid 文件选择进程。
    """
    require_host_admin(user)
    try:
        command = json.loads(os.environ.get("TENON_PANEL_RESTART_ARGV", "[]"))
    except ValueError as error:
        raise ValueError("面板重启控制命令配置无效") from error
    if not isinstance(command, list) or not command or len(command) > 32 or any(not isinstance(part, str) or not part or len(part) > 4096 for part in command) or not Path(command[0]).is_absolute():
        raise ValueError("部署环境未配置面板重启控制命令")

    def execute() -> dict[str, object]:
        """提交部署控制命令并明确区分派发与恢复确认。"""
        result = bounded_host_command(command, 10)
        return {**result, "dispatched": result.get("exit_code") == 0, "restart_verified": False, "detail": "重启控制命令已返回，面板恢复状态尚未确认"}

    return perform_host_operation(user, "restart", idempotency_key, {"command": command, "reason": reason}, execute)


def host_operation_status(user: User, operation_id: int) -> dict[str, object]:
    """读取本人持久回执，不重新执行尚未确认的副作用。"""
    from src.apps.agent.models import AgentHostOperation

    require_host_admin(user)
    record = AgentHostOperation.objects.filter(user=user, pk=operation_id).first()
    if record is None:
        raise ValueError("操作记录不存在或无权查看")
    return {
        "operation_id": str(record.pk), "operation": record.operation,
        "status": "unconfirmed" if record.status == "running" else record.status,
        "result": record.result, "retryable": False,
        "created_at": record.created_at.isoformat(),
        "finished_at": record.finished_at.isoformat() if record.finished_at else None,
    }
