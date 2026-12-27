"""节点安装修复命令的纯策略层。

保持在 node_manager 域内且不导入 Django，使其既可由 Worker 服务复用，也可在
不启动 ORM 的情况下进行安全策略回归测试。
"""
from __future__ import annotations

import re
import shlex

from src.plugin_sdk.errors import PluginPermissionError, PluginValidationError


_NODE_ROOT = "/opt/tenon-node"
_NODE_ROOTS = ("/opt/node-client", "/opt/tenon-node")
_ALLOWED_BINARIES = frozenset({
    "systemctl", "pip", "pip3", "rm", "mkdir", "chown", "chmod",
    "journalctl", "cat", "ls", "python3", "python",
})
_SHELL_METACHARS = re.compile(r"[;&|`$<>\n\r]|\\\n|\$\(|\$\{|\beval\b|\bbase64\b")


def _matches_prefix(token: str, prefixes: tuple[str, ...]) -> bool:
    """判断 token 是否以任一前缀开头。"""
    return any(token.startswith(prefix) for prefix in prefixes)


def _is_safe_path_token(token: str) -> bool:
    """判断路径 token 是否落在允许的节点目录与服务文件白名单内且不含 ``..``。"""
    if ".." in token:
        return False
    return _matches_prefix(
        token,
        (
            "/opt/node-client",
            "/opt/node-client/",
            _NODE_ROOT,
            f"{_NODE_ROOT}/",
            "/etc/systemd/system/node-client.service",
            "/etc/systemd/system/sm-agent.service",
            "/var/log/node-client/",
            "/var/log/tenon-node/",
        ),
    )


def _is_safe_pip_token(token: str) -> bool:
    """判断 pip token 是否在允许的重装参数与包名白名单内。"""
    return token in {"--force-reinstall", "--no-deps", "tenon-node", "node-client"}


def _is_safe_service_name(token: str) -> bool:
    """判断服务名是否属于允许的节点服务名白名单。"""
    return token in {"node-client", "sm-agent", "tenon-node"}


def _is_safe_cleanup_path(token: str) -> bool:
    """判断清理路径是否位于节点根目录下的 logs/cache 子目录且不含 ``..``。"""
    return (
        token.startswith(tuple(f"{root}/{sub}/" for root in _NODE_ROOTS for sub in ("logs", "cache")))
        and ".." not in token
    )


_COMMAND_ALLOWLIST = (
    (
        re.compile(r"^systemctl\s+(restart|start|stop|status|daemon-reload)\b"),
        lambda tokens: all(t == "daemon-reload" or _is_safe_service_name(t) for t in tokens[2:]),
    ),
    (re.compile(r"^journalctl\s+"), lambda tokens: all("/" not in t or _is_safe_path_token(t) for t in tokens[1:])),
    (re.compile(r"^pip3?\s+install\b"), lambda tokens: all(_is_safe_pip_token(t) for t in tokens[2:])),
    (re.compile(r"^rm\s+-rf\b"), lambda tokens: all(_is_safe_cleanup_path(t) or t == "-rf" for t in tokens[1:])),
    (re.compile(r"^mkdir\s+-p\b"), lambda tokens: all(_is_safe_path_token(t) or t == "-p" for t in tokens[1:])),
    (re.compile(r"^chown\s+-R\b"), lambda tokens: all(t in {"-R", "smagent:smagent"} or _is_safe_path_token(t) for t in tokens[1:])),
    (re.compile(r"^chmod\s+"), lambda tokens: all(re.match(r"^[0-7]{3,4}$", t) or t in {"/etc/systemd/system/node-client.service", "/etc/systemd/system/sm-agent.service"} for t in tokens[1:])),
    (re.compile(r"^(cat|ls)\s+"), lambda tokens: all(_is_safe_path_token(t) for t in tokens[1:])),
    (re.compile(r"^python3?\s+--version\d?\b"), lambda tokens: all(t.startswith("--version") for t in tokens[1:])),
)


def validate_repair_command(command: str) -> None:
    """验证完整的受控命令；绝不插值插件传入的动态参数。"""
    command = str(command or "").strip()
    if not command:
        raise PluginValidationError("修复命令不能为空")
    if len(command) > 4096 or _SHELL_METACHARS.search(command):
        raise PluginValidationError("修复命令包含禁止的 shell 语法")
    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        raise PluginValidationError("修复命令语法非法") from exc
    if not tokens or tokens[0] not in _ALLOWED_BINARIES:
        raise PluginPermissionError("修复命令未获白名单授权")
    for pattern, predicate in _COMMAND_ALLOWLIST:
        if pattern.match(command):
            if predicate(tokens):
                return
            raise PluginPermissionError("修复命令参数超出白名单")
    raise PluginPermissionError("修复命令未命中白名单")


__all__ = ["validate_repair_command"]
