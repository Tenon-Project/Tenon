"""IPMI 电源操作运行时：在隔离子进程中执行 BMC 电源状态查询与开机。"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys


def run_ipmi(spec) -> dict:
    """以独立 Python 子进程执行一次 IPMI 操作并返回结构化结果。

    Args:
        spec: IPMI 操作规格（BMC 主机、凭据、端口、动作、超时与内网放行标记）。

    Returns:
        含 ok/available/error_code/power_state 等键的结果字典；超时或输出
        非法时返回带错误码的失败结果。

    Raises:
        ValueError: 序列化后的请求载荷超过 16 KiB 上限时。
    """
    payload = json.dumps({"host": spec.bmc_host, "username": spec.username, "password": spec.password, "port": spec.port, "action": spec.action, "allow_private": spec.allow_private_network}, ensure_ascii=True)
    if len(payload.encode()) > 16384:
        raise ValueError("IPMI 请求超过上限")
    try:
        process = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve())], input=payload, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=spec.timeout_seconds, env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}, check=False)
    except subprocess.TimeoutExpired:
        return {"ok": False, "available": True, "error_code": "ipmi_timeout", "power_state": "unknown", "error_message": "IPMI 操作超时"}
    try:
        result = json.loads(process.stdout)
        if type(result) is not dict or set(result) != {"ok", "available", "error_code", "power_state"}:
            raise ValueError()
        return result
    except (ValueError, TypeError):
        return {"ok": False, "available": True, "error_code": "ipmi_error", "power_state": "unknown", "error_message": "IPMI 操作失败"}


def main() -> None:
    """子进程入口：从 stdin 读取请求、执行 IPMI 操作并把 JSON 结果写回 stdout。"""
    result = {"ok": False, "available": True, "error_code": "ipmi_error", "power_state": "unknown"}
    output = sys.stdout
    with open(os.devnull, "w") as discard, contextlib.redirect_stdout(discard), contextlib.redirect_stderr(discard):
        try:
            request = json.loads(sys.stdin.buffer.read(16385))
            if type(request) is not dict or set(request) != {"host", "username", "password", "port", "action", "allow_private"} or request["action"] not in {"status", "on"} or type(request["allow_private"]) is not bool:
                raise ValueError()
            addresses = socket.getaddrinfo(request["host"], request["port"], type=socket.SOCK_DGRAM)
            parsed = [ipaddress.ip_address(item[4][0]) for item in addresses]
            ips = sorted({str(ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip) for ip in parsed})
            if not ips:
                raise ValueError()
            from pyghmi.ipmi.command import Command
            command = Command(bmc=ips[0], userid=request["username"], password=request["password"], port=request["port"], keepalive=False)
            response = command.get_power() if request["action"] == "status" else command.set_power("on", wait=False)
            state = response.get("powerstate", response.get("pendingpowerstate", "unknown")) if type(response) is dict else "unknown"
            result = {"ok": True, "available": True, "error_code": "", "power_state": state if state in {"on", "off"} else "unknown"}
        except ImportError:
            result["available"], result["error_code"] = False, "capability_unavailable"
        except Exception:
            pass
    output.write(json.dumps(result))


if __name__ == "__main__":
    main()
