"""API 负载驱动器：以真实 HTTP 请求持续打 Panel，不抓包（抓包在 Panel 进程内）。

与 scripts/capture_runserver.py 配套：Panel 进程负责记录 SQL，本进程只制造
真实中间件栈负载（认证、权限、serializer、分页计数）。覆盖节点列表/详情/
仪表盘、Agent 会话列表、审计、设置等读路径。

用法：

    API_LOAD_SECONDS=180 python3 scripts/api_load_driver.py
"""

from __future__ import annotations

import os
import sys
import threading
import time

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django

django.setup()

import src.util.logger  # noqa: F401,E402

from src.util.logger import Log  # noqa: E402

Log.remove()
Log.add(sys.stderr, level="CRITICAL")

LOAD_SECONDS = float(os.environ.get("API_LOAD_SECONDS", "180"))

_NODE_UUID = "ef357db2-a7fd-4ead-9663-7d35b5405767"  # lsm-load-node-1


def _login_token() -> str:
    """为验收账号签发 access token。"""
    from src.apps.user_manager.models import User
    from src.util.jwtUtils import generate_access_token

    user = User.objects.get(userName="agent_accept_admin")
    return generate_access_token(int(user.id), str(user.userName))


def _paths() -> list[str]:
    """负载请求路径（节点 + 插件 + 审计 + 设置）。"""
    return [
        "/api/nodes/?page=1&pageSize=20",
        "/api/nodes/base-list",
        f"/api/nodes/{_NODE_UUID}",
        "/api/audit/list?page=1&pageSize=20",
        "/api/setting/public",
        "/api/agent/sessions?pageSize=20",
        "/api/agent/models",
    ]


def _driver(stop_event: threading.Event, token: str, index: int) -> None:
    """单个驱动线程：轮询路径列表。"""
    from django.test import Client

    client = Client()
    auth = {"HTTP_AUTHORIZATION": f"Bearer {token}"}
    paths = _paths()
    cursor = index
    while not stop_event.is_set():
        path = paths[cursor % len(paths)]
        cursor += len(paths)
        try:
            client.get(path, **auth)
        except Exception:
            pass
        stop_event.wait(0.5)


def main() -> None:
    token = _login_token()
    stop_event = threading.Event()
    threads = [
        threading.Thread(target=_driver, args=(stop_event, token, index), name=f"load-{index}")
        for index in range(3)
    ]
    for thread in threads:
        thread.start()
    print(f"[load] 压测 {LOAD_SECONDS:.0f}s × {len(threads)} 线程 ...", flush=True)
    time.sleep(LOAD_SECONDS)
    stop_event.set()
    for thread in threads:
        thread.join(timeout=30)
    print("[load] 结束", flush=True)


if __name__ == "__main__":
    main()
