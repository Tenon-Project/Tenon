"""启动独立 Git Smart HTTP 数据面（uvicorn）。"""
from __future__ import annotations

from src.apps.plugin.core.git_push_gateway.config import gateway_settings


def run_gateway(*, host: str = "", port: int = 0) -> None:
    """在当前进程运行 uvicorn 数据面。

    Args:
        host: 覆盖监听地址；空串取 settings。
        port: 覆盖监听端口；0 取 settings。

    Raises:
        RuntimeError: uvicorn 未安装。
    """
    config = gateway_settings()
    try:
        import uvicorn
    except ImportError as exc:
        raise RuntimeError("Git 数据面缺少 uvicorn 依赖") from exc
    uvicorn.run(
        "src.apps.plugin.core.git_push_gateway.asgi:application",
        host=host or config.host,
        port=port or config.port,
        log_config=None,
        access_log=False,
        server_header=False,
        date_header=False,
        proxy_headers=False,
        limit_concurrency=max(16, config.max_concurrent_pushes * 4),
        timeout_keep_alive=65,
    )


__all__ = ["run_gateway"]
