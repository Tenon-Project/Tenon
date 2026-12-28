"""旧版 Channels node_client WS 路由与消费者已彻底移除的边界断言。"""
from __future__ import annotations

from pathlib import Path


def test_legacy_node_client_ws_removed_and_routing_clean():
    """旧版 node_client/control 消费者文件与路由引用必须已彻底移除。"""
    repo_root = Path(__file__).resolve().parents[4]
    assert not (repo_root / "src/apps/node_manager/node_client/lifecycle.py").exists()
    assert not (repo_root / "src/apps/node_manager/node_client/consumer.py").exists()
    assert not (repo_root / "src/apps/node_manager/control/consumer.py").exists()
    routing_src = (repo_root / "Tenon/routing.py").read_text(encoding="utf-8")
    assert "node_client" not in routing_src
    assert "node_control" not in routing_src
    assert "ws/node/" not in routing_src
