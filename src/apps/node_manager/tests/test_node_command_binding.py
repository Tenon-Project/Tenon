"""NodeCommandBus 通道事件名 ↔ node_client consumer 绑定一致性回归。

Channels 按 ``event[type]``（``.`` 换成 ``_`` 后）找 node_client consumer
的同名方法（``channels.consumer.ApplicationCommunicator.dispatch``：
``getattr(self, get_handler_name(message), None)`` 为 None 即抛
``ValueError``），找不到会直接杀死该节点 WS 连接。历史上三处把
「协议 action 名 / 不存在的名字」当成了通道事件名
（``process_list:start`` / ``node.action`` / ``node_shell``），
导致「触发一次即断连」。

本模块固定两个回归面：
1. 已知派发点（control/process、插件 NodeActionPort、agent dev shell）
   使用的 event_type 必须是 node_client consumer 上真实绑定的方法名；
2. 通道事件 ``type`` 本身含冒号 / 缺绑定 ⇒ dispatch 必抛 ValueError。
"""
from __future__ import annotations

import inspect
import unittest

import django

from src.apps.node_manager.node_client.consumer import node_client


def _dispatch_handler_name(event_type: str) -> object:
    """按 Channels ``dispatch`` 的判定路径解析通道事件名对应的 handler。"""
    from channels.consumer import get_handler_name

    handler_name = get_handler_name({"type": event_type})
    return getattr(node_client, handler_name, None)


class NodeCommandBindingTests(django.test.TestCase):
    """派发点 channel event 名必须对应 node_client consumer 绑定方法。"""

    def test_known_dispatch_sites_use_bound_event_types(self) -> None:
        """三个已修复的派发点用的 event_type 都在 consumer 上有绑定。"""
        bound = (
            "start_get_process_list",  # control/process.py get_process_list
            "send.message",            # 插件 NodeActionPort / agent dev shell
            "file_manager_action",     # agent 文件操作（对照项）
            "docker_action",           # agent docker 操作（对照项）
        )
        for event_type in bound:
            with self.subTest(event_type=event_type):
                handler = _dispatch_handler_name(event_type)
                self.assertIsNotNone(
                    handler,
                    f"通道事件 {event_type!r} 在 node_client consumer 上无绑定，"
                    f"dispatch 会抛 ValueError 杀节点连接",
                )
                self.assertTrue(inspect.iscoroutinefunction(handler))

    def test_legacy_event_names_would_kill_connection(self) -> None:
        """历史三个坏名按 dispatch 路径解析都取不到 handler（应抛 ValueError）。"""
        for legacy in ("process_list:start", "node_shell", "node.action"):
            self.assertIsNone(
                _dispatch_handler_name(legacy),
                f"{legacy!r} 若还能解析到 handler，说明绑定表回滚了",
            )

    def test_process_list_handler_signature_accepts_event(self) -> None:
        """start_get_process_list 接受 (consumer, event) —— 带 payload 的
        通道事件由 communicator 额外传入实例自身，缺第二参会 TypeError。"""
        import src.apps.node_manager.node_client.process as process_module

        fn = process_module.start_get_process_list
        self.assertTrue(inspect.iscoroutinefunction(fn))
        params = list(inspect.signature(fn).parameters)
        self.assertEqual(params[:2], ["consumer", "event"],
                         "通道事件 handler 必须接受 (consumer, event) 两参")


if __name__ == "__main__":
    unittest.main()
