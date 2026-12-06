"""TDengine 访问层包入口。

``TDengineQuery`` 改为惰性导出：本包的 ``__init__`` 会在 Django app
注册表 populate 之前执行，而 query 模块（经 degradation/fallback）引用
models，过早 import 会触发 ``AppRegistryNotReady``。需要门面时显式
``from apps.tdengine.query import TDengineQuery``。
"""

from src.apps.tdengine.client import TDengineClient, tdengine_client

__all__ = ['TDengineClient', 'tdengine_client']
