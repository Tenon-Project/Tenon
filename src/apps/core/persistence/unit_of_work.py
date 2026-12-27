"""持久化工作单元：供 service 使用的轻量事务门面，替代视图中随手开事务。"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Callable, Iterator

from django.db import transaction


class UnitOfWork:
    """服务层使用的小型事务门面，替代在视图中随手开启事务。"""

    @contextmanager
    def atomic(self) -> Iterator[None]:
        """在数据库原子事务块内执行 with 体。"""
        with transaction.atomic():
            yield

    def on_commit(self, callback: Callable[[], object]) -> None:
        """注册事务成功提交后执行的回调。"""
        transaction.on_commit(callback)


default_unit_of_work = UnitOfWork()

