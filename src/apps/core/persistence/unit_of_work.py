from __future__ import annotations

from contextlib import contextmanager
from typing import Callable, Iterator

from django.db import transaction


class UnitOfWork:
    """Small transaction facade used by services instead of opening ad-hoc transactions in views."""

    @contextmanager
    def atomic(self) -> Iterator[None]:
        with transaction.atomic():
            yield

    def on_commit(self, callback: Callable[[], object]) -> None:
        transaction.on_commit(callback)


default_unit_of_work = UnitOfWork()

