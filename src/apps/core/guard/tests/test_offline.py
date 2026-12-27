"""离线确认票据测试。"""
from __future__ import annotations

import pytest

from src.apps.core.guard.confirm import offline
from src.apps.core.guard.contracts import GuardDenied

pytestmark = pytest.mark.django_db


class FakeRedis:
    """最小 Redis 客户端替身。"""

    def __init__(self) -> None:
        """初始化内存存储。"""
        self.store: dict[str, tuple[str, int | None]] = {}

    def set(self, key: str, value: str, ex: int | None = None) -> None:
        """写入并记录 TTL。"""
        self.store[key] = (value, ex)

    def get(self, key: str) -> str | None:
        """读取票据原文。"""
        item = self.store.get(key)
        return None if item is None else item[0]

    def getdel(self, key: str) -> str | None:
        """原子读取并删除。"""
        item = self.store.pop(key, None)
        return None if item is None else item[0]


def _install_fake(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    """把离线票据模块绑定到内存客户端。"""
    fake = FakeRedis()
    monkeypatch.setattr(offline, "get_redis_client", lambda **_kwargs: fake)
    return fake


def test_ticket_roundtrip_and_single_use(monkeypatch):
    """票据可读取一次，消费后重放被拒绝。"""
    fake = _install_fake(monkeypatch)
    ticket = offline.issue_ticket(guard_id="g-1", recipient_user_id=7, revision=3)
    assert fake.store
    loaded = offline.load_ticket(ticket)
    assert loaded == {
        "guard_id": "g-1",
        "recipient_user_id": 7,
        "revision": 3,
    }

    consumed = offline.consume_ticket(ticket)
    assert consumed["guard_id"] == "g-1"
    with pytest.raises(GuardDenied):
        offline.consume_ticket(ticket)


def test_ticket_expired_before_consume(monkeypatch):
    """票据过期（键不存在）后不能消费。"""
    fake = _install_fake(monkeypatch)
    ticket = offline.issue_ticket(guard_id="g-2", recipient_user_id=8, revision=1)
    fake.store.clear()

    with pytest.raises(GuardDenied):
        offline.load_ticket(ticket)
    with pytest.raises(GuardDenied):
        offline.consume_ticket(ticket)


def test_ticket_payload_must_be_json_object(monkeypatch):
    """非法票据内容被拒绝，不向下游传递。"""
    fake = _install_fake(monkeypatch)
    key = f"{offline.CACHE_PREFIX_GUARD_OFFLINE_TICKET}broken"
    fake.store[key] = ("[1, 2]", None)

    with pytest.raises(GuardDenied):
        offline.load_ticket("broken")


def test_ticket_degrades_when_cache_has_no_redis_client(monkeypatch):
    """缓存后端不暴露 Redis 客户端时，签发跳过且读取返回明确拒绝。"""
    from django.core.exceptions import ImproperlyConfigured

    def _unavailable(**_kwargs):
        """模拟缓存后端不暴露 Redis 客户端。"""
        raise ImproperlyConfigured("no redis client")

    monkeypatch.setattr(offline, "get_redis_client", _unavailable)
    assert offline.issue_ticket(guard_id="g-3", recipient_user_id=9, revision=1) is None
    with pytest.raises(GuardDenied, match="暂不可用"):
        offline.load_ticket("ticket")
    with pytest.raises(GuardDenied, match="暂不可用"):
        offline.consume_ticket("ticket")
