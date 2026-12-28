"""验证 package_proxy 分页遵循统一的 pageSize API 约定与上限约束。"""
from types import SimpleNamespace

from src.apps.package_proxy.api.views import _page


def test_package_proxy_page_size_is_canonical_and_bounded():
    """验证分页参数解析：pageSize 规范键生效、超大值被截断、旧 page_size 键仍兼容。"""
    rows = list(range(500))
    assert _page(rows, SimpleNamespace(query_params={'page': '2', 'pageSize': '10'})) == rows[10:20]
    assert _page(rows, SimpleNamespace(query_params={'page': '1', 'pageSize': '10000'})) == rows[:200]
    assert _page(rows, SimpleNamespace(query_params={'page_size': '10'})) == rows[:50]
