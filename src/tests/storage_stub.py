"""测试注入存储替身的统一入口。

``StoragePortAdapter`` 的对象操作统一经 ``util.s3Utils`` 门面分流（S3 与本地
降级两种模式），门面才是生产调用路径。存量测试曾直接 patch 内部的
``_client`` / ``_presign_client``，而未覆盖 ``_s3``，于是断言永远看不到替身被
调用，或反之重复注入三处。

本模块集中说明要注入哪几条路径，避免各测试各写一份不完整的 patch。
"""
from __future__ import annotations

import pytest

__all__ = ['install_storage_stub']


def install_storage_stub(monkeypatch: pytest.MonkeyPatch, stub: object) -> None:
    """把 *stub* 注入 ``StoragePortAdapter`` 的全部对象存储出口。

    三条路径都要覆盖：``_s3`` 是生产门面（读写删与预签名都经它分流），
    ``_client`` 与 ``_presign_client`` 仍被部分旧路径直接取用。只覆盖其中一条
    会让注入在多数断言里失效。

    Args:
        monkeypatch: pytest 的 monkeypatch 夹具。
        stub: 暴露门面方法的替身对象（``read_file_from_s3`` / ``delete_file_from_s3``
            / ``get_presigned_url`` / ``get_s3_object_info`` / ``open_s3_read_stream``
            等，按被测路径取舍）。
    """
    from src.apps.plugin.core.port_adapters import StoragePortAdapter

    monkeypatch.setattr(StoragePortAdapter, '_s3', lambda self: stub)
    monkeypatch.setattr(StoragePortAdapter, '_client', lambda self: stub)
    monkeypatch.setattr(StoragePortAdapter, '_presign_client', lambda self: stub)
