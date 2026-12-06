"""Guard 迁移测试的旧表夹具。

旧审批应用已退役，但迁移命令必须能在「升级前」的库上工作。测试用影子模型
临时建出旧表，模拟存量数据库；用例结束后删除，避免污染其他测试。
"""
from __future__ import annotations

from collections.abc import Iterator

import pytest
from django.db import connection

from src.apps.core.guard.legacy_models import (
    LegacyApprovalRequest,
    LegacyApprovalReviewer,
)


@pytest.fixture
def legacy_approval_tables(db) -> Iterator[None]:
    """在当前测试库中临时创建旧审批表。"""
    with connection.schema_editor() as editor:
        editor.create_model(LegacyApprovalRequest)
        editor.create_model(LegacyApprovalReviewer)
    try:
        yield
    finally:
        with connection.schema_editor() as editor:
            editor.delete_model(LegacyApprovalReviewer)
            editor.delete_model(LegacyApprovalRequest)
