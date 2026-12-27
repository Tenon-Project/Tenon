"""审计内容寻址存储的测试。

重点验证三件容易出错的事：
1. **去重真的生效**：同一段正文第二次出现时不新增存储。
2. **引用计数正确**：共享块在还有引用时不能被删，归零才删。
3. **清理真的删对象**：不是只删数据库行（那会留下孤儿对象占满磁盘）。

对象存储用内存替身，不依赖 S3存储 在线；压缩与哈希走真实实现——
那正是要验证的部分。
"""
from __future__ import annotations

import hashlib

import pytest
from django.utils import timezone

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentAuditBlock, AgentAuditRecord, AgentModelPricing
from src.apps.agent.services import audit as audit_service
from src.apps.agent.services import audit_store
from src.apps.user_manager.models import User


@pytest.fixture
def in_memory_objects(monkeypatch):
    """把对象存储替换成内存字典，并返回它以便断言。"""
    store: dict[str, bytes] = {}

    def fake_upload(object_key: str, payload: bytes) -> bool:
        """把正文写进内存字典。"""
        store[object_key] = payload
        return True

    def fake_download(object_key: str):
        """按对象键读回正文；不存在时返回 None。"""
        return store.get(object_key)

    def fake_delete(object_key: str) -> bool:
        """从内存字典删除对象。"""
        store.pop(object_key, None)
        return True

    monkeypatch.setattr(audit_store, "_upload", fake_upload)
    monkeypatch.setattr(audit_store, "_download", fake_download)
    monkeypatch.setattr(audit_store, "_delete", fake_delete)
    return store


@pytest.fixture
def user(db):
    """审计归属用户。"""
    return User.objects.create(
        userName="agent_audit_user", password="x", passwordSalt="salt-audit",
    )


@pytest.mark.django_db
def test_identical_content_is_deduplicated(in_memory_objects):
    """同一段正文两次写入只占一份存储。"""
    payload = {"messages": [{"role": "user", "content": "重复的上下文"}]}

    first = audit_store.store_block(payload)
    second = audit_store.store_block(payload)

    assert first.block.sha256 == second.block.sha256
    assert first.stored_bytes > 0
    assert second.stored_bytes == 0
    assert second.shared_bytes == first.block.compressed_bytes
    assert len(in_memory_objects) == 1
    assert AgentAuditBlock.objects.get(pk=first.block.pk).refcount == 2


@pytest.mark.django_db
def test_compression_actually_reduces_size(in_memory_objects):
    """压缩确实生效，且能还原原文。"""
    payload = "重复内容" * 2000

    result = audit_store.store_block(payload)

    assert result.block.compressed_bytes < result.block.original_bytes
    restored = audit_store.read_block(result.block.sha256)
    assert restored == payload.encode("utf-8")


@pytest.mark.django_db
def test_block_over_limit_is_rejected(in_memory_objects, monkeypatch):
    """超过单块上限时明确拒绝，不静默截断。"""
    monkeypatch.setattr(audit_store, "MAX_BLOCK_BYTES", 16)

    with pytest.raises(audit_store.BlockTooLarge):
        audit_store.store_block("x" * 64)

    assert AgentAuditBlock.objects.count() == 0


@pytest.mark.django_db
def test_upload_failure_leaves_no_row(in_memory_objects, monkeypatch):
    """上传失败不落库：避免记录指向不存在的对象。"""
    monkeypatch.setattr(audit_store, "_upload", lambda key, payload: False)

    with pytest.raises(RuntimeError):
        audit_store.store_block({"a": "b"})

    assert AgentAuditBlock.objects.count() == 0


@pytest.mark.django_db
def test_shared_block_survives_until_last_release(in_memory_objects):
    """共享块在还有引用时不能被删，引用归零才删对象。"""
    first = audit_store.store_block({"same": "content"})
    audit_store.store_block({"same": "content"})
    digest = first.block.sha256

    # 第一次释放：还有一条引用，块必须仍在。
    removed = audit_store.release_block(digest)
    assert removed is False
    assert AgentAuditBlock.objects.filter(sha256=digest).exists()
    assert len(in_memory_objects) == 1

    # 第二次释放：引用归零，块与对象都删掉。
    removed = audit_store.release_block(digest)
    assert removed is True
    assert not AgentAuditBlock.objects.filter(sha256=digest).exists()
    assert len(in_memory_objects) == 0


@pytest.mark.django_db
def test_release_unknown_block_is_safe():
    """释放不存在的块不报错（幂等）。"""
    assert audit_store.release_block("0" * 64) is False


@pytest.mark.django_db
def test_record_request_links_activity_and_tracks_bytes(in_memory_objects, user):
    """审计记录与用量 1:1，并统计新增存储与去重收益。"""
    activity = repo.create_activity(
        user=user, provider_key="p", model_name="m", input_tokens=10, output_tokens=5,
    )

    result = audit_service.record_request(
        activity=activity,
        request_body={"messages": [{"role": "user", "content": "hi"}]},
        response_body={"content": "hello"},
        request_id="req-1",
    )

    assert result.complete is True
    assert result.stored_bytes > 0
    assert result.shared_bytes == 0
    record = AgentAuditRecord.objects.get(pk=result.record.pk)
    assert len(record.request_blocks) == 1
    assert len(record.response_blocks) == 1
    assert record.request_bytes > 0
    assert record.retention_expires_at is not None


@pytest.mark.django_db
def test_second_request_with_same_history_mostly_shares(in_memory_objects, user):
    """累积上下文第二次出现时几乎不再新增存储。"""
    history = {"messages": [{"role": "user", "content": "同样的历史"}]}
    first_activity = repo.create_activity(user=user, provider_key="p", model_name="m")
    second_activity = repo.create_activity(user=user, provider_key="p", model_name="m")

    first = audit_service.record_request(
        activity=first_activity, request_body=history, response_body="回答一", request_id="r1",
    )
    second = audit_service.record_request(
        activity=second_activity, request_body=history, response_body="回答一", request_id="r2",
    )

    assert second.stored_bytes == 0
    assert second.shared_bytes > 0
    assert second.shared_bytes == first.stored_bytes


@pytest.mark.django_db
def test_request_body_is_sanitized_before_storage(in_memory_objects, user):
    """正文里的凭据在落块前就被替换。"""
    activity = repo.create_activity(user=user, provider_key="p", model_name="m")

    result = audit_service.record_request(
        activity=activity,
        request_body={
            "messages": [{"role": "user", "content": "用 sk-abcdefghijklmnopqrstuvwxyz123456 调接口"}],
            "api_key": "sk-should-be-redacted",
        },
        response_body="ok",
        request_id="r-secret",
    )

    digest = result.record.request_blocks[0]
    raw = audit_store.read_block(digest)
    assert raw is not None
    text = raw.decode("utf-8")
    assert "sk-should-be-redacted" not in text
    assert "***REDACTED***" in text
    assert "abcdefghijklmnopqrstuvwxyz123456" not in text


@pytest.mark.django_db
def test_oversized_body_marks_record_incomplete(in_memory_objects, user, monkeypatch):
    """正文超限时记录仍写入，但标记为不完整。

    直接丢弃整条记录会让"发生过这次请求"这一事实消失，比正文不全更严重。
    """
    monkeypatch.setattr(audit_store, "MAX_BLOCK_BYTES", 8)
    activity = repo.create_activity(user=user, provider_key="p", model_name="m")

    result = audit_service.record_request(
        activity=activity,
        request_body="x" * 100,
        response_body="ok",
        request_id="r-big",
    )

    assert result.complete is False
    assert result.record.request_blocks == []
    assert AgentAuditRecord.objects.filter(pk=result.record.pk).exists()


@pytest.mark.django_db
def test_purge_expired_deletes_records_and_objects(in_memory_objects, user):
    """按保留期清理：记录删除、块引用释放、对象真的删掉。"""
    activity = repo.create_activity(user=user, provider_key="p", model_name="m")
    result = audit_service.record_request(
        activity=activity,
        request_body={"unique": "过期内容"},
        response_body={"unique": "过期回答"},
        request_id="r-expire",
    )
    AgentAuditRecord.objects.filter(pk=result.record.pk).update(
        retention_expires_at=timezone.now() - timezone.timedelta(days=1),
    )
    objects_before = len(in_memory_objects)
    assert objects_before == 2

    stats = audit_service.purge_expired()

    assert stats["records"] == 1
    assert stats["blocks"] == 2
    assert not AgentAuditRecord.objects.filter(pk=result.record.pk).exists()
    assert AgentAuditBlock.objects.count() == 0
    assert len(in_memory_objects) == 0


@pytest.mark.django_db
def test_purge_expired_releases_only_one_reference_of_shared(in_memory_objects, user):
    """共享块只递减引用，不删对象。"""
    shared = {"shared": "history"}
    first_activity = repo.create_activity(user=user, provider_key="p", model_name="m")
    second_activity = repo.create_activity(user=user, provider_key="p", model_name="m")
    first = audit_service.record_request(
        activity=first_activity, request_body=shared, response_body=None, request_id="r1",
    )
    audit_service.record_request(
        activity=second_activity, request_body=shared, response_body=None, request_id="r2",
    )
    digest = first.record.request_blocks[0]
    AgentAuditRecord.objects.filter(pk=first.record.pk).update(
        retention_expires_at=timezone.now() - timezone.timedelta(days=1),
    )

    audit_service.purge_expired()

    # 块仍在，引用降到 1。
    assert AgentAuditBlock.objects.filter(sha256=digest).exists()
    assert AgentAuditBlock.objects.get(sha256=digest).refcount == 1
    assert len(in_memory_objects) == 1


@pytest.mark.django_db
def test_purge_by_budget_evicts_only_unreferenced_blocks(in_memory_objects, user):
    """预算淘汰不能删掉仍被多条记录引用的块。

    这是审计的底线：正文按保留期删除，预算只在保留期内提前清理**已无主**
    的块。直接按最旧淘汰会把还被引用的正文删掉，之后的审计读取拿到
    None——正文永久丢失。
    """
    shared = {"shared": "still referenced"}
    for _ in range(3):
        activity = repo.create_activity(user=user, provider_key="p", model_name="m")
        audit_service.record_request(
            activity=activity, request_body=shared, response_body=None, request_id="r-shared",
        )
    digest = AgentAuditBlock.objects.get().sha256
    assert AgentAuditBlock.objects.get(sha256=digest).refcount == 3

    stats = audit_service.purge_by_budget(max_bytes=1)

    # 引用数 > 1，不可淘汰；且必须明确报告仍超预算而不是硬删。
    assert stats["blocks"] == 0
    assert stats["over_budget"] is True
    assert AgentAuditBlock.objects.filter(sha256=digest).exists()
    assert audit_store.read_block(digest) is not None


@pytest.mark.django_db
def test_purge_by_budget_evicts_orphaned_block(in_memory_objects):
    """引用计数为 1 的块（无有效记录引用）可以被预算清理掉。"""
    result = audit_store.store_block({"orphan": "no record points here"})
    digest = result.block.sha256
    assert AgentAuditBlock.objects.get(sha256=digest).refcount == 1

    stats = audit_service.purge_by_budget(max_bytes=1)

    assert stats["blocks"] == 1
    assert not AgentAuditBlock.objects.filter(sha256=digest).exists()
    assert len(in_memory_objects) == 0


@pytest.mark.django_db
def test_duplicate_hashes_are_released_per_storage_call(in_memory_objects, user):
    """同一记录里请求与响应内容相同时，按存储次数释放，块必须被删掉。

    请求与响应内容一致时 `store_block` 被调用两次、refcount 加了两次。
    清理若按唯一哈希去重只释放一次，块会永久留在库里（对象也不删）。
    这是本测试要钉住的口径：**存几次就释放几次**。
    """
    activity = repo.create_activity(user=user, provider_key="p", model_name="m")
    same = {"identical": "both sides"}
    result = audit_service.record_request(
        activity=activity, request_body=same, response_body=same, request_id="r-dup",
    )
    digest = result.record.request_blocks[0]
    assert result.record.request_blocks == result.record.response_blocks
    assert AgentAuditBlock.objects.get(sha256=digest).refcount == 2
    AgentAuditRecord.objects.filter(pk=result.record.pk).update(
        retention_expires_at=timezone.now() - timezone.timedelta(days=1),
    )

    stats = audit_service.purge_expired()

    assert stats["blocks"] == 1
    assert not AgentAuditBlock.objects.filter(sha256=digest).exists()
    assert len(in_memory_objects) == 0


@pytest.mark.django_db
def test_record_request_upgrades_existing_placeholder(in_memory_objects, user) -> None:
    """已存在的占位记录被升级为带正文的记录，而不是撞唯一约束失败。

    真机实测到的缺陷：`_attach_audit` 在记账时先写一条 `complete=False`
    的占位行，正文随后补写。若补写用 INSERT，就会撞 `activity_id` 的唯一
    约束——**对象存储短暂故障后这条请求的正文永久无法补写**（每次重试都
    失败）。这里验证 upsert 语义。
    """
    activity = repo.create_activity(
        user=user, provider_key="p", model_name="m", input_tokens=1, output_tokens=1,
    )
    # 先落占位（模拟 `_attach_audit` 的第一步）。
    placeholder = repo.create_audit_record(
        activity=activity, request_id=f"activity:{activity.pk}", complete=False,
    )
    assert placeholder.request_blocks == []

    # 再补写正文（模拟对象存储恢复后的那次调用）。
    result = audit_service.record_request(
        activity=activity,
        request_body={"messages": [{"role": "user", "content": "补写"}]},
        response_body={"output": "补写响应"},
        request_id=f"activity:{activity.pk}",
    )

    assert result.complete is True
    assert len(result.record.request_blocks) == 1
    assert len(result.record.response_blocks) == 1
    # 仍然是同一行（1:1 关系没被破坏），且正文真的落了块。
    assert AgentAuditRecord.objects.filter(activity=activity).count() == 1
    assert len(in_memory_objects) == 2


@pytest.mark.django_db
def test_storage_failure_keeps_placeholder_for_retry(in_memory_objects, user, monkeypatch) -> None:
    """落块失败保留占位（可重试），且不留下指向空对象的引用。

    对象存储不可用时正文确实存不下——此时必须保留"发生过这次请求"这一
    事实，并让后续补写能成功（见上一条测试）。指向不存在的块比没有块更
    糟：读侧会尝试取回一个永远取不到的对象。
    """
    activity = repo.create_activity(
        user=user, provider_key="p", model_name="m", input_tokens=1, output_tokens=1,
    )

    def _boom(_object_key: str, _payload: bytes) -> bool:
        """模拟对象存储不可用。"""
        raise RuntimeError("对象存储不可用")

    monkeypatch.setattr(audit_store, "_upload", _boom)

    result = audit_service.record_request(
        activity=activity,
        request_body={"messages": [{"role": "user", "content": "存不下的正文"}]},
        response_body={"output": "同样存不下"},
        request_id=f"activity:{activity.pk}",
    )

    assert result.complete is False
    # 记录仍在（"发生过这次请求"这一事实不能丢）。
    record = AgentAuditRecord.objects.get(activity=activity)
    assert record.request_blocks == []
    assert record.response_blocks == []
    # 没有产生任何对象。
    assert len(in_memory_objects) == 0
    # 读侧明确返回"没有正文"，而不是假装正文是空的。
    assert audit_service.read_request_body(
        user=user, activity_id=activity.pk, side="request",
    ) is None


@pytest.mark.django_db
def test_storage_usage_reports_totals(in_memory_objects):
    """存储占用统计反映真实块数。"""
    audit_store.store_block({"a": 1})
    audit_store.store_block({"b": 2})

    usage = audit_store.storage_usage()

    assert usage["blocks"] == 2
    assert usage["original_bytes"] > 0
    assert usage["compressed_bytes"] > 0


@pytest.mark.django_db
def test_usage_sink_writes_audit_body(in_memory_objects, user, monkeypatch) -> None:
    """计量出口携带的正文真的落成审计块。

    这是「正文管道」的关键接线：`governance` 的包装器在请求前/响应后捕获
    正文并放进 `UsageRecord`，`usage.record_usage` 把它交给
    `audit_service.record_request`。此前这条线断在最后一步——只写了一条
    `complete=False` 的空占位，`record_request` 零调用点。
    """
    from src.apps.core.llm.governance import UsageRecord
    from src.apps.agent.services import usage as usage_service

    session = repo.create_session(user, title="接线")
    with usage_service.usage_context(
        user_id=int(user.pk), session_id=int(session.pk), run_id=None,
    ):
        usage_service.record_usage(UsageRecord(
            provider_key="probe", model_name="probe-model", purpose="chat",
            input_tokens=12, output_tokens=7, streamed=False, latency_ms=42,
            request_body={"messages": [{"role": "user", "content": "接线正文"}]},
            response_body={"output": "已收到"},
        ))

    record = AgentAuditRecord.objects.select_related("activity").get(
        activity__user=user, activity__session_id=session.pk,
    )
    assert record.complete is True
    # 两侧正文都真的落了块（不是空占位）。
    assert len(record.request_blocks) == 1
    assert len(record.response_blocks) == 1
    assert len(in_memory_objects) == 2
    # 归属也随上下文一起落了下来（线程池里丢 contextvar 会让这里变空）。
    assert record.activity.user_id == user.pk
    assert record.activity.session_id == session.pk
    assert record.activity.input_tokens == 12


@pytest.mark.django_db
def test_usage_without_body_keeps_placeholder(in_memory_objects, user) -> None:
    """没有正文的计量（如中转流式）保留占位行，不写空块。

    "发生过这次请求"这一事实必须留住——它比正文更重要。
    """
    from src.apps.core.llm.governance import UsageRecord
    from src.apps.agent.services import usage as usage_service

    with usage_service.usage_context(user_id=int(user.pk)):
        usage_service.record_usage(UsageRecord(
            provider_key="probe", model_name="probe-model", purpose="chat",
            input_tokens=1, output_tokens=1, streamed=True, latency_ms=5,
        ))

    record = AgentAuditRecord.objects.get(activity__user=user)
    assert record.complete is False
    assert record.request_blocks == []
    assert record.response_blocks == []
    # 不写块：没有正文可写，不该凭空产生对象。
    assert len(in_memory_objects) == 0