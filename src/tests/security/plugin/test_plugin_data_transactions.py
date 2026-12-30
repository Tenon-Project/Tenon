"""插件数据事务的安全与生命周期测试。

覆盖事务期间的宿主数据库事务拒绝、外部副作用阻断、
延迟回调的归属绑定与合并上限、回调失败隔离、提交失败可重试，
SQLite 写锁释放，以及密钥调用被拒后的审计合并与并发原子性。
"""
from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from types import SimpleNamespace

import pytest
from django.db import InterfaceError, OperationalError

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core import data_transactions
from src.apps.plugin.core.data_transactions import (
    assert_external_side_effect_allowed,
    begin_plugin_data_transaction,
    defer_until_data_transaction_finished,
    finish_plugin_data_transaction,
    is_plugin_data_transaction_active,
)
from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
from src.apps.plugin.core.plugin_data import PluginDataGateway
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.plugin_sdk.data import DataClient, DataQuery
from src.plugin_sdk.errors import PluginConflictError, PluginQuotaError, PluginUnavailableError


@pytest.mark.django_db
def test_batch_delete_preserves_scope_versions_and_atomicity(monkeypatch):
    from django.contrib.contenttypes.models import ContentType
    from src.apps.plugin.core.data_repository import PluginDataRepository
    from src.plugin_sdk.data import RecordKey
    from src.plugin_sdk.errors import PluginNotFoundError, PluginPermissionError, PluginValidationError

    repo = PluginDataRepository(plugin_id="sample", identity=_identity(), grants=())
    grant = SimpleNamespace(name="Sample", operations=(), concurrency=SimpleNamespace(version_field=""),
                            scope=SimpleNamespace(kind="user", user_field="pk"))
    monkeypatch.setattr(repo, "_model", lambda grant: ContentType)
    keys = (RecordKey(1), RecordKey(2))
    with pytest.raises(PluginPermissionError):
        repo._delete_many(grant, keys)
    grant.operations = ("delete",)
    grant.concurrency.version_field = "version"
    with pytest.raises(PluginValidationError):
        repo._delete_many(grant, keys)
    grant.concurrency.version_field = ""
    for invalid in ((), keys * 251, ("1",)):
        with pytest.raises(PluginValidationError):
            repo._delete_many(grant, invalid)
    for pk in (1, 2):
        ContentType.objects.get_or_create(pk=pk, defaults={"app_label": "sample", "model": str(pk)})
    with pytest.raises(PluginNotFoundError):
        repo._delete_many(grant, keys)
    assert ContentType.objects.filter(pk__in=(1, 2)).count() == 2


@pytest.mark.django_db(transaction=True)
def test_locked_read_requires_owned_transaction_and_visible_projection(monkeypatch, django_assert_num_queries):
    from django.contrib.contenttypes.models import ContentType
    from src.apps.plugin.core.data_repository import PluginDataRepository
    from src.plugin_sdk.data import RecordKey, _RecordOperation
    from src.plugin_sdk.errors import PluginPermissionError, PluginValidationError

    identity = _identity()
    repo = PluginDataRepository(plugin_id="sample", identity=identity, grants=())
    grant = SimpleNamespace(name="Sample", operations=("get",), readable_fields=frozenset({"model"}),
                            concurrency=SimpleNamespace(version_field=""),
                            scope=SimpleNamespace(kind="user", user_field="pk"))
    monkeypatch.setattr(repo, "_model", lambda grant: ContentType)
    ContentType.objects.get_or_create(pk=1, defaults={"app_label": "sample", "model": "one"})
    request = _RecordOperation(RecordKey(1), select=("model",))
    with pytest.raises(PluginPermissionError):
        repo._get_for_update(grant, request)
    grant.operations = ("get", "update")
    with pytest.raises(PluginValidationError):
        repo._get_for_update(grant, request)
    begin_plugin_data_transaction("sample", identity)
    try:
        with django_assert_num_queries(1) as queries:
            record = repo._get_for_update(grant, request)
        assert "app_label" not in queries[0]["sql"]
        assert record.key == request.key and set(record.fields) == {"model"}
        assert repo._get_for_update(grant, _RecordOperation(RecordKey(2))) is None
        with pytest.raises(PluginPermissionError):
            repo._get_for_update(grant, _RecordOperation(RecordKey(1), select=("app_label",)))
    finally:
        finish_plugin_data_transaction("sample", identity, rollback=True)


def _identity():
    """构造 sample 插件的调用身份。"""
    return PluginInvocationIdentity(
        caller_plugin_id="sample", final_user_id=1, project_ids=(), invocation_id="request-1", source="event",
    )


@pytest.mark.parametrize("database_error", (InterfaceError, OperationalError))
def test_commit_connection_failure_returns_retryable_sdk_error(database_error):
    """提交阶段连接中断转为可重试错误，且不泄漏底层错误文本。"""
    from src.apps.plugin.core import plugin_data

    def lose_commit_response(plugin_id, identity, *, rollback):
        """模拟提交响应丢失并抛出数据库错误。"""
        assert plugin_id == "sample" and identity == _identity() and not rollback
        raise database_error("connection lost while finishing the transaction")

    original_finish = plugin_data.finish_plugin_data_transaction
    plugin_data.finish_plugin_data_transaction = lose_commit_response
    try:
        gateway = PluginDataGateway(plugin_id="sample", identity=_identity(), grants=())
        with pytest.raises(PluginUnavailableError) as failure:
            gateway.call("_transaction", "commit", None)

        assert failure.value.retryable
        assert "connection lost" not in str(failure.value)
    finally:
        plugin_data.finish_plugin_data_transaction = original_finish


@contextmanager
def _without_database_transaction():
    """临时屏蔽真实数据库事务，便于单独测试事务状态机。"""
    original_atomic = data_transactions.transaction.atomic
    original_connection = data_transactions.connection
    data_transactions.transaction.atomic = nullcontext
    data_transactions.connection = SimpleNamespace(in_atomic_block=False, vendor="test")
    try:
        yield
    finally:
        data_transactions.transaction.atomic = original_atomic
        data_transactions.connection = original_connection


def test_sdk_data_transaction_only_emits_fixed_begin_and_commit_operations():
    """SDK 事务只发出固定的 begin/commit 控制操作。"""
    calls = []

    class Gateway:
        """记录数据操作调用的假网关。"""

        def call_data(self, repository, operation, request):
            """记录一次数据操作。"""
            calls.append((repository, operation, request))
            return None

    client = DataClient(Gateway())
    with client.transaction() as transaction_client:
        transaction_client.repository("Record").list(DataQuery())

    assert [item[0:2] for item in calls] == [
        ("_transaction", "begin"), ("Record", "list"), ("_transaction", "commit"),
    ]


def test_capability_gateway_pins_generated_identity_for_transaction_lifetime():
    """没有调用上下文时，整个事务生命周期沿用同一份生成的身份。"""
    with _without_database_transaction():
        plugin = SimpleNamespace(
            plugin_id="sample",
            context=SimpleNamespace(capability_set=SimpleNamespace(plugin_models=())),
        )
        gateway = PluginCapabilityGateway(plugin, {"api_version": 2})
        sequence = iter(("begin-id", "unexpected-second-id"))

        def identity():
            """每次调用返回不同的 invocation id，用于检测身份漂移。"""
            return PluginInvocationIdentity(
                caller_plugin_id="sample",
                final_user_id=None,
                project_ids=(),
                invocation_id=next(sequence),
                source="worker",
            )

        gateway._trusted_invocation_identity = identity
        gateway.call_data("_transaction", "begin", None)
        assert is_plugin_data_transaction_active() is True
        gateway.call_data("_transaction", "rollback", None)
        assert is_plugin_data_transaction_active() is False


def test_external_side_effect_is_rejected_while_data_transaction_is_active():
    """数据事务期间的外部副作用一律被拒绝。"""
    gateway = PluginCapabilityGateway(SimpleNamespace(plugin_id="sample"), {"api_version": 2})
    with _without_database_transaction():
        identity = _identity()
        begin_plugin_data_transaction("sample", identity)
        try:
            assert is_plugin_data_transaction_active() is True
            with pytest.raises(PluginConflictError, match="事务"):
                assert_external_side_effect_allowed("network.request")
            with pytest.raises(PluginConflictError, match="事务"):
                gateway.call_system("users", "summaries.read", None)
            with pytest.raises(PluginConflictError, match="事务"):
                gateway.call_cache("example", "get", None)
            with pytest.raises(PluginConflictError, match="事务"):
                gateway.call("network.request")
            for operation in ("events.publish", "events.publish_strict", "plugins.call_api", "plugins.trigger_hook"):
                with pytest.raises(PluginConflictError, match="事务"):
                    asyncio.run(gateway.call_async(operation, "sample.event"))
        finally:
            finish_plugin_data_transaction("sample", identity, rollback=True)

    assert is_plugin_data_transaction_active() is False


def test_deferred_callbacks_are_owner_bound_and_merge_attempt_counts():
    """延迟回调绑定归属身份，同键回调合并计数而不替换归属者。"""
    observed = []
    with _without_database_transaction():
        identity = _identity()
        begin_plugin_data_transaction("sample", identity)
        try:
            assert defer_until_data_transaction_finished(
                "sample",
                identity,
                "same-security-fact",
                lambda count, truncated: observed.append((count, truncated)),
            ) is True
            assert defer_until_data_transaction_finished(
                "sample",
                identity,
                "same-security-fact",
                lambda _count, _truncated: pytest.fail("merged callback must not replace owner"),
            ) is True
            wrong_owner = PluginInvocationIdentity(
                caller_plugin_id="other",
                final_user_id=identity.final_user_id,
                project_ids=identity.project_ids,
                invocation_id=identity.invocation_id,
                source=identity.source,
            )
            # 其他插件冒充同一身份注册回调必须被拒绝。
            with pytest.raises(PluginConflictError, match="身份不匹配"):
                defer_until_data_transaction_finished(
                    "sample",
                    wrong_owner,
                    "wrong-owner",
                    lambda _count, _truncated: None,
                )
        finally:
            finish_plugin_data_transaction("sample", identity, rollback=True)

    assert observed == [(2, False)]


def test_deferred_callbacks_have_a_fixed_unique_callback_limit():
    """延迟回调数量受固定上限约束，超限报配额错误。"""
    with _without_database_transaction():
        identity = _identity()
        begin_plugin_data_transaction("sample", identity)
        try:
            for index in range(data_transactions.MAX_DEFERRED_CALLBACKS):
                assert defer_until_data_transaction_finished(
                    "sample",
                    identity,
                    f"callback-{index}",
                    lambda _count, _truncated: None,
                ) is True
            with pytest.raises(PluginQuotaError, match="超过上限"):
                defer_until_data_transaction_finished(
                    "sample",
                    identity,
                    "one-too-many",
                    lambda _count, _truncated: None,
                )
        finally:
            finish_plugin_data_transaction("sample", identity, rollback=True)


def test_deferred_callback_merge_count_is_saturated_and_marked_truncated():
    """合并次数达到上限后饱和并标记为已截断。"""
    observed = []
    with _without_database_transaction():
        identity = _identity()
        begin_plugin_data_transaction("sample", identity)
        try:
            for _index in range(data_transactions.MAX_DEFERRED_CALLBACK_ATTEMPTS + 5):
                defer_until_data_transaction_finished(
                    "sample",
                    identity,
                    "repeated-security-fact",
                    lambda count, truncated: observed.append((count, truncated)),
                )
        finally:
            finish_plugin_data_transaction("sample", identity, rollback=True)

    assert observed == [(data_transactions.MAX_DEFERRED_CALLBACK_ATTEMPTS, True)]


def test_callback_failure_is_isolated_and_does_not_skip_later_callbacks(caplog):
    """单个回调失败被隔离，后续回调照常执行并记日志。"""
    observed = []

    def fail(_count, _truncated):
        """构造失败的回调。"""
        observed.append("failed")
        raise RuntimeError("audit unavailable")

    with _without_database_transaction(), caplog.at_level(
        "ERROR",
        logger="src.apps.plugin.core.data_transactions",
    ):
        identity = _identity()
        begin_plugin_data_transaction("sample", identity)
        defer_until_data_transaction_finished("sample", identity, "first", fail)
        defer_until_data_transaction_finished(
            "sample",
            identity,
            "second",
            lambda _count, _truncated: observed.append("completed"),
        )
        finish_plugin_data_transaction("sample", identity, rollback=False)

    assert observed == ["failed", "completed"]
    assert "结束回调失败，已隔离" in caplog.text


def test_transaction_error_wins_over_callback_failures(monkeypatch):
    """提交失败时抛出事务错误，且不被回调失败掩盖。"""
    observed = []
    commit_error = RuntimeError("database commit failed")

    class FailingAtomic:
        """退出时抛错的假 atomic 上下文。"""

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            raise commit_error

    from unittest.mock import patch

    with (
        patch.object(
            data_transactions,
            "connection",
            SimpleNamespace(in_atomic_block=False, vendor="test"),
        ),
        patch.object(data_transactions.transaction, "atomic", FailingAtomic),
    ):
        identity = _identity()
        begin_plugin_data_transaction("sample", identity)
        defer_until_data_transaction_finished(
            "sample",
            identity,
            "failing",
            lambda _count, _truncated: (_ for _ in ()).throw(RuntimeError("audit failed")),
        )
        defer_until_data_transaction_finished(
            "sample",
            identity,
            "completed",
            lambda _count, _truncated: observed.append("completed"),
        )

        with pytest.raises(RuntimeError, match="database commit failed") as captured:
            finish_plugin_data_transaction("sample", identity, rollback=False)

    assert captured.value is commit_error
    assert observed == ["completed"]


def test_sqlite_transaction_lock_is_released_after_commit():
    """SQLite 写锁在提交后释放。"""
    from unittest.mock import patch

    events = []
    lock = SimpleNamespace(
        acquire=lambda: events.append("acquire"),
        release=lambda: events.append("release"),
    )
    with (
        patch.object(
            data_transactions,
            "connection",
            SimpleNamespace(in_atomic_block=False, vendor="sqlite"),
        ),
        patch.object(data_transactions.transaction, "atomic", nullcontext),
        patch.object(data_transactions, "_SQLITE_WRITE_LOCK", lock),
    ):
        identity = _identity()
        begin_plugin_data_transaction("sample", identity)
        finish_plugin_data_transaction("sample", identity, rollback=False)

    assert events == ["acquire", "release"]


def test_sqlite_transaction_lock_is_released_when_begin_fails():
    """开启事务失败时同样释放 SQLite 写锁，避免死锁。"""
    from unittest.mock import patch

    events = []

    class FailingAtomic:
        """进入时抛错的假 atomic 上下文。"""

        def __enter__(self):
            raise RuntimeError("begin failed")

    lock = SimpleNamespace(
        acquire=lambda: events.append("acquire"),
        release=lambda: events.append("release"),
    )
    with (
        patch.object(
            data_transactions,
            "connection",
            SimpleNamespace(in_atomic_block=False, vendor="sqlite"),
        ),
        patch.object(data_transactions.transaction, "atomic", FailingAtomic),
        patch.object(data_transactions, "_SQLITE_WRITE_LOCK", lock),
    ):
        with pytest.raises(RuntimeError, match="begin failed"):
            begin_plugin_data_transaction("sample", _identity())

    assert events == ["acquire", "release"]


@pytest.mark.django_db(transaction=True)
def test_data_transaction_rejects_ambient_atomic_before_entering():
    """已处于宿主数据库事务时拒绝开启插件数据事务。"""
    from django.db import transaction

    with transaction.atomic(), pytest.raises(PluginConflictError, match="宿主数据库事务"):
        begin_plugin_data_transaction("sample", _identity())
    assert is_plugin_data_transaction_active() is False


def test_capability_gateway_blocks_legacy_external_ports_inside_data_transaction():
    """数据事务期间旧式外部端口调用被阻断。"""
    with _without_database_transaction():
        plugin = SimpleNamespace(
            plugin_id="sample",
            context=SimpleNamespace(capability_set=SimpleNamespace(system_operations=(), plugin_models=())),
        )
        gateway = PluginCapabilityGateway(plugin, {"api_version": 2})
        invocation = create_invocation_context(
            caller_plugin_id="system", target_plugin_id="sample", capability="plugin.route",
            callable_name="run", actor_user_id=1, request_id="request-1",
        )
        with InvocationContextManager(invocation):
            begin_plugin_data_transaction("sample", gateway._trusted_invocation_identity())
            try:
                with pytest.raises(PluginConflictError, match="事务"):
                    gateway.call("network.request", "GET", "unused")
            finally:
                finish_plugin_data_transaction("sample", gateway._trusted_invocation_identity(), rollback=True)


@pytest.mark.django_db(transaction=True)
def test_rejected_secret_call_is_audited_after_data_transaction_rollback():
    """事务内被拒的密钥调用在回滚后合并为一条审计，且不含敏感字段。"""
    from src.apps.audit.models import Audit
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    actor = User.objects.create(
        userName="secret-data-transaction-user",
        password="x",
        passwordSalt="secret-data-transaction-salt",
    )
    Plugin.objects.create(
        name="secret-data-transaction-plugin",
        version="1.0.0",
        manifest={},
        directory_name="secret-data-transaction-plugin",
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    context = SimpleNamespace(
        permissions=["plugin.secret.write"],
        has_permission=lambda permission: permission == "plugin.secret.write",
        capability_set=SimpleNamespace(system_operations=(), plugin_models=()),
    )
    plugin = SimpleNamespace(
        plugin_id="secret-data-transaction-plugin",
        context=context,
    )
    gateway = PluginCapabilityGateway(plugin, {"api_version": 2})
    invocation = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id=plugin.plugin_id,
        capability="plugin.worker",
        callable_name="secret-data-transaction-test",
        actor_user_id=actor.id,
        request_id="secret-data-transaction-request-1",
    )

    with InvocationContextManager(invocation):
        identity = gateway._trusted_invocation_identity()
        begin_plugin_data_transaction(plugin.plugin_id, identity)
        try:
            for _index in range(3):
                with pytest.raises(PluginConflictError, match="事务"):
                    gateway.call(
                        "secrets.claim",
                        "TokenLikeNamespace123",
                        "TokenLikeKey456",
                        "secret-value",
                        "claim-1",
                    )
            assert Audit.objects.filter(action_id="plugin.secret.access").exists() is False
        finally:
            finish_plugin_data_transaction(plugin.plugin_id, identity, rollback=True)

    audit = Audit.objects.get(action_id="plugin.secret.access")
    payload = audit.extension.payload
    assert audit.user_id == actor.id
    assert payload["result"] == "failed"
    assert payload["failure_type"] == "PluginConflictError"
    assert payload["attempt_count"] == 3
    assert payload["attempts_truncated"] is False
    assert len(payload["resource_id"]) == 64
    assert "namespace" not in payload and "key" not in payload


@pytest.mark.django_db(transaction=True)
def test_secret_attempt_gate_audits_only_first_over_limit_attempt_in_data_transaction():
    """事务内超速率的密钥调用只审计首次超限那次。"""
    from src.apps.audit.models import Audit
    from src.apps.plugin.models import Plugin

    plugin_id = "secret-attempt-limit-plugin"
    Plugin.objects.create(
        name=plugin_id,
        version="1.0.0",
        manifest={},
        directory_name=plugin_id,
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    context = SimpleNamespace(
        permissions=["plugin.secret.write"],
        has_permission=lambda permission: permission == "plugin.secret.write",
        capability_set=SimpleNamespace(system_operations=(), plugin_models=()),
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id=plugin_id, context=context),
        {"api_version": 2},
    )
    gateway._rate_windows["secrets.attempt"] = [time.monotonic()] * 40
    invocation = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id=plugin_id,
        capability="plugin.worker",
        callable_name="secret-attempt-limit-test",
        request_id="secret-attempt-limit-request-1",
    )

    with InvocationContextManager(invocation):
        identity = gateway._trusted_invocation_identity()
        begin_plugin_data_transaction(plugin_id, identity)
        try:
            for _index in range(25):
                with pytest.raises(PermissionError, match="速率限制"):
                    gateway.call(
                        "secrets.claim",
                        "runtime",
                        "CAPABILITY",
                        "secret-value",
                        "claim-1",
                    )
        finally:
            finish_plugin_data_transaction(plugin_id, identity, rollback=True)

    audits = list(Audit.objects.filter(action_id="plugin.secret.access"))
    assert len(audits) == 1
    assert audits[0].extension.payload["failure_type"] == "PermissionError"


def test_secret_attempt_gate_is_atomic_under_concurrent_calls():
    """并发调用下速率闸门原子生效：恰好放行 40 次且只审计一次。"""
    gateway = PluginCapabilityGateway(
        SimpleNamespace(
            plugin_id="secret-attempt-concurrency-plugin",
            context=SimpleNamespace(
                permissions=["plugin.secret.write"],
                has_permission=lambda permission: permission == "plugin.secret.write",
                capability_set=SimpleNamespace(system_operations=(), plugin_models=()),
            ),
        ),
        {"api_version": 2},
    )
    worker_count = 64
    barrier = threading.Barrier(worker_count)

    def attempt():
        """所有线程对齐后尝试一次速率检查。"""
        barrier.wait()
        try:
            gateway._check_secret_attempt_rate()
        except PermissionError as exc:
            return (False, exc.audit_event)
        return (True, False)

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        outcomes = list(executor.map(lambda _index: attempt(), range(worker_count)))

    assert sum(allowed for allowed, _audit_event in outcomes) == 40
    assert sum(audit_event for _allowed, audit_event in outcomes) == 1
