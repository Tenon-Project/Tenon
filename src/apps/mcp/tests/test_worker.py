"""worker 复核（checks）与 worker 任务（tasks.handle_mcp_call_tool）单测。

复核链失败关闭矩阵：凭据吊销/未找到/过期、subject 禁用/缺、
payload 缺字段、scopes 空/非法/超档（scope_downgraded）。
worker 执行链：复查 → 并发槽 → asyncio.run(execute_call) → scoped 终态
set_result + 哨兵返回（runner 不再二次包裹）。

线程模型：execute_call 内部走 sync_to_async 线程 ORM —— 全部挂
``django_db(transaction=True)``（默认 scope 下 SQLite BEGIN IMMEDIATE
与测试级快照事务互锁，探针验证）。
"""
from __future__ import annotations

import uuid

import pytest

from src.apps.agent.tools import registry
from src.apps.agent.tools.base import RiskLevel
from src.apps.core.api_key.models import ApiKey
from src.apps.core.api_key.services import keys as key_service
from src.apps.mcp.services import checks
from src.apps.mcp.services.tasks import (
    ASYNC_RESULT_TTL,
    build_result_scope,
    handle_mcp_call_tool,
)
from src.apps.mcp.tests import conftest as tc
from src.apps.user_manager.models import User
from src.apps.workers.task_queue import SCOPED_RESULT_TTL_FIELD, TaskQueue

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture(autouse=True)
def _guarded(mcp_tool_guard, mcp_cache):
    """自动启用注册表快照保护与缓存隔离。

    Args:
        mcp_tool_guard: 工具注册表快照保护 fixture。
        mcp_cache: 缓存隔离 fixture。

    Returns:
        二元组 ``(mcp_tool_guard, mcp_cache)``。
    """
    return (mcp_tool_guard, mcp_cache)


def _subject(name: str) -> User:
    """创建具备 ``agent.use`` 权限的测试主体用户。

    Args:
        name: 用户名标识符。

    Returns:
        新创建的 ``User`` 实例。
    """
    user = tc._new_subject(name)
    tc._grant_use_agent(user)
    return user


def _key(subject: User, risk_max: str = "system") -> tuple[ApiKey, str]:
    """为测试主体创建 API Key 凭据。

    Args:
        subject: 执行主体用户。
        risk_max: 凭据允许的最高风险档位。

    Returns:
        二元组 ``(key, plain)``。
    """
    return tc._make_api_key(subject, subject, risk_max=risk_max, name=f"wkr-{subject.userName}")


def _payload(
    key: ApiKey,
    subject: User,
    *,
    tool_name: str,
    request_id: str,
    scopes: list[str] | None = None,
    risk_max: str | None = None,
) -> dict:
    """构造 ``mcp.call_tool`` worker 测试任务载荷。

    Args:
        key: 关联的 ``ApiKey`` 实例。
        subject: 执行主体用户。
        tool_name: 目标工具名称。
        request_id: 任务请求 UUID 字符串。
        scopes: 可选的令牌 scope 列表，默认包含全部四档。
        risk_max: 可选的载荷记录风险上限，默认取 ``key.risk_max``。

    Returns:
        worker 任务载荷字典。
    """
    if scopes is None:
        scopes = ["mcp:read", "mcp:write", "mcp:danger", "mcp:system"]
    return {
        "request_id": request_id,
        "client_id": key.client_id,
        "subject_user_id": int(subject.pk),
        "tool_name": tool_name,
        "arguments": {"value": "wkr"},
        "token_jti": "jti_wkr_probe",
        "token_scopes": scopes,
        "risk_max": risk_max or key.risk_max,
    }


def _qid() -> str:
    """生成随机 UUID 字符串作为请求 ID。

    Returns:
        UUID4 字符串。
    """
    return str(uuid.uuid4())


class TestVerifyWorkerPayload:
    """复核矩阵（全部失败关闭并校验精确错误码）。"""

    def test_happy_path_returns_current_facts(self) -> None:
        """验证有效载荷复核通过并返回当前风险上限与主体 ID。"""
        subject = _subject("chk-ok")
        key, _plain = _key(subject, risk_max="system")
        facts = checks.verify_worker_payload(_payload(key, subject, tool_name="w_read", request_id=_qid()))
        assert facts == {"risk_max": "system", "subject_user_id": int(subject.pk)}

    def test_missing_client_id_is_bad_payload(self) -> None:
        """验证缺失 ``client_id`` 时抛出 ``bad_payload``。"""
        with pytest.raises(checks.CheckFailure) as exc:
            checks.verify_worker_payload({"request_id": _qid(), "subject_user_id": 1})
        assert exc.value.code == "bad_payload"

    def test_unknown_client_is_inert(self) -> None:
        """验证不存在的 ``client_id`` 时抛出 ``credential_inactive``。"""
        subject = _subject("chk-nokey")
        payload = _payload(_key(subject)[0], subject, tool_name="w_read", request_id=_qid())
        payload["client_id"] = "mcpk_nobody123456"
        with pytest.raises(checks.CheckFailure) as exc:
            checks.verify_worker_payload(payload)
        assert exc.value.code == "credential_inactive"

    def test_revoked_credential_is_inert(self) -> None:
        """验证已吊销凭据时抛出 ``credential_inactive``。"""
        subject = _subject("chk-rev")
        key, _plain = _key(subject)
        key.is_active = False
        key.save(update_fields=["is_active", "updated_at"])
        key_service.invalidate_cache(key)
        with pytest.raises(checks.CheckFailure) as exc:
            checks.verify_worker_payload(_payload(key, subject, tool_name="w_read", request_id=_qid()))
        assert exc.value.code == "credential_inactive"

    def test_subject_disabled(self) -> None:
        """验证执行主体已禁用时抛出 ``subject_invalid``。"""
        subject = _subject("chk-subj")
        key, _plain = _key(subject)
        subject.disable = True
        subject.save(update_fields=["disable"])
        with pytest.raises(checks.CheckFailure) as exc:
            checks.verify_worker_payload(_payload(key, subject, tool_name="w_read", request_id=_qid()))
        assert exc.value.code == "subject_invalid"

    def test_scopes_empty_is_bad_payload(self) -> None:
        """验证 ``token_scopes`` 为空时抛出 ``bad_payload``。"""
        subject = _subject("chk-scope")
        key, _plain = _key(subject)
        payload = _payload(key, subject, tool_name="w_read", request_id=_qid(), scopes=[])
        with pytest.raises(checks.CheckFailure) as exc:
            checks.verify_worker_payload(payload)
        assert exc.value.code == "bad_payload"

    def test_scopes_upper_level_than_ceiling_is_downgraded(self) -> None:
        """验证回放 scope 档位高于当前凭据上限时抛出 ``scope_downgraded``。"""
        subject = _subject("chk-down")
        key, _plain = _key(subject, risk_max="write")
        # 回放时凭据已降至 write，但载荷中仍携带 system 级 scope
        payload = _payload(key, subject, tool_name="w_read", request_id=_qid())
        payload["risk_max"] = "system"  # 模拟过期的回放风险上限字段
        # 复核按**当前**凭据核对：token 档(system) > risk_max(write) → scope_downgraded
        with pytest.raises(checks.CheckFailure) as exc:
            checks.verify_worker_payload(payload)
        assert exc.value.code == "scope_downgraded"

    def test_fetch_rows_empty_for_missing_token_scopes(self) -> None:
        """验证缺失 ``token_scopes`` 时重算目录返回空元组。"""
        subject = _subject("chk-rows")
        key, _plain = _key(subject)
        payload = _payload(key, subject, tool_name="w_read", request_id=_qid(), scopes=[])
        assert checks.fetch_rows_for_execution(payload) == ()

    def test_fetch_rows_uses_current_ceiling(self) -> None:
        """目录按当前凭据 risk_max + token 档重算（防枚举在目录层收口）。"""
        subject = _subject("chk-rows2")
        key, _plain = _key(subject, risk_max="system")
        registry.register_tool_specs(
            tc._GUARD_MODULE,
            (
                tc._call_spec("w_read", RiskLevel.READ, handler=tc._read_handler),
                tc._call_spec("w_danger", RiskLevel.DANGER, handler=tc._danger_handler),
            ),
        )
        rows = checks.fetch_rows_for_execution(_payload(key, subject, tool_name="w_danger", request_id=_qid()))
        names = {r.name for r in rows}
        assert "w_read" in names and "w_danger" in names
        # 凭据降档后 → 高危工具消失（worker 侧 tool_not_found 语义来源）
        key.risk_max = "write"
        key.save(update_fields=["risk_max", "updated_at"])
        key_service.invalidate_cache(key)
        rows_after = checks.fetch_rows_for_execution(_payload(key, subject, tool_name="w_danger", request_id=_qid()))
        after_names = {r.name for r in rows_after}
        assert "w_read" in after_names and "w_danger" not in after_names


class TestWorkerTaskHandler:
    """handle_mcp_call_tool 全链（复查→槽→执行→scoped 落盘）。"""

    def _register(self, name: str, risk: RiskLevel = RiskLevel.READ):
        """按风险等级注册对应的测试桩工具。

        Args:
            name: 工具名称。
            risk: 工具风险等级枚举值。

        Returns:
            已注册的 ``ToolSpec`` 实例。
        """
        handler = {
            "read": tc._read_handler,
            "write": tc._write_handler,
            "danger": tc._danger_handler,
        }[risk.value]
        spec = tc._call_spec(name, risk, handler=handler)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        return spec

    def test_happy_read_terminates_ok_with_scope(self) -> None:
        """验证 worker 正常执行 READ 工具并写入带 ``scope`` 的成功终态与哨兵。"""
        subject = _subject("wkr-ok")
        key, _plain = _key(subject)
        self._register("w_read")
        payload = _payload(key, subject, tool_name="w_read", request_id=_qid())
        sentinel = handle_mcp_call_tool(payload)
        result = TaskQueue.get_result(payload["request_id"])
        assert result is not None
        assert result["status"] == "ok"
        assert result["result"]["echo"] == "ok"
        assert result["scope"]["client_id"] == key.client_id
        assert result["scope"]["subject_user_id"] == int(subject.pk)
        assert result["scope"][SCOPED_RESULT_TTL_FIELD] == ASYNC_RESULT_TTL
        # 哨兵：runner 不再二次包
        assert not isinstance(sentinel, dict)

    def test_revoked_credential_terminal_error_done_no_retry(self) -> None:
        """凭据在指令下发后被吊销：不执行、不消费 grant、不重试（终态 error + 哨兵）。"""
        subject = _subject("wkr-403")
        key, _plain = _key(subject)
        self._register("w_read")
        payload = _payload(key, subject, tool_name="w_read", request_id=_qid())
        key.is_active = False
        key.save(update_fields=["is_active", "updated_at"])
        key_service.invalidate_cache(key)
        # grant 存在也不得消费（复核前置）
        from src.apps.core.api_key.services import grants as g

        grant = g.issue_step_up_grant(
            subject_user_id=int(subject.pk),
            client_id=key.client_id,
            api_key_id=key.pk,
            scope_level="danger",
            issued_by_user_id=int(subject.pk),
        )
        sentinel = handle_mcp_call_tool(payload)
        assert not isinstance(sentinel, dict)
        result = TaskQueue.get_result(payload["request_id"])
        assert result["status"] == "error"
        assert "credential_inactive" in result["error"]
        grant.refresh_from_db()
        assert grant.consumed_at is None

    def test_bad_request_id_raises_for_runner_dlq(self) -> None:
        """验证非法 UUID 格式的 ``request_id`` 抛出异常以交由 runner 处理。"""
        subject = _subject("wkr-uuid")
        key, _plain = _key(subject)
        self._register("w_read")
        payload = _payload(key, subject, tool_name="w_read", request_id="not-a-uuid")
        with pytest.raises(ValueError):
            handle_mcp_call_tool(payload)

    def test_concurrent_full_raises_rate_limited_for_runner_retry(self) -> None:
        """槽满：raise RateLimited（runner 退避重试）；handler 不写终态、不执行。"""
        subject = _subject("wkr-cc")
        key, _plain = _key(subject, risk_max="system")
        key.max_concurrent = 1
        key.save(update_fields=["max_concurrent", "updated_at"])
        key_service.invalidate_cache(key)
        self._register("w_read")
        payload = _payload(key, subject, tool_name="w_read", request_id=_qid())
        # 独立占满槽（模拟另一边同步/异步执行正持槽）
        from src.apps.core.api_key.services import keys as ks

        cred = ks.Credential(
            credential_id=key.pk,
            client_id=key.client_id,
            key_prefix=key.key_prefix,
            subject_user_id=key.subject_user_id,
            subject_username=key.subject_user.userName,
            risk_max=key.risk_max,
            rate_limit=key.rate_limit,
            rate_window=key.rate_window_seconds,
            max_concurrent=key.max_concurrent,
            version=key.version,
        )
        used = ks.acquire_concurrent(cred, key.client_id)
        assert used[0] is True
        try:
            with pytest.raises(ks.RateLimited) as exc:
                handle_mcp_call_tool(payload)
        finally:
            key_service.release_concurrent(key.client_id)
        assert exc.value.reason == "concurrent"
        # 槽满：handler 不执行、不写终态（由 runner 落重试/最终态）
        assert TaskQueue.get_result(payload["request_id"]) is None

    def test_result_scope_helper_fields(self) -> None:
        """验证 ``build_result_scope`` 输出完整的 IDOR 与 TTL 字段。"""
        subject = _subject("wkr-scope")
        key, _plain = _key(subject)
        payload = _payload(key, subject, tool_name="w_read", request_id=_qid())
        scope = build_result_scope(payload)
        assert scope["client_id"] == key.client_id
        assert scope["subject_user_id"] == int(subject.pk)
        assert scope[SCOPED_RESULT_TTL_FIELD] == ASYNC_RESULT_TTL

    def test_worker_identity_not_trust_param(self) -> None:
        """验证载荷内伪造主体会被失败关闭（复核按服务端数据库事实重建）。"""
        subject = _subject("wkr-imp")
        key, _plain = _key(subject)
        self._register("w_read")
        payload = _payload(key, subject, tool_name="w_read", request_id=_qid())
        # 冒充一个不存在的主体
        payload["subject_user_id"] = int(subject.pk) + 12345
        sentinel = handle_mcp_call_tool(payload)
        assert not isinstance(sentinel, dict)
        result = TaskQueue.get_result(payload["request_id"])
        assert result is not None
        assert result["status"] == "error"
        assert "subject_invalid" in result["error"]
        # 绝不能以他人或未解析身份执行成功
        assert "ok" not in str(result.get("status"))

    def test_danger_payload_shape_drives_worker_grant_consume(self) -> None:
        """callback 入队 payload 的准确形态 → worker 全链跑通 + grant 原子消费。

        此形态即 callbacks._enqueue_async_branch 产出的键集：
        {request_id, client_id, subject_user_id, tool_name, arguments,
        token_jti, token_scopes, risk_max}。
        """
        subject = _subject("wkr-form")
        key, _plain = _key(subject)
        self._register("w_danger", RiskLevel.DANGER)
        identity = tc._issue_identity(key, subject, level="system")
        request_id = str(uuid.uuid4())
        payload = {
            "request_id": request_id,
            "client_id": key.client_id,
            "subject_user_id": int(subject.pk),
            "tool_name": "w_danger",
            "arguments": {"value": "x"},
            "token_jti": identity.token.jti,
            "token_scopes": list(identity.token.scopes),
            "risk_max": identity.risk_max,
        }
        from src.apps.core.api_key.services import grants as g

        grant = g.issue_step_up_grant(
            subject_user_id=int(subject.pk),
            client_id=key.client_id,
            api_key_id=key.pk,
            scope_level="danger",
            issued_by_user_id=int(subject.pk),
        )
        sentinel = handle_mcp_call_tool(payload)
        assert not isinstance(sentinel, dict)
        result = TaskQueue.get_result(request_id)
        assert result["status"] == "ok"
        assert result["result"]["echo"] == "dangered"
        assert result["scope"]["client_id"] == key.client_id
        grant.refresh_from_db()
        assert grant.consumed_at is not None
