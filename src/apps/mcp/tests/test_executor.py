"""MCP 执行编排（executor）单测——同步链路核心。

覆盖：
- READ/WRITE 档基 token 直执行（gate 统一 schema/超时/审计）；
- 参数身份忽略（context 服务端派生，handler 记录拿到的身份必须等于 subject）；
- scope 门禁 403（required_scope 精确）；
- 工具不可见/无实现/主体禁用/未知名（防枚举 404 语义同形）；
- DANGER/SYSTEM step-up grant：缺失 403、正常路径原子消费、重放/换 client/过期
  一律 403 且不消费；
- 审计行（AgentToolCall planned→终态；DANGER 落 APPROVED 审批行）；
- requires_approval 的 WRITE 工具按 danger 档处理。

线程模型：handler / _authorization_rows / gate._finalize 都在 sync_to_async
工作线程里跑 ORM——本文件全部挂 ``django_db(transaction=True)``
（探针验证：默认 scope 下 SQLite BEGIN IMMEDIATE 与测试级快照事务互锁必炸）。
"""
from __future__ import annotations

import asyncio
import uuid
from unittest.mock import patch

import pytest

from src.apps.agent.models import AgentApproval, AgentToolCall, ApprovalStatus, ToolCallStatus
from src.apps.agent.tools import registry
from src.apps.agent.tools.base import RiskLevel
from src.apps.core.api_key.models import ApiKey, _GrantKind, _RiskMax, ToolGrant
from src.apps.core.api_key.services import grants as grant_service
from src.apps.mcp.services import auth as mcp_auth, catalog as cat, executor as ex
from src.apps.mcp.tests import conftest as tc
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db(transaction=True)


def _run(coro):
    """在同步测试入口驱动异步编排协程（与 worker 线程 ``asyncio.run`` 同形）。

    Args:
        coro: 待执行的协程对象。

    Returns:
        协程返回值。
    """
    return asyncio.run(coro)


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


@pytest.fixture
def subject():
    """创建具备 ``agent.use`` 权限的普通执行主体（非超管）。

    Returns:
        普通执行主体 ``User`` 实例。
    """
    user = tc._new_subject("exactor")
    tc._grant_use_agent(user)
    return user


def _create_key(subject: User | None = None, risk_max: str = "system") -> tuple[ApiKey, str]:
    """创建测试用 API Key 凭据。

    Args:
        subject: 可选的执行主体用户；为空时自动创建。
        risk_max: 凭据允许的最高风险档位。

    Returns:
        二元组 ``(key, plain)``。
    """
    subj = subject or tc._new_subject("excreator")
    return tc._make_api_key(subj, subj, risk_max=risk_max, name="exctor-key")


@pytest.fixture
def key(subject):
    """为测试主体创建 ``risk_max=system`` 的默认 API Key。

    Args:
        subject: 执行主体用户 fixture。

    Returns:
        新创建的 ``ApiKey`` 实例。
    """
    k, _ = _create_key(subject, risk_max="system")
    return k


def _identity(key: ApiKey, level: str = "system") -> mcp_auth.McpAuthIdentity:
    """签发指定凭据与档位的 MCP 身份。

    Args:
        key: 目标 ``ApiKey`` 实例。
        level: 目标风险档位名称。

    Returns:
        解析后的 ``McpAuthIdentity`` 对象。
    """
    return tc._issue_identity(key, key.subject_user, level=level)


def _register_read(name: str = "exo_read"):
    """注册 READ 测试工具。

    Args:
        name: 工具名称。

    Returns:
        已注册的 ``ToolSpec`` 实例。
    """
    spec = tc._call_spec(name, RiskLevel.READ, handler=tc._read_handler)
    registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
    return spec


def _register_write(name: str = "exo_write"):
    """注册 WRITE 测试工具。

    Args:
        name: 工具名称。

    Returns:
        已注册的 ``ToolSpec`` 实例。
    """
    spec = tc._call_spec(name, RiskLevel.WRITE, handler=tc._write_handler)
    registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
    return spec


def _register_danger(name: str = "exo_danger"):
    """注册 DANGER 测试工具。

    Args:
        name: 工具名称。

    Returns:
        已注册的 ``ToolSpec`` 实例。
    """
    spec = tc._call_spec(name, RiskLevel.DANGER, handler=tc._danger_handler)
    registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
    return spec


def _register_system(name: str = "exo_system"):
    """注册 SYSTEM 测试工具。

    Args:
        name: 工具名称。

    Returns:
        已注册的 ``ToolSpec`` 实例。
    """
    spec = tc._call_spec(name, RiskLevel.SYSTEM, handler=tc._system_handler)
    registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
    return spec


def _rows(subject: User, token_level: str, risk_max: str = "system") -> tuple:
    """计算指定主体与档位的可见工具目录行。

    Args:
        subject: 执行主体用户。
        token_level: 令牌风险档位名称。
        risk_max: 凭据最高风险档位名称。

    Returns:
        工具投影行元组。
    """
    return cat.list_tools(
        subject_user_id=int(subject.pk),
        token_level=_RiskMax.level(token_level),
        risk_max_level=_RiskMax.level(risk_max),
    )


def _stepup_grant(subject: User, client_id: str, key_pk, level: str = "danger") -> ToolGrant:
    """签发测试用 step-up ``ToolGrant`` 记录。

    Args:
        subject: 执行主体用户。
        client_id: 目标凭据 ``client_id``。
        key_pk: 关联 API Key 主键。
        level: 授权风险档位名称。

    Returns:
        新签发的 ``ToolGrant`` 实例。
    """
    return grant_service.issue_step_up_grant(
        subject_user_id=int(subject.pk),
        client_id=client_id,
        api_key_id=key_pk,
        scope_level=level,
        issued_by_user_id=int(subject.pk),
    )


class TestSyncHappyPaths:
    """READ/WRITE 档内直执行。"""

    def test_read_tool_executes_and_identity_is_server_side(self, subject, key) -> None:
        """READ 工具基 token 直执行；context 身份 = subject（不信参数）。"""
        _register_read()
        identity = _identity(key, level="write")  # write 档 token 覆盖 read
        rows = _rows(subject, "write")
        assert cat.find_tool_row(rows, "exo_read") is not None
        result = _run(ex.execute_call(identity=identity, rows=rows, name="exo_read", args={"value": "probe"}))
        assert result.outcome.value == "success"
        payload = dict(result.payload or {})
        assert payload["echo"] == "ok"
        # handler 记录的 context 身份必须等于 subject 本人
        assert payload["user_id"] == int(subject.pk)
        assert payload["username"] == str(subject.userName)
        # 审计行推进到终态（planned → completed）
        assert result.tool_call_id is not None
        row = AgentToolCall.objects.get(pk=result.tool_call_id)
        assert row.status == ToolCallStatus.COMPLETED
        meta = row.metadata if isinstance(row.metadata, dict) else {}
        assert meta.get("mcp_client_id") == key.client_id

    def test_write_tool_executes_with_write_identity(self, subject, key) -> None:
        """验证 WRITE 工具在 write 档身份下正常执行并记录审计。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_write()
        identity = _identity(key, level="write")
        rows = _rows(subject, "write")
        result = _run(ex.execute_call(identity=identity, rows=rows, name="exo_write", args={"value": "x"}))
        assert result.outcome.value == "success"
        assert dict(result.payload or {})["echo"] == "written"
        row = AgentToolCall.objects.get(pk=result.tool_call_id)
        assert row.status == ToolCallStatus.COMPLETED
        assert row.risk_level == "write"

    def test_tool_name_whitespace_normalized(self, subject, key) -> None:
        """验证工具名两侧空白字符会被规范化去除。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_read()
        identity = _identity(key)
        rows = _rows(subject, "write")
        # 名字两侧空格应被 strip
        result = _run(ex.execute_call(identity=identity, rows=rows, name="  exo_read  ", args={"value": "y"}))
        assert result.outcome.value == "success"

    def test_schema_violation_fails_without_running_handler(self, subject, key) -> None:
        """验证缺少必填参数时校验失败并落盘 failed 审计终态。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_read()
        identity = _identity(key)
        rows = _rows(subject, "write")
        result = _run(ex.execute_call(identity=identity, rows=rows, name="exo_read", args={}))
        assert result.outcome.value == "failed"
        assert "参数" in str(dict(result.payload or {}).get("error", ""))
        row = AgentToolCall.objects.get(pk=result.tool_call_id)
        assert row.status == ToolCallStatus.FAILED

    def test_timeout_maps_to_timeout_outcome(self, subject, key) -> None:
        """验证超时工具映射为 ``timeout`` 终态并写入审计记录。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """

        def slow(_a: dict, _c) -> dict:
            """模拟超时阻塞的同步工具处理器。

            Args:
                _a: 工具调用参数（忽略）。
                _c: 工具执行上下文（忽略）。

            Returns:
                延迟返回的结果字典。
            """
            import time

            time.sleep(4)
            return {"late": True}

        spec = tc._call_spec("exo_slow", RiskLevel.READ, handler=slow, timeout=1)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        identity = _identity(key)
        rows = _rows(subject, "write")
        result = _run(ex.execute_call(identity=identity, rows=rows, name="exo_slow", args={"value": "v"}))
        assert result.outcome.value == "timeout"
        assert "retryable" in str(dict(result.payload or {}))
        row = AgentToolCall.objects.get(pk=result.tool_call_id)
        assert row.status == ToolCallStatus.TIMEOUT


class TestScopeGate:
    """scope 不足 → McpAuthError(403) + required_scope 精确。"""

    def test_read_token_cannot_call_write_tool(self, subject, key) -> None:
        """验证 read 档令牌无法调用 WRITE 工具。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_write()
        identity = _identity(key, level="read")
        rows = _rows(subject, "read")
        # 防枚举：write 工具在 read 目录里不出现；直传行也不放行
        rows_full = _rows(subject, "write")
        with pytest.raises(mcp_auth.McpAuthError) as exc:
            _run(ex.execute_call(identity=identity, rows=rows_full, name="exo_write", args={"value": "x"}))
        assert exc.value.status_code == 403
        assert exc.value.required_scope == "mcp:write"

    def test_base_token_cannot_call_danger_tool_scope_first(self, subject, key) -> None:
        """验证基础 write 档令牌调用高危工具优先触发 scope 403。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_danger()
        identity = _identity(key, level="write")
        rows = _rows(subject, "danger")
        with pytest.raises(mcp_auth.McpAuthError) as exc:
            _run(ex.execute_call(identity=identity, rows=rows, name="exo_danger", args={"value": "x"}))
        assert exc.value.status_code == 403
        assert exc.value.required_scope == "mcp:danger"

    def test_requires_approval_write_needs_danger_scope(self, subject, key) -> None:
        """验证声明审批的 WRITE 工具要求 ``mcp:danger`` scope。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        spec = tc._call_spec("exo_approved", RiskLevel.WRITE, handler=tc._write_handler, requires_approval=True)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        identity_write = _identity(key, level="write")
        rows = _rows(subject, "system")
        with pytest.raises(mcp_auth.McpAuthError) as exc:
            _run(ex.execute_call(identity=identity_write, rows=rows, name="exo_approved", args={"value": "x"}))
        assert exc.value.status_code == 403
        assert exc.value.required_scope == "mcp:danger"
        # 身份不足时 grant 不产生（先 403）
        assert ToolGrant.objects.count() == 0

    def test_prepare_sync_execution_scope_error_shape(self, subject, key) -> None:
        """验证 ``prepare_sync_execution`` 在 scope 不足时抛出 403 异常。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_write()
        identity = _identity(key, level="read")
        rows = _rows(subject, "write")
        with pytest.raises(mcp_auth.McpAuthError) as exc:
            _run(ex.prepare_sync_execution(identity=identity, rows=rows, name="exo_write", args={"value": "x"}))
        assert exc.value.status_code == 403

    def test_low_token_rows_hide_danger_tool_call_returns_not_found(self, subject, key) -> None:
        """低档 token 目录里没有 danger 行——'不存在'与'不可见'同形。"""
        _register_danger()
        identity = _identity(key, level="read")
        rows = _rows(subject, "read")
        with pytest.raises(ex.ToolExecutionError) as exc:
            _run(ex.execute_call(identity=identity, rows=rows, name="exo_danger", args={"value": "x"}))
        assert exc.value.code == "tool_not_found"


class TestExecutionPreconditions:
    """主体 / 实现 / 枚举防线。"""

    def test_unknown_tool_is_not_found(self, subject, key) -> None:
        """验证调用不存在的工具返回 ``tool_not_found``。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        identity = _identity(key)
        rows = _rows(subject, "write")
        with pytest.raises(ex.ToolExecutionError) as exc:
            _run(ex.execute_call(identity=identity, rows=rows, name="nope_tool", args={}))
        assert exc.value.code == "tool_not_found"

    def test_disabled_subject_rejected_before_grant_consume(self, subject, key) -> None:
        """验证禁用主体在消费 step-up grant 之前即被拒绝。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_danger()
        grant = _stepup_grant(subject, key.client_id, key.pk)
        identity = _identity(key)
        rows = _rows(subject, "danger")
        subject.disable = True
        subject.save(update_fields=["disable"])
        with pytest.raises(ex.ToolExecutionError) as exc:
            _run(ex.execute_call(identity=identity, rows=rows, name="exo_danger", args={"value": "x"}))
        assert exc.value.code == "subject_invalid"
        # 主体无效不消耗授权（失败关闭顺序：先主体、后 grant）
        grant.refresh_from_db()
        assert grant.consumed_at is None

    def test_registered_spec_without_handler_is_unavailable(self, subject, key) -> None:
        """验证目录行存在但注册表实现被移除时返回 ``tool_unavailable``。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_danger()
        # 手工构造目录行（无实现工具不会出现在目录里）：投影后有投机行
        row = cat.find_tool_row(_rows(subject, "danger"), "exo_danger")
        identity = _identity(key)
        # 把 spec 换成 None 实现：registry 条目替换
        saved = dict(registry.registered_tools())

        def restore():
            """还原全局工具注册表快照。"""
            registry.restore_registry(saved)
        try:
            registry.unregister_tool_specs(tc._GUARD_MODULE, only_names=("exo_danger",))
            spec_no_handler = tc._call_spec("exo_danger", RiskLevel.DANGER, handler=None)
            # 重新注册同名（handler=None）
            registry.register_tool_specs(tc._GUARD_MODULE, (spec_no_handler,))
            with pytest.raises(ex.ToolExecutionError) as exc:
                _run(ex.execute_call(identity=identity, rows=(row,), name="exo_danger", args={"value": "x"}))
            assert exc.value.code == "tool_unavailable"
        finally:
            restore()

    def test_missing_use_agent_subject_yields_empty_rows(self, key) -> None:
        """subject 无 useAgent：目录恒空→任何调用 tool_not_found（不泄漏工具名）。"""
        from src.apps.user_manager.models import User as _User

        noperm = _User.objects.create(
            userName=f"ex_nopm_{_User.objects.count()}",
            password="x", passwordSalt=f"ex-nopm-{_User.objects.count()}", disable=False,
        )
        _register_read()
        rows = cat.list_tools(
            subject_user_id=int(noperm.pk),
            token_level=_RiskMax.level("system"),
            risk_max_level=_RiskMax.level("system"),
        )
        assert rows == ()


class TestDangerStepUpGrant:
    """DANGER/SYSTEM step-up grant 消费链。"""

    def test_grant_missing_is_403(self, subject, key) -> None:
        """验证缺少 step-up grant 时高危工具调用返回 403。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_danger()
        identity = _identity(key)
        rows = _rows(subject, "danger")
        # 未签发任何 grant
        with pytest.raises(mcp_auth.McpAuthError) as exc:
            _run(ex.execute_call(identity=identity, rows=rows, name="exo_danger", args={"value": "x"}))
        assert exc.value.status_code == 403
        assert exc.value.description  # 提示 step-up grant 缺失语义

    def test_grant_happy_path_consumes_once_and_writes_approval(self, subject, key) -> None:
        """验证有效 step-up grant 原子消费一次并写入已批准记录与 Guard 单。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_danger()
        grant = _stepup_grant(subject, key.client_id, key.pk, level="danger")
        identity = _identity(key)
        rows = _rows(subject, "danger")
        result = _run(ex.execute_call(identity=identity, rows=rows, name="exo_danger", args={"value": "boom"}))
        assert result.outcome.value == "success"
        assert dict(result.payload or {})["echo"] == "dangered"
        # grant 原子消费
        grant.refresh_from_db()
        assert grant.consumed_at is not None
        # APPROVED 审批行（otp_verified=True——consent 的 2FA 承接）
        approvals = AgentApproval.objects.filter(tool_call_id=result.tool_call_id)
        assert approvals.count() == 1
        approval = approvals.first()
        assert approval.status == ApprovalStatus.APPROVED
        assert approval.otp_verified is True
        guard_id = (approval.metadata or {}).get("guard_id")
        assert guard_id
        from src.apps.core.guard.models import GuardConfirmation

        guard_row = GuardConfirmation.objects.get(id=guard_id)
        assert guard_row.kind_id == "agent.tool.call"
        assert guard_row.status in {"confirmed", "dispatched", "succeeded"}
        # 审计行终态
        call_row = AgentToolCall.objects.get(pk=result.tool_call_id)
        assert call_row.status == ToolCallStatus.COMPLETED

    def test_grant_replay_rejected_and_not_reconsumed(self, subject, key) -> None:
        """一次 consent 的 grant 只覆盖一次执行；重放 403 且不再消费（幂等行业）。"""
        _register_danger()
        grant = _stepup_grant(subject, key.client_id, key.pk)
        identity = _identity(key)
        rows = _rows(subject, "danger")
        first = _run(ex.execute_call(identity=identity, rows=rows, name="exo_danger", args={"value": "a"}))
        assert first.outcome.value == "success"
        count_before = AgentToolCall.objects.filter(metadata__mcp_client_id=key.client_id).count()
        with pytest.raises(mcp_auth.McpAuthError) as exc:
            _run(ex.execute_call(identity=identity, rows=rows, name="exo_danger", args={"value": "b"}))
        assert exc.value.status_code == 403
        # 未产生新审计行、grant 未被二次消费
        assert AgentToolCall.objects.filter(metadata__mcp_client_id=key.client_id).count() == count_before
        grant.refresh_from_db()
        assert grant.consumed_at is not None

    def test_grant_other_client_rejected(self, subject, key) -> None:
        """另一凭据（client_id 不同）的 grant 不可用于本凭据调用。"""
        _register_danger()
        other_key, _plain = _create_key(subject, risk_max="system")
        grant = _stepup_grant(subject, other_key.client_id, other_key.pk)
        identity = _identity(key)
        rows = _rows(subject, "danger")
        with pytest.raises(mcp_auth.McpAuthError) as exc:
            _run(ex.execute_call(identity=identity, rows=rows, name="exo_danger", args={"value": "x"}))
        assert exc.value.status_code == 403
        grant.refresh_from_db()
        assert grant.consumed_at is None

    def test_grant_expired_rejected_not_consumed(self, subject, key) -> None:
        """验证已过期的 step-up grant 被拒绝且不会被标记消费。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        from django.utils import timezone
        from datetime import timedelta as _td

        _register_danger()
        grant = _stepup_grant(subject, key.client_id, key.pk)
        grant.expires_at = timezone.now() - _td(seconds=1)
        grant.save(update_fields=["expires_at"])
        identity = _identity(key)
        rows = _rows(subject, "danger")
        with pytest.raises(mcp_auth.McpAuthError) as exc:
            _run(ex.execute_call(identity=identity, rows=rows, name="exo_danger", args={"value": "x"}))
        assert exc.value.status_code == 403
        grant.refresh_from_db()
        assert grant.consumed_at is None

    def test_system_tool_requires_system_scoped_grant(self, subject, key) -> None:
        """验证 SYSTEM 工具必须匹配 system 档位 grant，danger grant 不会被消费。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_system()
        danger_grant = _stepup_grant(subject, key.client_id, key.pk, level="danger")
        identity = _identity(key)
        rows = _rows(subject, "system")
        with pytest.raises(mcp_auth.McpAuthError) as exc:
            _run(ex.execute_call(identity=identity, rows=rows, name="exo_system", args={"value": "reboot"}))
        assert exc.value.status_code == 403
        danger_grant.refresh_from_db()
        assert danger_grant.consumed_at is None
        # system grant 可覆盖 system 工具
        sys_grant = _stepup_grant(subject, key.client_id, key.pk, level="system")
        result = _run(ex.execute_call(identity=identity, rows=rows, name="exo_system", args={"value": "ok"}))
        assert result.outcome.value == "success"
        sys_grant.refresh_from_db()
        assert sys_grant.consumed_at is not None
        # danger grant 仍未被消耗
        danger_grant.refresh_from_db()
        assert danger_grant.consumed_at is None

    def test_two_factor_grant_kind_cannot_be_consumed_by_mcp(self, subject, key) -> None:
        """跨通道：two_factor grant 不得被 MCP step-up 候选挑选。

        直接落一条 two_factor 行（模拟另一通道已签发）：MCP 执行面的候选
        查询只匹配 kind=step_up，因此这条 grant 不构成可消费对象。
        """
        from django.utils import timezone

        grant = ToolGrant.objects.create(
            kind=_GrantKind.TWO_FACTOR,
            api_key_id=key.pk,
            client_id=key.client_id,
            subject_user=subject,
            scope="mcp:read mcp:write mcp:danger mcp:system",
            tool_name="exo_danger",
            args_hash=grant_service.args_fingerprint("exo_danger", {"value": "x"}),
            jti=f"smg_{uuid.uuid4().hex}",
            expires_at=timezone.now() + timezone.timedelta(seconds=600),
        )
        _register_danger()
        identity = _identity(key)
        rows = _rows(subject, "danger")
        with pytest.raises(mcp_auth.McpAuthError):
            _run(ex.execute_call(identity=identity, rows=rows, name="exo_danger", args={"value": "x"}))
        grant.refresh_from_db()
        assert grant.consumed_at is None

    def test_needs_async_execution_matrix(self, subject, key) -> None:
        """验证同步/异步执行判定矩阵覆盖风险档位、超时与未知工具。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """
        _register_read()
        _register_write()
        _register_system()
        spec_custom_timeout = tc._call_spec("exo_slowwrite", RiskLevel.WRITE, handler=tc._write_handler, timeout=120)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec_custom_timeout,))
        assert ex.needs_async_execution("exo_read") is False
        assert ex.needs_async_execution("exo_write") is False
        assert ex.needs_async_execution("exo_slowwrite") is True  # >60s
        assert ex.needs_async_execution("exo_system") is True  # SYSTEM 无条件
        assert ex.needs_async_execution("ghost_tool") is False  # 未知→让同步分支 404

    def test_denied_handler_maps_denied_outcome(self, subject, key) -> None:
        """验证处理器抛出 ``PermissionError`` 时映射为 DENIED 终态。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """

        def perr(_a: dict, _c) -> dict:
            """模拟抛出权限拒绝异常的工具处理器。

            Args:
                _a: 工具调用参数（忽略）。
                _c: 工具执行上下文（忽略）。

            Raises:
                PermissionError: 始终抛出以测试拒绝分支。
            """
            raise PermissionError("nope")

        spec = tc._call_spec("exo_perr", RiskLevel.READ, handler=perr)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        identity = _identity(key)
        rows = _rows(subject, "write")
        result = _run(ex.execute_call(identity=identity, rows=rows, name="exo_perr", args={"value": "v"}))
        assert result.outcome.value == "denied"
        row = AgentToolCall.objects.get(pk=result.tool_call_id)
        assert row.status == ToolCallStatus.DENIED

    def test_failed_handler_maps_failed_outcome(self, subject, key) -> None:
        """验证处理器抛出运行时异常时映射为 FAILED 终态。

        Args:
            subject: 执行主体 fixture。
            key: API Key fixture。
        """

        def boom(_a: dict, _c) -> dict:
            """模拟内部崩溃的工具处理器。

            Args:
                _a: 工具调用参数（忽略）。
                _c: 工具执行上下文（忽略）。

            Raises:
                RuntimeError: 始终抛出以测试失败分支。
            """
            raise RuntimeError("工具内崩溃")

        spec = tc._call_spec("exo_boom", RiskLevel.READ, handler=boom)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        identity = _identity(key)
        rows = _rows(subject, "write")
        result = _run(ex.execute_call(identity=identity, rows=rows, name="exo_boom", args={"value": "v"}))
        assert result.outcome.value == "failed"
        assert "崩溃" in str(dict(result.payload or {}).get("error", ""))
        row = AgentToolCall.objects.get(pk=result.tool_call_id)
        assert row.status == ToolCallStatus.FAILED


class TestGrantKindConstant:
    """step_up 只在 MCP；grant kind 与模型一致（防漂移）。"""

    def test_grant_kind_constants(self) -> None:
        """验证 ``_GrantKind`` 常量值与模型契约一致。"""
        assert _GrantKind.STEP_UP == "step_up"
        assert _GrantKind.TWO_FACTOR == "two_factor"


class TestMcpGuardPendingResume:
    """团队审批挂起后：结构化 guard_pending → 审批通过 → 自动恢复执行。"""

    def _prepare_pending(self, subject, key):
        """配置团队审批策略并触发一次进入 ``McpGuardPending`` 的调用。

        Args:
            subject: 执行主体用户 fixture。
            key: API Key fixture。

        Returns:
            二元组 ``(pending, reviewer)``，分别为挂起异常与审批人用户。
        """
        from src.apps.core.guard.models import GuardPolicyOverride, GuardRequest
        from src.apps.mcp.services import guard_pending

        reviewer = tc._new_subject("exguardreviewer")
        tc._super_admin(reviewer)
        # system 范围没有内置审批人：管理员按「权限码来源」显式配置团队审批，
        # 与设置页的类型×风险×范围覆盖同一形态。
        GuardPolicyOverride.objects.create(
            kind_id="agent.tool.call",
            risk=4,
            scope_kind="system",
            scope_id="agent",
            policy={
                "outcome": "approval",
                "confirm_strength": "click",
                "stages": [
                    {
                        "sources": [{"kind": "permission", "value": "guard.review"}],
                        "quorum": "n",
                        "required": 1,
                    }
                ],
                "degrade": "full",
                "grantable": False,
                "break_glass": True,
            },
        )
        _register_danger()
        _stepup_grant(subject, key.client_id, key.pk)
        identity = _identity(key)
        rows = _rows(subject, "danger")
        with patch(
            "src.apps.core.guard.services.routing.get_preset",
            return_value="small_team",
        ):
            with pytest.raises(mcp_auth.McpGuardPending) as raised:
                _run(
                    ex.execute_call(
                        identity=identity,
                        rows=rows,
                        name="exo_danger",
                        args={"value": "approved"},
                    )
                )
        pending = raised.value
        assert pending.request_id
        record = guard_pending.load_pending_call(pending.guard_id)
        assert record is not None
        assert record["request_id"] == pending.request_id
        request = GuardRequest.objects.get(id=pending.guard_id)
        assert request.kind_id == "agent.tool.call"
        assert request.status in {"pending", "assessing"}
        approval = AgentApproval.objects.get(pk=record["approval_id"])
        assert approval.status == ApprovalStatus.PENDING
        return pending, reviewer

    def test_pending_call_returns_task_id_and_waits(self, subject, key) -> None:
        """挂起时返回 task_id / guard_pending，审批前不执行工具。"""
        from src.apps.workers.task_queue import TaskQueue

        pending, _reviewer = self._prepare_pending(subject, key)
        result = TaskQueue.get_result(pending.request_id)
        assert isinstance(result, dict)
        assert result["status"] == "guard_pending"
        assert result["guard_id"] == pending.guard_id
        assert result["scope"]["client_id"] == key.client_id
        assert AgentToolCall.objects.filter(
            metadata__mcp_request_id=pending.request_id,
            status=ToolCallStatus.WAITING_APPROVAL,
        ).exists()

    def test_tampered_pending_arguments_are_rejected(self, subject, key) -> None:
        """恢复执行前必须把缓存参数与审批快照 args_digest 重新比对。"""
        from src.apps.mcp.services import guard_pending
        from src.apps.workers.task_queue import TaskQueue

        pending, _reviewer = self._prepare_pending(subject, key)
        record = guard_pending.load_pending_call(pending.guard_id)
        assert record is not None
        approval_id = int(record["approval_id"])
        record["arguments"] = {"value": "tampered"}
        guard_pending.store_pending_call(record)

        result = guard_pending.resume_pending_call(pending.guard_id)
        assert result["ok"] is False
        assert result["error"] == "args_mismatch"
        stored = TaskQueue.get_result(pending.request_id)
        assert isinstance(stored, dict)
        assert stored["status"] == "failed"
        assert guard_pending.load_pending_call(pending.guard_id) is None
        approval = AgentApproval.objects.get(pk=approval_id)
        assert approval.status == ApprovalStatus.PENDING

    def test_approved_guard_resumes_tool_and_persists_result(self, subject, key) -> None:
        """团队审批通过后由 Guard 执行器恢复 MCP 调用并写回 task 结果。"""
        from src.apps.core.guard.approval.service import vote
        from src.apps.core.guard.services.dispatch import dispatch_due
        from src.apps.mcp.services import guard_pending
        from src.apps.workers.task_queue import TaskQueue

        pending, reviewer = self._prepare_pending(subject, key)
        decision = vote(
            pending.guard_id,
            user_id=int(reviewer.pk),
            decision="approve",
            step_up_method="totp",
        )
        assert decision["status"] == "approved"
        dispatch_due()

        result = TaskQueue.get_result(pending.request_id)
        assert isinstance(result, dict)
        assert result["status"] == "ok"
        assert result["result"]["echo"] == "dangered"
        assert guard_pending.load_pending_call(pending.guard_id) is None
        approval = AgentApproval.objects.get(
            idempotency_key=f"mcp-appr:{pending.request_id}"
        )
        assert approval.status == ApprovalStatus.APPROVED
        assert AgentToolCall.objects.filter(
            metadata__mcp_request_id=pending.request_id,
            status=ToolCallStatus.COMPLETED,
        ).exists()

    def test_rejected_guard_fails_pending_call(self, subject, key) -> None:
        """团队审批拒绝后挂起调用收敛为 denied，恢复上下文被清理。"""
        from src.apps.core.guard.approval.service import vote
        from src.apps.core.guard.services.dispatch import dispatch_due
        from src.apps.mcp.services import guard_pending
        from src.apps.workers.task_queue import TaskQueue

        pending, reviewer = self._prepare_pending(subject, key)
        vote(
            pending.guard_id,
            user_id=int(reviewer.pk),
            decision="reject",
            note="not allowed",
            step_up_method="totp",
        )
        dispatch_due()

        result = TaskQueue.get_result(pending.request_id)
        assert isinstance(result, dict)
        assert result["status"] == "denied"
        assert guard_pending.load_pending_call(pending.guard_id) is None
        approval = AgentApproval.objects.get(
            idempotency_key=f"mcp-appr:{pending.request_id}"
        )
        assert approval.status == ApprovalStatus.REJECTED
        assert AgentToolCall.objects.filter(
            metadata__mcp_request_id=pending.request_id,
            status=ToolCallStatus.DENIED,
        ).exists()
