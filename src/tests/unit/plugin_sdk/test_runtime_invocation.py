"""验证插件运行时调用上下文与 Runner v3 信封派发的安全契约。"""

from __future__ import annotations

import pytest

from src.apps.plugin.core.invocation import (
    InvocationContextManager,
    create_invocation_context,
)
from src.plugin_sdk.runner_dispatch import (
    dispatch_runner_envelope_v3,
)
from src.plugin_sdk.runtime import (
    get_actor_user_id,
    get_invocation_delegation_id,
    get_invocation_project_ids,
)
from src.plugin_sdk.workload import (
    GpuAllocationForRunner,
    JobSpecForRunner,
    NodeGpuAssignment,
    RunnerDispatchReceipt,
)


DISPATCH_ID = "c" * 64
EXPECTED_CALLER = "caller-plugin"
RUNNER_PLUGIN_ID = "target-plugin"


class _Plugin:
    """提供 plugin_id 的最小插件替身。"""

    plugin_id = RUNNER_PLUGIN_ID


def _invocation(actor_user_id, *, project_ids=(), delegation_id=""):
    """构造测试用的调用上下文。"""
    return create_invocation_context(
        caller_plugin_id=EXPECTED_CALLER,
        target_plugin_id=RUNNER_PLUGIN_ID,
        capability="plugin.api",
        callable_name="runner.dispatch",
        actor_user_id=actor_user_id,
        project_ids=project_ids,
        delegation_id=delegation_id,
    )


def _payload(*, service_caller_plugin_id: str = EXPECTED_CALLER):
    """构造 Runner v3 派发信封的标准测试载荷。"""
    return {
        "dispatch_id": DISPATCH_ID,
        "queue_entry_id": "entry-1",
        "queue_entry_version": 1,
        "job_id": "job-1",
        "runner_kind": "docker",
        "runner_plugin_id": RUNNER_PLUGIN_ID,
        "job_spec": {
            "job_id": "job-1",
            "project_id": "project-1",
            "env_preset_version_spec": {"kind": "docker"},
            "entrypoint": "python",
            "args": [],
            "env_vars": [],
            "working_dir": "workspace",
            "timeout_seconds": 1,
            "repro_bundle": {},
            "dataset_version_refs": [],
            "secret_refs": [],
            "secret_bindings": [],
            "code_repo_ref": {},
            "service_endpoints": [],
            "submitted_by_user_id": 42,
        },
        "allocation": {
            "job_id": "job-1",
            "assignments": [
                {
                    "node_uuid": "node-1",
                    "gpu_indices": [0],
                    "rendezvous": None,
                }
            ],
        },
        "actor_context": {
            "user_id": 42,
            "is_superuser": False,
            "service_caller_plugin_id": service_caller_plugin_id,
        },
    }


def _coerce_dtos(_job, _allocation):
    """把载荷中的任务与分配字典转换为强类型 DTO。"""
    return (
        JobSpecForRunner(
            job_id="job-1",
            project_id="project-1",
            env_preset_version_spec={"kind": "docker"},
            entrypoint="python",
            args=(),
            env_vars=(),
            working_dir="workspace",
            timeout_seconds=1,
            repro_bundle={},
            dataset_version_refs=(),
            submitted_by_user_id=42,
        ),
        GpuAllocationForRunner(
            job_id="job-1",
            assignments=(
                NodeGpuAssignment(
                    node_uuid="node-1",
                    gpu_indices=(0,),
                ),
            ),
        ),
    )


def _dispatch(
    payload,
    *,
    trusted_caller_plugin_id,
    claim_state,
):
    """以标准参数调用 Runner v3 信封派发入口。"""
    return dispatch_runner_envelope_v3(
        _Plugin(),
        payload,
        runner_kind="docker",
        runner_plugin_id=RUNNER_PLUGIN_ID,
        expected_caller_plugin_id=EXPECTED_CALLER,
        trusted_caller_plugin_id=trusted_caller_plugin_id,
        invocation_actor_user_id=42,
        coerce_dtos=_coerce_dtos,
        claim_state=claim_state,
        load_state=lambda _dispatch_id: None,
        save_state=lambda _dispatch_id, _state: None,
        delete_state=lambda _dispatch_id: None,
        executor=lambda **_kwargs: RunnerDispatchReceipt(
            dispatch_id=DISPATCH_ID,
            job_id="job-1",
            runner_kind="docker",
            runner_plugin_id=RUNNER_PLUGIN_ID,
            exec_handle_id=f"dispatch-{DISPATCH_ID}",
            node_uuid="node-1",
            resource_id="container-1",
        ),
        recover_receipt=lambda **_kwargs: None,
    )


def test_get_actor_user_id_returns_exact_trusted_invocation_user() -> None:
    """验证操作者用户 id 精确返回受信调用上下文中的值且保持 int 类型。"""
    assert get_actor_user_id(default=None) is None

    with InvocationContextManager(_invocation(42)):
        assert get_actor_user_id(default=None) == 42
        assert type(get_actor_user_id(default=None)) is int


def test_runtime_exposes_host_verified_project_and_delegation_scope() -> None:
    """验证运行时对外暴露宿主核验过的项目范围与委托 id。"""
    assert get_invocation_project_ids() == ()
    assert get_invocation_delegation_id() == ""

    with InvocationContextManager(
        _invocation(
            42,
            project_ids=("project-1", "project-2"),
            delegation_id="delegation-1",
        )
    ):
        assert get_invocation_project_ids() == ("project-1", "project-2")
        assert get_invocation_delegation_id() == "delegation-1"


def test_runtime_rejects_malformed_host_invocation_scope(monkeypatch) -> None:
    """验证宿主调用上下文结构畸形时运行时拒绝并抛出 TypeError。"""
    from src.apps.plugin.core import invocation

    malformed = type(
        "MalformedInvocation",
        (),
        {"project_ids": ["project-1"], "delegation_id": 1},
    )()
    monkeypatch.setattr(invocation, "get_current_invocation", lambda: malformed)

    with pytest.raises(TypeError, match="project_ids"):
        get_invocation_project_ids()
    with pytest.raises(TypeError, match="delegation_id"):
        get_invocation_delegation_id()


@pytest.mark.parametrize("actor_user_id", (True, 0, -1, "42"))
def test_get_actor_user_id_rejects_invalid_invocation_identity(actor_user_id) -> None:
    """验证布尔、零、负数与字符串等非法操作者身份均被拒绝。"""
    with InvocationContextManager(_invocation(actor_user_id)):
        with pytest.raises((TypeError, ValueError), match="actor"):
            get_actor_user_id(default=None)


def test_common_dispatch_binds_expected_trusted_and_payload_caller() -> None:
    """验证受信调用方与载荷调用方一致时派发成功并完成 claim。"""
    claims = []

    receipt = _dispatch(
        _payload(),
        trusted_caller_plugin_id=EXPECTED_CALLER,
        claim_state=lambda dispatch_id, state: (
            claims.append((dispatch_id, state)) or True
        ),
    )

    assert receipt.dispatch_id == DISPATCH_ID
    assert len(claims) == 1


def test_common_dispatch_rejects_negative_submitted_by_user_id() -> None:
    """job_spec 提交人身份必须是非负整数，负数不得进入 Runner 派发。"""
    payload = _payload()
    payload["job_spec"]["submitted_by_user_id"] = -1

    with pytest.raises(ValueError, match="submitted_by_user_id"):
        _dispatch(
            payload,
            trusted_caller_plugin_id=EXPECTED_CALLER,
            claim_state=lambda _dispatch_id, _state: True,
        )


@pytest.mark.parametrize("invalid_value", [True, False, 1.0, "42", None])
def test_common_dispatch_rejects_non_integer_submitted_by_user_id(invalid_value) -> None:
    """布尔、浮点、字符串和缺失值都不得被当作提交人 id。"""
    payload = _payload()
    payload["job_spec"]["submitted_by_user_id"] = invalid_value

    with pytest.raises(ValueError, match="submitted_by_user_id"):
        _dispatch(
            payload,
            trusted_caller_plugin_id=EXPECTED_CALLER,
            claim_state=lambda _dispatch_id, _state: True,
        )


def test_common_dispatch_replays_when_only_presigned_dataset_urls_change() -> None:
    """同一 dispatch 重新签名数据集 URL 后仍按幂等重放返回原回执。

    回归背景：scheduler 每个 tick 都从 training-core 重新获取带 ``presigned_url``
    的 job_spec；若派发摘要覆盖签名 URL，重放会被误判为“dispatch_id 被不同
    载荷重用”，任务永远无法派发。
    """

    def payload_with_url(url: str) -> dict:
        """构造带指定预签名 URL 的数据集载荷。"""
        payload = _payload()
        payload["job_spec"]["dataset_version_refs"] = [
            {
                "version_id": "version-1",
                "files": [
                    {
                        "path": "coco128/images/1.jpg",
                        "sha256": "c" * 64,
                        "size_bytes": 10,
                        "presigned_url": url,
                    }
                ],
            }
        ]
        return payload

    stored: dict[str, dict] = {}

    def dispatch(payload, *, claim_second: bool):
        """按指定 claim 行为执行一次派发。"""
        return dispatch_runner_envelope_v3(
            _Plugin(),
            payload,
            runner_kind="docker",
            runner_plugin_id=RUNNER_PLUGIN_ID,
            expected_caller_plugin_id=EXPECTED_CALLER,
            trusted_caller_plugin_id=EXPECTED_CALLER,
            invocation_actor_user_id=42,
            coerce_dtos=_coerce_dtos,
            claim_state=lambda dispatch_id, state: (
                False if claim_second else (stored.__setitem__(dispatch_id, state) or True)
            ),
            load_state=lambda dispatch_id: stored.get(dispatch_id),
            save_state=lambda dispatch_id, state: stored.__setitem__(dispatch_id, state),
            delete_state=lambda dispatch_id: stored.pop(dispatch_id, None),
            executor=lambda **_kwargs: RunnerDispatchReceipt(
                dispatch_id=DISPATCH_ID,
                job_id="job-1",
                runner_kind="docker",
                runner_plugin_id=RUNNER_PLUGIN_ID,
                exec_handle_id=f"dispatch-{DISPATCH_ID}",
                node_uuid="node-1",
                resource_id="container-1",
            ),
            recover_receipt=lambda **_kwargs: None,
        )

    first = dispatch(payload_with_url("http://s3.test/a?signature=1"), claim_second=False)
    replay = dispatch(payload_with_url("http://s3.test/a?signature=2"), claim_second=True)

    assert replay == first == RunnerDispatchReceipt(
        dispatch_id=DISPATCH_ID,
        job_id="job-1",
        runner_kind="docker",
        runner_plugin_id=RUNNER_PLUGIN_ID,
        exec_handle_id=f"dispatch-{DISPATCH_ID}",
        node_uuid="node-1",
        resource_id="container-1",
    )


def test_common_dispatch_replays_when_only_signed_venv_requirement_urls_change() -> None:
    """venv 依赖预签名地址变化同样必须按幂等重放返回原回执。

    回归背景：venv 预设把 requirements/wheelhouse 预签名地址注入
    ``env_preset_version_spec``，每个 tick 重新签发都会改变载荷；摘要若覆盖这
    些字段，venv 任务会永久卡在 allocating。
    """
    stored: dict[str, dict] = {}

    def dispatch(payload, *, claim_second: bool):
        """按指定 claim 行为执行一次派发。"""
        return dispatch_runner_envelope_v3(
            _Plugin(),
            payload,
            runner_kind="docker",
            runner_plugin_id=RUNNER_PLUGIN_ID,
            expected_caller_plugin_id=EXPECTED_CALLER,
            trusted_caller_plugin_id=EXPECTED_CALLER,
            invocation_actor_user_id=42,
            coerce_dtos=_coerce_dtos,
            claim_state=lambda dispatch_id, state: (
                False if claim_second else (stored.__setitem__(dispatch_id, state) or True)
            ),
            load_state=lambda dispatch_id: stored.get(dispatch_id),
            save_state=lambda dispatch_id, state: stored.__setitem__(dispatch_id, state),
            delete_state=lambda dispatch_id: stored.pop(dispatch_id, None),
            executor=lambda **_kwargs: RunnerDispatchReceipt(
                dispatch_id=DISPATCH_ID,
                job_id="job-1",
                runner_kind="docker",
                runner_plugin_id=RUNNER_PLUGIN_ID,
                exec_handle_id=f"dispatch-{DISPATCH_ID}",
                node_uuid="node-1",
                resource_id="container-1",
            ),
            recover_receipt=lambda **_kwargs: None,
        )

    def payload_with_url(url: str) -> dict:
        """构造带指定预签名依赖地址的 venv 预设载荷。"""
        payload = _payload()
        payload["job_spec"]["env_preset_version_spec"] = {
            "kind": "docker",
            "requirements_url": url,
            "requirements_presigned_url": url,
            "requirements_object_key": "requirements/abc.txt",
            "wheelhouse_url": url,
            "wheelhouse_presigned_url": url,
            "wheelhouse_object_key": "wheelhouse/abc.tar.gz",
        }
        return payload

    first = dispatch(payload_with_url("http://s3.test/r?signature=1"), claim_second=False)
    replay = dispatch(payload_with_url("http://s3.test/r?signature=2"), claim_second=True)

    assert replay == first
    assert replay.dispatch_id == DISPATCH_ID


def test_common_dispatch_replays_when_only_tracking_token_changes() -> None:
    """Runner 每 tick 重新签发的 tracking token 不影响幂等重放。

    venv Runner 在派发前把 ``SM_TRACKING_TOKEN`` 注入内部系统环境变量；
    每次重试都会重新签发，摘要若覆盖该值，重放会被误判为“dispatch_id 被
    不同载荷重用”。
    """
    stored: dict[str, dict] = {}

    def dispatch(payload, *, claim_second: bool):
        """按指定 claim 行为执行一次派发。"""
        return dispatch_runner_envelope_v3(
            _Plugin(),
            payload,
            runner_kind="docker",
            runner_plugin_id=RUNNER_PLUGIN_ID,
            expected_caller_plugin_id=EXPECTED_CALLER,
            trusted_caller_plugin_id=EXPECTED_CALLER,
            invocation_actor_user_id=42,
            coerce_dtos=_coerce_dtos,
            claim_state=lambda dispatch_id, state: (
                False if claim_second else (stored.__setitem__(dispatch_id, state) or True)
            ),
            load_state=lambda dispatch_id: stored.get(dispatch_id),
            save_state=lambda dispatch_id, state: stored.__setitem__(dispatch_id, state),
            delete_state=lambda dispatch_id: stored.pop(dispatch_id, None),
            executor=lambda **_kwargs: RunnerDispatchReceipt(
                dispatch_id=DISPATCH_ID,
                job_id="job-1",
                runner_kind="docker",
                runner_plugin_id=RUNNER_PLUGIN_ID,
                exec_handle_id=f"dispatch-{DISPATCH_ID}",
                node_uuid="node-1",
                resource_id="container-1",
            ),
            recover_receipt=lambda **_kwargs: None,
        )

    def payload_with_token(token: str) -> dict:
        """构造带指定 tracking token 的系统环境变量载荷。"""
        payload = _payload()
        payload["job_spec"]["env_preset_version_spec"] = {
            "kind": "docker",
            "_tenon_system_env_vars": [
                ["SM_TRACKING_URI", "http://panel/api/tracking"],
                ["SM_TRACKING_TOKEN", token],
            ],
        }
        return payload

    first = dispatch(payload_with_token("token-a"), claim_second=False)
    replay = dispatch(payload_with_token("token-b"), claim_second=True)

    assert replay == first
    assert replay.dispatch_id == DISPATCH_ID


@pytest.mark.parametrize(
    ("trusted_caller_plugin_id", "payload_caller_plugin_id"),
    (
        ("other-caller", EXPECTED_CALLER),
        (EXPECTED_CALLER, "other-caller"),
        ("other-caller", "other-caller"),
    ),
)
def test_common_dispatch_rejects_any_caller_binding_mismatch_before_claim(
    trusted_caller_plugin_id,
    payload_caller_plugin_id,
) -> None:
    """验证受信调用方与载荷调用方任一不匹配时派发在 claim 前即被拒绝。"""
    claims = []

    with pytest.raises(ValueError, match="caller"):
        _dispatch(
            _payload(service_caller_plugin_id=payload_caller_plugin_id),
            trusted_caller_plugin_id=trusted_caller_plugin_id,
            claim_state=lambda dispatch_id, state: (
                claims.append((dispatch_id, state)) or True
            ),
        )

    assert claims == []


def test_common_dispatch_validation_error_clears_claim_and_never_marks_uncertain() -> None:
    """E146: 确定性校验错误（RunnerDispatchValidationError）必须清理 claim 而非写入 uncertain。"""
    from src.plugin_sdk.runner_dispatch import RunnerDispatchValidationError

    stored: dict[str, dict] = {}
    deleted: list[str] = []

    with pytest.raises(RunnerDispatchValidationError, match="safe relative path"):
        dispatch_runner_envelope_v3(
            _Plugin(),
            _payload(),
            runner_kind="docker",
            runner_plugin_id=RUNNER_PLUGIN_ID,
            expected_caller_plugin_id=EXPECTED_CALLER,
            trusted_caller_plugin_id=EXPECTED_CALLER,
            invocation_actor_user_id=42,
            coerce_dtos=_coerce_dtos,
            claim_state=lambda dispatch_id, state: (stored.__setitem__(dispatch_id, state) or True),
            load_state=lambda dispatch_id: stored.get(dispatch_id),
            save_state=lambda dispatch_id, state: stored.__setitem__(dispatch_id, state),
            delete_state=lambda dispatch_id: (deleted.append(dispatch_id), stored.pop(dispatch_id, None)),
            executor=lambda **_kwargs: (_ for _ in ()).throw(
                RunnerDispatchValidationError("entrypoint must be a safe relative path")
            ),
            recover_receipt=lambda **_kwargs: None,
        )

    assert deleted == [DISPATCH_ID]
    assert stored == {}


def test_common_dispatch_uncertain_persists_error_and_exposes_it_on_replay() -> None:
    """E146: 真正的不确定 IO 故障应把脱敏摘要存入 uncertain 缓存并在重放报错中带出，且脱敏凭据。"""
    from src.plugin_sdk.runner_dispatch import RunnerDispatchUncertainError

    stored: dict[str, dict] = {}
    calls = 0

    def _executor(**_kwargs):
        """模拟不确定 IO 故障的执行器。"""
        nonlocal calls
        calls += 1
        raise RunnerDispatchUncertainError(
            "node rpc timeout after 30s Bearer super-secret-jwt https://s3.local/a?X-Amz-Signature=deadbeef"
        )

    def _run():
        """执行一次完整派发流程。"""
        return dispatch_runner_envelope_v3(
            _Plugin(),
            _payload(),
            runner_kind="docker",
            runner_plugin_id=RUNNER_PLUGIN_ID,
            expected_caller_plugin_id=EXPECTED_CALLER,
            trusted_caller_plugin_id=EXPECTED_CALLER,
            invocation_actor_user_id=42,
            coerce_dtos=_coerce_dtos,
            claim_state=lambda dispatch_id, state: (
                False if dispatch_id in stored else (stored.__setitem__(dispatch_id, state) or True)
            ),
            load_state=lambda dispatch_id: stored.get(dispatch_id),
            save_state=lambda dispatch_id, state: stored.__setitem__(dispatch_id, state),
            delete_state=lambda dispatch_id: stored.pop(dispatch_id, None),
            executor=_executor,
            recover_receipt=lambda **_kwargs: None,
        )

    with pytest.raises(RunnerDispatchUncertainError, match="node rpc timeout after 30s"):
        _run()
    assert stored[DISPATCH_ID]["status"] == "uncertain"
    assert "node rpc timeout after 30s" in stored[DISPATCH_ID]["error"]
    assert "super-secret-jwt" not in stored[DISPATCH_ID]["error"]
    assert "deadbeef" not in stored[DISPATCH_ID]["error"]

    with pytest.raises(RunnerDispatchUncertainError, match="node rpc timeout after 30s") as replay_exc:
        _run()
    assert "super-secret-jwt" not in str(replay_exc.value)
    assert "deadbeef" not in str(replay_exc.value)
    assert calls == 1


def test_host_ops_port_adapter_marks_nested_ok_false_as_failed(monkeypatch) -> None:
    """E146: 节点插件动作在 RPC 双层信封内返回 ok=False 时必须判定为 failed 并保留原因。"""
    from src.apps.plugin.core import port_adapters
    from src.apps.plugin.core.registry import PluginRegistry

    cache_store: dict[str, object] = {}

    class _FakeCache:
        """内存缓存替身，用于捕获写入缓存的数据。"""

        def set(self, key, value, timeout=None):
            """写入缓存条目。"""
            cache_store[key] = value

        def get(self, key, default=None):
            """读取缓存条目。"""
            return cache_store.get(key, default)

    monkeypatch.setattr(port_adapters, "cache", _FakeCache())
    monkeypatch.setattr(
        PluginRegistry,
        "get_node_action",
        lambda _self, _action: {"direction": "panel_to_node", "timeout_seconds": 30},
    )
    monkeypatch.setattr(
        port_adapters.default_plugin_rpc,
        "invoke",
        lambda *_a, **_kw: {
            "plugin_id": "training-runner-venv",
            "action": "plugin:training-runner-venv:launch",
            "request_id": "req-e146",
            "ok": True,
            "result": {"ok": False, "message": "训练启动参数无效: entrypoint must be a safe relative path"},
            "error": "",
        },
    )
    adapter = port_adapters.HostOpsPortAdapter("training-runner-venv")
    dispatched = adapter.dispatch_node_action(
        {"user_id": 1}, "node-1", "plugin:training-runner-venv:launch", {"request_id": "req-e146"},
    )
    assert dispatched["status"] == "failed"
    op_result = adapter.get_node_operation_result({"user_id": 1}, "req-e146")
    assert op_result["status"] == "failed"
    assert "entrypoint must be a safe relative path" in op_result["error"]
