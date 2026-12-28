"""工作负载 Runner 对 Scheduler V3 信封的中性幂等接收契约。"""

from __future__ import annotations

from hashlib import sha256
from json import dumps
from math import isfinite
from re import IGNORECASE, compile as compile_regex, fullmatch
from typing import Callable

from src.plugin_sdk.workload import (
    GpuAllocationForRunner,
    JobSpecForRunner,
    NodeGpuAssignment,
    RunnerDispatchReceipt,
)

_TOP_FIELDS = {
    "dispatch_id",
    "queue_entry_id",
    "queue_entry_version",
    "job_id",
    "runner_kind",
    "runner_plugin_id",
    "job_spec",
    "allocation",
    "actor_context",
}
_JOB_FIELDS = {
    "job_id",
    "project_id",
    "env_preset_version_spec",
    "entrypoint",
    "args",
    "env_vars",
    "working_dir",
    "timeout_seconds",
    "repro_bundle",
    "dataset_version_refs",
    "secret_refs",
    "secret_bindings",
    "code_repo_ref",
    "service_endpoints",
    "submitted_by_user_id",
}
_MAX_DEPTH = 16
_MAX_NODES = 16_384
_MAX_CONTAINER = 2_048
_MAX_STRING = 16_384
# job_spec 会携带短时有效的凭据（数据集 presigned_url、venv 依赖的
# requirements/wheelhouse 地址、Runner 每 tick 重新签发的 tracking token 等）。
# 派发幂等摘要必须只覆盖逻辑载荷：签名变化但 dispatch_id 保持不变时，若对原始
# 载荷取摘要，同一 dispatch 会被误判为“dispatch_id 被不同载荷重用”。
_EPHEMERAL_PAYLOAD_FIELDS = frozenset({
    'presigned_url', 'expires_at', 'expires_in',
    'requirements_url', 'requirements_presigned_url',
    'wheelhouse_url', 'wheelhouse_presigned_url',
})
# 短时凭据以 `(name, value)` 对出现时只保留变量名。
_EPHEMERAL_ENV_NAMES = frozenset({'SM_TRACKING_TOKEN'})
_EPHEMERAL_PLACEHOLDER = '[ephemeral]'


def _stable_dispatch_projection(value: object) -> object:
    """返回派发幂等摘要使用的稳定投影（递归抹平短时凭据）。

    Args:
        value: 已复制的 dispatch 载荷 JSON 树。

    Returns:
        同结构副本：签名地址字段与短时内部环境变量的值替换为占位符；
        真实载荷仍原样交给 Runner。
    """
    if isinstance(value, dict):
        return {
            str(key): (
                _EPHEMERAL_PLACEHOLDER
                if str(key) in _EPHEMERAL_PAYLOAD_FIELDS
                else _stable_dispatch_projection(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        if (
            len(value) == 2
            and isinstance(value[0], str)
            and value[0] in _EPHEMERAL_ENV_NAMES
        ):
            return [value[0], _EPHEMERAL_PLACEHOLDER]
        return [_stable_dispatch_projection(item) for item in value]
    return value


class RunnerDispatchInProgressError(RuntimeError):
    """同一 dispatch 正由另一个调用执行；调用方可以重试。"""


class RunnerDispatchCompensatedError(RuntimeError):
    """本次失败已确认没有遗留执行资源，可以安全重试。"""


class RunnerDispatchValidationError(RunnerDispatchCompensatedError):
    """确定性派发载荷或启动参数校验失败；已确认未启动外部执行资源，可直接结算失败。"""


class RunnerDispatchUncertainError(RuntimeError):
    """可能已经启动执行资源，禁止自动重放。"""


DispatchExecutor = Callable[..., RunnerDispatchReceipt]
DispatchRecovery = Callable[..., RunnerDispatchReceipt | None]


def _strict_text(
    value: object,
    *,
    field_name: str,
    maximum: int,
) -> str:
    """校验字段为精确、非空、无控制字符且未超长的 UTF-8 字符串。"""
    if type(value) is not str:
        raise TypeError(f"{field_name} 必须是精确字符串")
    if not value or value != value.strip() or len(value) > maximum:
        raise ValueError(f"{field_name} 无效")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field_name} 必须是有效 UTF-8") from exc
    if any(
        character.isspace()
        or ord(character) < 32
        or ord(character) == 127
        for character in value
    ):
        raise ValueError(f"{field_name} 包含非法字符")
    return value


def _copy_json(
    value: object,
    *,
    field_name: str,
    depth: int = 0,
    counter: list[int] | None = None,
) -> object:
    """递归复制并校验 JSON 值：限制深度、节点数、容器与字符串规模，拒绝非精确类型。"""
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > _MAX_NODES:
        raise ValueError(f"{field_name} JSON 节点过多")
    if depth > _MAX_DEPTH:
        raise ValueError(f"{field_name} JSON 深度过大")
    if value is None or type(value) in {bool, int}:
        return value
    if type(value) is float:
        if not isfinite(value):
            raise ValueError(f"{field_name} JSON 浮点数必须有限")
        return 0.0 if value == 0.0 else value
    if type(value) is str:
        if len(value) > _MAX_STRING:
            raise ValueError(f"{field_name} JSON 字符串过长")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"{field_name} JSON 字符串必须是 UTF-8") from exc
        return value
    if type(value) is list:
        if len(value) > _MAX_CONTAINER:
            raise ValueError(f"{field_name} JSON 容器过大")
        return [
            _copy_json(
                item,
                field_name=f"{field_name}[{index}]",
                depth=depth + 1,
                counter=counter,
            )
            for index, item in enumerate(value)
        ]
    if type(value) is dict:
        if len(value) > _MAX_CONTAINER:
            raise ValueError(f"{field_name} JSON 容器过大")
        result: dict[str, object] = {}
        for key in sorted(value):
            if type(key) is not str:
                raise TypeError(f"{field_name} JSON key 必须是精确字符串")
            result[key] = _copy_json(
                value[key],
                field_name=f"{field_name}.{key}",
                depth=depth + 1,
                counter=counter,
            )
        return result
    raise TypeError(f"{field_name} 包含非精确 JSON 类型")


def _require_fields(value: object, expected: set[str], *, field_name: str) -> dict:
    """校验值为精确 dict 且字段集合与预期完全一致，否则抛出异常。"""
    if type(value) is not dict:
        raise TypeError(f"{field_name} 必须是精确 dict")
    if set(value) != expected:
        raise ValueError(f"{field_name} 字段集合无效")
    return value


def _parse_request(
    plugin: object,
    payload: object,
    *,
    runner_kind: str,
    runner_plugin_id: str,
    expected_caller_plugin_id: object,
    trusted_caller_plugin_id: object,
    invocation_actor_user_id: object,
    coerce_dtos: Callable[[dict, dict], tuple[object, object]],
) -> tuple[dict, str]:
    """严格校验派发信封，返回（复制后的请求 dict，幂等摘要）。

    校验调用方身份、最终用户、job_spec 与 GPU 分配结构，
    摘要只覆盖抹平短时凭据后的稳定投影。
    """
    expected_caller = _strict_text(
        expected_caller_plugin_id,
        field_name="expected caller plugin_id",
        maximum=128,
    )
    if (
        type(trusted_caller_plugin_id) is not str
        or trusted_caller_plugin_id != expected_caller
    ):
        raise ValueError("可信 invocation caller 与预期 caller 不匹配")
    if (
        type(invocation_actor_user_id) is not int
        or invocation_actor_user_id <= 0
    ):
        raise ValueError("可信 invocation actor user_id 必须是精确正整数")
    raw = _require_fields(payload, _TOP_FIELDS, field_name="dispatch payload")
    copied = _copy_json(raw, field_name="dispatch payload")
    if type(copied) is not dict:
        raise TypeError("dispatch payload 必须是 JSON object")
    dispatch_id = _strict_text(
        copied["dispatch_id"],
        field_name="dispatch_id",
        maximum=64,
    )
    if fullmatch(r"[0-9a-f]{64}", dispatch_id) is None:
        raise ValueError("dispatch_id 必须是 64 位小写 SHA-256")
    _strict_text(copied["queue_entry_id"], field_name="queue_entry_id", maximum=128)
    version = copied["queue_entry_version"]
    if type(version) is not int or version < 1 or version > 2**63 - 1:
        raise ValueError("queue_entry_version 必须是精确正整数")
    job_id = _strict_text(copied["job_id"], field_name="job_id", maximum=64)
    if copied["runner_kind"] != runner_kind:
        raise ValueError("runner_kind 与目标 Runner 不匹配")
    if copied["runner_plugin_id"] != runner_plugin_id:
        raise ValueError("runner_plugin_id 与目标 Runner 不匹配")
    runtime_plugin_id = _strict_text(
        plugin.plugin_id,
        field_name="runtime plugin_id",
        maximum=128,
    )
    if runtime_plugin_id != runner_plugin_id:
        raise ValueError("runtime plugin identity 与目标 Runner 不匹配")

    actor = _require_fields(
        copied["actor_context"],
        {"user_id", "is_superuser", "service_caller_plugin_id"},
        field_name="actor_context",
    )
    if type(actor["user_id"]) is not int or actor["user_id"] <= 0:
        raise ValueError("actor user_id 必须是精确正整数")
    if actor["is_superuser"] is not False:
        raise ValueError("actor is_superuser 必须为 false")
    if actor["service_caller_plugin_id"] != expected_caller:
        raise ValueError("payload service caller 与预期 caller 不匹配")
    if actor["user_id"] != invocation_actor_user_id:
        raise ValueError("payload actor user_id 与可信 invocation 不匹配")

    job = _require_fields(copied["job_spec"], _JOB_FIELDS, field_name="job_spec")
    if job["job_id"] != job_id:
        raise ValueError("job_spec job_id 与 dispatch 不匹配")
    _strict_text(job["project_id"], field_name="job_spec.project_id", maximum=128)
    for field_name in ("entrypoint", "working_dir"):
        value = job[field_name]
        if type(value) is not str or not value or value != value.strip():
            raise ValueError(f"job_spec.{field_name} 必须是精确非空字符串")
    env = job["env_preset_version_spec"]
    if type(env) is not dict or env.get("kind") != runner_kind:
        raise ValueError("job_spec env kind 与目标 Runner 不匹配")
    if type(job["timeout_seconds"]) is not int or job["timeout_seconds"] < 0:
        raise ValueError("job_spec timeout_seconds 必须是精确非负整数")
    if type(job["args"]) is not list or type(job["env_vars"]) is not list:
        raise TypeError("job_spec args/env_vars 必须是精确 list")
    if any(type(item) is not str for item in job["args"]):
        raise TypeError("job_spec args 元素必须是精确字符串")
    if not all(
        type(item) is list
        and len(item) == 2
        and type(item[0]) is str
        and type(item[1]) is str
        for item in job["env_vars"]
    ):
        raise ValueError("job_spec env_vars shape 无效")
    if type(job["repro_bundle"]) is not dict:
        raise TypeError("job_spec repro_bundle 必须是精确 dict")
    if type(job["dataset_version_refs"]) is not list or any(
        type(item) is not dict for item in job["dataset_version_refs"]
    ):
        raise TypeError("job_spec dataset_version_refs 必须是精确 dict 列表")
    if type(job["secret_refs"]) is not list or any(
        type(item) is not str or not item or item != item.strip()
        for item in job["secret_refs"]
    ):
        raise ValueError("job_spec secret_refs 必须是精确非空字符串列表")
    if type(job["secret_bindings"]) is not list or not all(
        type(item) is dict
        and set(item) == {"env_name", "secret_ref"}
        and type(item["env_name"]) is str
        and type(item["secret_ref"]) is str
        for item in job["secret_bindings"]
    ):
        raise ValueError("job_spec secret_bindings shape 无效")
    submitted_by = job["submitted_by_user_id"]
    if type(submitted_by) is not int or submitted_by < 0:
        raise ValueError("job_spec.submitted_by_user_id 必须是精确非负整数")
    if type(job["code_repo_ref"]) is not dict or any(
        type(key) is not str or type(value) is not str
        for key, value in job["code_repo_ref"].items()
    ):
        raise TypeError("job_spec code_repo_ref 必须是精确字符串映射")
    if type(job["service_endpoints"]) is not list or not all(
        type(item) is dict
        and set(item) == {"name", "protocol", "container_port", "base_path"}
        and type(item["name"]) is str
        and type(item["protocol"]) is str
        and type(item["container_port"]) is int
        and type(item["base_path"]) is str
        for item in job["service_endpoints"]
    ):
        raise ValueError("job_spec service_endpoints shape 无效")

    allocation = _require_fields(
        copied["allocation"],
        {"job_id", "assignments"},
        field_name="allocation",
    )
    if allocation["job_id"] != job_id:
        raise ValueError("allocation job_id 与 dispatch 不匹配")
    assignments = allocation["assignments"]
    if type(assignments) is not list or len(assignments) != 1:
        raise ValueError("单条 dispatch 必须包含一个 assignment")
    assignment = _require_fields(
        assignments[0],
        {"node_uuid", "gpu_indices", "rendezvous"},
        field_name="allocation assignment",
    )
    _strict_text(assignment["node_uuid"], field_name="node_uuid", maximum=64)
    indices = assignment["gpu_indices"]
    if (
        type(indices) is not list
        or any(type(index) is not int or index < 0 or index > 65_535 for index in indices)
        or len(indices) != len(set(indices))
    ):
        raise ValueError("allocation gpu_indices 无效")
    if assignment["rendezvous"] is not None:
        if runner_kind != "docker" or not indices:
            raise ValueError("当前 Runner 或设备不支持分布式派发")
        rendezvous = _require_fields(
            assignment["rendezvous"],
            {"gang_id", "master_addr", "master_port", "world_size", "rank", "node_rank", "rdzv_secret"},
            field_name="rendezvous",
        )
        from uuid import UUID
        gang_id = str(UUID(rendezvous["gang_id"]))
        if gang_id != rendezvous["gang_id"]:
            raise ValueError("rendezvous.gang_id 无效")
        if (
            type(rendezvous["master_addr"]) is not str
            or fullmatch(r"[A-Za-z0-9.-]{1,253}", rendezvous["master_addr"]) is None
            or type(rendezvous["world_size"]) is not int
            or type(rendezvous["rank"]) is not int
            or rendezvous["rank"] + len(indices) > rendezvous["world_size"]
            or type(rendezvous["rdzv_secret"]) is not str
            or len(rendezvous["rdzv_secret"]) > 256
        ):
            raise ValueError("rendezvous 成员规格无效")

    job_dto, allocation_dto = coerce_dtos(job, allocation)
    if (
        type(job_dto) is not JobSpecForRunner
        or type(allocation_dto) is not GpuAllocationForRunner
        or len(allocation_dto.assignments) != 1
        or type(allocation_dto.assignments[0]) is not NodeGpuAssignment
    ):
        raise TypeError("公开 Runner DTO 类型必须精确")
    if (
        job_dto.job_id != job_id
        or allocation_dto.job_id != job_id
        or allocation_dto.assignments[0].node_uuid != assignment["node_uuid"]
    ):
        raise ValueError("公开 Runner DTO 与 dispatch 身份不一致")
    canonical = dumps(
        _stable_dispatch_projection(copied),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return copied, sha256(canonical).hexdigest()


_CREDENTIAL_PATTERNS = (
    compile_regex(r"(?i)\bBearer\s+\S+"),
    compile_regex(r"(?i)\b(?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token)=[^&\s\"']+"),
    compile_regex(r"(?i)\b(?:token|password|passwd|secret|apikey|api_key|sig|signature)=[^&\s\"']+"),
    compile_regex(r"(https?://[^\s?\"']+)\?[^\s\"']+"),
)


def _collect_request_secrets(value: object, *, _out: list[str] | None = None) -> list[str]:
    """递归收集载荷中的短时凭据值，供错误摘要脱敏使用。"""
    out = _out if _out is not None else []
    if isinstance(value, dict):
        secret_env_names: set[str] = set()
        bindings = value.get("secret_bindings")
        if isinstance(bindings, list):
            for item in bindings:
                if isinstance(item, dict) and isinstance(item.get("env_name"), str):
                    secret_env_names.add(item["env_name"])
        for key, item in value.items():
            key_str = str(key)
            if key_str in _EPHEMERAL_PAYLOAD_FIELDS and isinstance(item, str) and len(item) >= 8:
                out.append(item)
            elif key_str == "env_vars" and isinstance(item, list):
                for pair in item:
                    if (
                        isinstance(pair, list)
                        and len(pair) == 2
                        and isinstance(pair[0], str)
                        and isinstance(pair[1], str)
                        and (pair[0] in _EPHEMERAL_ENV_NAMES or pair[0] in secret_env_names)
                        and len(pair[1]) >= 4
                    ):
                        out.append(pair[1])
            elif key_str == "rdzv_secret" and isinstance(item, str) and len(item) >= 4:
                out.append(item)
            else:
                _collect_request_secrets(item, _out=out)
    elif isinstance(value, list):
        if (
            len(value) == 2
            and isinstance(value[0], str)
            and value[0] in _EPHEMERAL_ENV_NAMES
            and isinstance(value[1], str)
            and len(value[1]) >= 4
        ):
            out.append(value[1])
        else:
            for item in value:
                _collect_request_secrets(item, _out=out)
    return out


def _safe_uncertain_error_summary(exc: BaseException, *, request: dict | None = None) -> str:
    """提取用于状态缓存和重放诊断的有界、已脱敏、无控制字符错误摘要。"""
    text = str(exc or "").strip()
    if request is not None:
        for secret in _collect_request_secrets(request):
            if secret and secret in text:
                text = text.replace(secret, "[REDACTED]")
    text = _CREDENTIAL_PATTERNS[0].sub("Bearer [REDACTED]", text)
    text = _CREDENTIAL_PATTERNS[1].sub("[REDACTED_QUERY]", text)
    text = _CREDENTIAL_PATTERNS[2].sub("[REDACTED_SECRET]", text)
    text = _CREDENTIAL_PATTERNS[3].sub(r"\1?[REDACTED]", text)
    cleaned = "".join(
        " " if (ord(ch) < 32 or 127 <= ord(ch) <= 159) else ch
        for ch in text
    ).strip()
    return cleaned[:240]


def _receipt_from_state(state: dict) -> RunnerDispatchReceipt:
    """从已完成的状态缓存中还原并校验派发回执。"""
    raw = state.get("receipt")
    if type(raw) is not dict:
        raise ValueError("completed dispatch state 缺少 receipt")
    if set(raw) != {
        "dispatch_id",
        "job_id",
        "runner_kind",
        "runner_plugin_id",
        "exec_handle_id",
        "node_uuid",
        "resource_id",
    }:
        raise ValueError("completed dispatch receipt 字段集合无效")
    return RunnerDispatchReceipt(**raw)


def _validate_receipt(
    value: object,
    *,
    request: dict,
    runner_kind: str,
    runner_plugin_id: str,
) -> RunnerDispatchReceipt:
    """校验 executor 回执与 dispatch 身份一致，返回重建后的回执。"""
    if type(value) is not RunnerDispatchReceipt:
        raise TypeError("executor receipt 必须是精确 RunnerDispatchReceipt")
    rebuilt = RunnerDispatchReceipt(**value.to_payload())
    assignment = request["allocation"]["assignments"][0]
    if (
        rebuilt.dispatch_id != request["dispatch_id"]
        or rebuilt.job_id != request["job_id"]
        or rebuilt.runner_kind != runner_kind
        or rebuilt.runner_plugin_id != runner_plugin_id
        or rebuilt.node_uuid != assignment["node_uuid"]
        or rebuilt.exec_handle_id != f"dispatch-{request['dispatch_id']}"
    ):
        raise ValueError("executor receipt 与 dispatch 身份不一致")
    return rebuilt


def dispatch_runner_envelope_v3(
    plugin: object,
    payload: object,
    *,
    runner_kind: str,
    runner_plugin_id: str,
    expected_caller_plugin_id: object,
    trusted_caller_plugin_id: object,
    invocation_actor_user_id: object,
    coerce_dtos: Callable[[dict, dict], tuple[object, object]],
    claim_state: Callable[[str, dict], bool],
    load_state: Callable[[str], dict | None],
    save_state: Callable[[str, dict], None],
    delete_state: Callable[[str], None],
    executor: DispatchExecutor,
    recover_receipt: DispatchRecovery,
    recover_uncertain_receipt: DispatchRecovery | None = None,
    reconcile_only: bool = False,
) -> RunnerDispatchReceipt:
    """原子 claim 一个 Scheduler V3 派发信封，首次启动执行。

    同一 ``dispatch_id`` 重复派发时：载荷摘要一致且已完成则直接重放
    相同回执；处理中或状态不确定时抛出对应异常，绝不重复启动。

    Args:
        plugin: 当前插件实例（提供 ``plugin_id`` 身份）。
        payload: 派发信封 JSON 载荷。
        runner_kind: 目标 Runner 类型。
        runner_plugin_id: 目标 Runner 插件 ID。
        expected_caller_plugin_id: 预期的可信调用方插件 ID。
        trusted_caller_plugin_id: 宿主注入的可信调用方插件 ID。
        invocation_actor_user_id: 宿主注入的可信最终用户 ID。
        coerce_dtos: 把 ``job_spec`` / ``allocation`` 转换为公开 DTO 的回调。
        claim_state: 原子 claim 状态回调；claim 成功返回 True。
        load_state: 读取状态缓存回调；不存在时返回 None。
        save_state: 写入状态缓存回调。
        delete_state: 删除状态缓存回调。
        executor: 首次启动执行的回调，必须返回 ``RunnerDispatchReceipt``。
        recover_receipt: 处理中（claimed）状态下恢复回执的回调。
        recover_uncertain_receipt: 不确定状态下只读对账的回调（可选）。
        reconcile_only: 为 True 时仅执行精确对账，不走常规 claim/executor 路径。

    Returns:
        与 dispatch 身份一致的执行回执。

    Raises:
        RunnerDispatchInProgressError: 同一 dispatch 正由其他调用执行。
        RunnerDispatchValidationError: 派发载荷校验失败，已确认未启动资源。
        RunnerDispatchUncertainError: 可能已启动执行资源，禁止自动重放。
    """
    request, request_digest = _parse_request(
        plugin,
        payload,
        runner_kind=runner_kind,
        runner_plugin_id=runner_plugin_id,
        expected_caller_plugin_id=expected_caller_plugin_id,
        trusted_caller_plugin_id=trusted_caller_plugin_id,
        invocation_actor_user_id=invocation_actor_user_id,
        coerce_dtos=coerce_dtos,
    )
    dispatch_id = request["dispatch_id"]
    claimed = {
        "status": "claimed",
        "request_digest": request_digest,
        "job_id": request["job_id"],
        "runner_kind": runner_kind,
        "runner_plugin_id": runner_plugin_id,
    }
    if reconcile_only:
        if recover_uncertain_receipt is None:
            raise RunnerDispatchUncertainError("dispatch exact reconciliation unavailable")
        # 专用对账即使缓存丢失也安全：它不会进入常规 claim/executor
        # 路径，且会拒绝摘要发生变化的对账请求。
        def verify_current(current):
            """校验当前状态与 claim 身份一致，不一致时抛出不确定错误。"""
            if current is not None and (type(current) is not dict or any(
                    current.get(k)!=v for k,v in claimed.items() if k!="status")):
                raise RunnerDispatchUncertainError("dispatch reconciliation identity mismatch")
        current=load_state(dispatch_id)
        verify_current(current)
        try:
            recovered=recover_uncertain_receipt(request=request,dispatch_id=dispatch_id,request_digest=request_digest)
            if recovered is None:
                raise RunnerDispatchUncertainError("dispatch actual start evidence unavailable")
            rebuilt=_validate_receipt(recovered,request=request,runner_kind=runner_kind,runner_plugin_id=runner_plugin_id)
            if current is None and not claim_state(dispatch_id,claimed):
                current=load_state(dispatch_id)
                if current is None:
                    raise RunnerDispatchUncertainError("dispatch reconciliation claim unavailable")
            verify_current(current)
            if isinstance(current,dict) and current.get("status")=="completed":
                existing=_validate_receipt(_receipt_from_state(current),request=request,
                    runner_kind=runner_kind,runner_plugin_id=runner_plugin_id)
                if existing!=rebuilt:
                    raise RunnerDispatchUncertainError("dispatch reconciliation receipt differs")
            save_state(dispatch_id,{**claimed,"status":"completed","receipt":rebuilt.to_payload()})
            return rebuilt
        except RunnerDispatchUncertainError:
            raise
        except Exception as exc:
            raise RunnerDispatchUncertainError("dispatch reconciliation proof unavailable") from exc
    if not claim_state(dispatch_id, claimed):
        current = load_state(dispatch_id)
        if type(current) is not dict:
            raise RunnerDispatchUncertainError("dispatch claim 状态不确定")
        if (
            current.get("request_digest") != request_digest
            or current.get("job_id") != request["job_id"]
            or current.get("runner_kind") != runner_kind
            or current.get("runner_plugin_id") != runner_plugin_id
        ):
            raise ValueError("dispatch_id 被不同载荷重用")
        status = current.get("status")
        if status == "completed":
            return _validate_receipt(
                _receipt_from_state(current),
                request=request,
                runner_kind=runner_kind,
                runner_plugin_id=runner_plugin_id,
            )
        if status == "claimed":
            recovered = recover_receipt(
                request=request,
                dispatch_id=dispatch_id,
                request_digest=request_digest,
            )
            if recovered is not None:
                rebuilt = _validate_receipt(
                    recovered,
                    request=request,
                    runner_kind=runner_kind,
                    runner_plugin_id=runner_plugin_id,
                )
                save_state(
                    dispatch_id,
                    {
                        **claimed,
                        "status": "completed",
                        "receipt": rebuilt.to_payload(),
                    },
                )
                return rebuilt
            raise RunnerDispatchInProgressError("dispatch 正在处理中")
        if status == "uncertain" and recover_uncertain_receipt is not None:
            # 可选启用的精确只读对账。回调严禁派发或改动工作负载，
            # 只能依据既有的不可变身份证据重建已启动执行的回执。
            try:
                recovered = recover_uncertain_receipt(
                    request=request, dispatch_id=dispatch_id, request_digest=request_digest)
                if recovered is not None:
                    rebuilt = _validate_receipt(recovered,request=request,runner_kind=runner_kind,
                                                runner_plugin_id=runner_plugin_id)
                    save_state(dispatch_id,{**claimed,"status":"completed","receipt":rebuilt.to_payload()})
                    return rebuilt
            except Exception:
                # 保持不确定状态；绝不落入 executor 路径。
                pass
        cached_error = str(current.get("error") or "").strip()
        if cached_error:
            raise RunnerDispatchUncertainError(
                f"dispatch 状态不确定，禁止自动重放（{cached_error}）"
            )
        raise RunnerDispatchUncertainError("dispatch 状态不确定，禁止自动重放")

    try:
        receipt = recover_receipt(
            request=request,
            dispatch_id=dispatch_id,
            request_digest=request_digest,
        )
        if receipt is None:
            receipt = executor(
                plugin=plugin,
                request=request,
                dispatch_id=dispatch_id,
                request_digest=request_digest,
            )
    except RunnerDispatchCompensatedError:
        delete_state(dispatch_id)
        raise
    except RunnerDispatchUncertainError as exc:
        uncertain_state = {**claimed, "status": "uncertain"}
        summary = _safe_uncertain_error_summary(exc, request=request)
        if summary:
            uncertain_state["error"] = summary
        save_state(dispatch_id, uncertain_state)
        raise
    except Exception as exc:
        save_state(
            dispatch_id,
            {**claimed, "status": "uncertain", "error": type(exc).__name__},
        )
        raise RunnerDispatchUncertainError(
            f"runner dispatch 不确定 ({type(exc).__name__})"
        ) from exc

    try:
        rebuilt = _validate_receipt(
            receipt,
            request=request,
            runner_kind=runner_kind,
            runner_plugin_id=runner_plugin_id,
        )
    except Exception as exc:
        save_state(
            dispatch_id,
            {**claimed, "status": "uncertain"},
        )
        raise RunnerDispatchUncertainError("executor receipt 不确定") from exc
    save_state(
        dispatch_id,
        {
            **claimed,
            "status": "completed",
            "receipt": rebuilt.to_payload(),
        },
    )
    return rebuilt


__all__ = (
    "DispatchExecutor",
    "DispatchRecovery",
    "RunnerDispatchCompensatedError",
    "RunnerDispatchInProgressError",
    "RunnerDispatchUncertainError",
    "RunnerDispatchValidationError",
    "dispatch_runner_envelope_v3",
)
