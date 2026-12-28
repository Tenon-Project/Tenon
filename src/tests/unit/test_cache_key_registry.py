"""缓存键注册表守门测试。

AGENTS.md 要求每个 Redis key 必须在 ``apps/core/config/cache_key_registry.py``
的 ``CACHE_KEY_SPECS`` 声明 owner / TTL / 丢失容忍度 / 恢复策略。

2026-11 审计发现该口径从未被执行：注册表只有 33 条，而 ``util/cache_keys``
导出 69 个常量、代码中另有大量字面量前缀在用，多数从未登记；另有三条
登记的"裸名前缀"与生产代码真实前缀不一致（如登记的 ``pending_result``
实际写入的是 ``sm:pending_result:``），使登记信息无法用于容量评估。

本测试固化两条规则：
1. ``util.cache_keys`` 每个 ``CACHE_*`` 字符串常量必须有对应登记项
   （按前缀包含关系匹配，允许 ``f"{CONST}_"`` 形态）；
2. 每条登记项必须是 5 元组且字段合法（owner 非空、ttl 为 int、
   loss_tolerance 在受控枚举内、recovery_strategy 非空）。
"""

from __future__ import annotations

from src.util.cache_keys import __dict__ as cache_keys_module

from src.apps.core.config.cache_key_registry import CACHE_KEY_SPECS

LOSS_TOLERANCES = frozenset({"acceptable", "recoverable", "critical"})

# 纯构建期/非缓存常量（如 TDengine 子表名）显式豁免。
NON_CACHE_ALLOWLIST = frozenset(
    {
        "CACHE_TTL_COMMAND_RESULT",
        "CACHE_TTL_API_COUNT",
        "CACHE_TTL_NODE_HANDSHAKE_METADATA",
        "CACHE_TTL_PLUGIN_ARTIFACT_UPLOAD",
        "CACHE_TTL_PLUGIN_REALTIME_STREAM",
        "CACHE_TTL_WORKER_DLQ",
        "CACHE_TTL_WORKER_IDEMPOTENCY",
        "CACHE_TTL_WORKER_QUEUE",
        "CACHE_TTL_WORKER_RESULT",
        "CACHE_TTL_WORKER_SCOPED_RESULT",
        "CACHE_TTL_TWO_FACTOR_TRUST",
        "CACHE_TTL_AGENT_APPROVAL_MEMORY",
        "CACHE_TTL_PLUGIN_DEVTOOLS_TRACE_MIN",
        "CACHE_TTL_PLUGIN_DEVTOOLS_TRACE_MAX",
        "CACHE_TTL_NODE_USAGE_EVENT_FINGERPRINT",
        "CACHE_TTL_NODE_USAGE_EVENT_MIN_INTERVAL",
        "CACHE_TTL_NODE_INFO_EVENT",
        "CACHE_TTL_NOTIFICATION_RATE_LIMIT",
        "CACHE_TTL_AUDIT_EXPORT_RATE_LIMIT",
        "CACHE_TTL_MCP_TOOLCATALOG",
        "CACHE_TTL_INSTALL_TOKEN",
        "CACHE_TTL_SYSTEM_SYNC_LOCK",
        "CACHE_TTL_RUNTIME_EVENT_NONCE",
    }
)


def _registered_prefixes() -> tuple[str, ...]:
    """返回注册表中全部已登记的缓存键前缀。"""
    return tuple(str(spec[0]) for spec in CACHE_KEY_SPECS)


def _matches(value: str, spec_prefix: str) -> bool:
    """按前缀包含关系判断常量是否已被某条规格覆盖。"""

    if value == spec_prefix:
        return True
    if value.rstrip(":") == spec_prefix.rstrip(":"):
        return True
    return spec_prefix.startswith(value) or value.startswith(spec_prefix)


def test_every_cache_key_constant_is_registered():
    """util.cache_keys 的每个键常量必须在注册表有条目。"""

    prefixes = _registered_prefixes()
    missing: list[str] = []
    for name, value in sorted(cache_keys_module.items()):
        if not name.startswith("CACHE_"):
            continue
        if not isinstance(value, str):
            continue
        if name in NON_CACHE_ALLOWLIST or name.startswith("CACHE_TTL_"):
            continue
        if not any(_matches(value, prefix) for prefix in prefixes):
            missing.append(f"{name}={value!r}")

    assert not missing, "以下缓存键常量未在 CACHE_KEY_SPECS 登记：" + repr(missing)


def test_cache_key_specs_are_well_formed():
    """每条规格必须是 5 元组且字段合法，且前缀不重复。"""

    seen: set[str] = set()
    problems: list[str] = []

    for spec in CACHE_KEY_SPECS:
        if len(spec) != 5:
            problems.append(f"元组长度 {len(spec)}: {spec!r}")
            continue
        prefix, owner, ttl, tolerance, recovery = spec
        if not isinstance(prefix, str) or not prefix:
            problems.append(f"prefix 非法: {prefix!r}")
        if not isinstance(owner, str) or not owner:
            problems.append(f"owner 为空: {prefix!r}")
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0:
            problems.append(f"ttl 非非负整数: {prefix!r} -> {ttl!r}")
        if tolerance not in LOSS_TOLERANCES:
            problems.append(f"loss_tolerance 非法: {prefix!r} -> {tolerance!r}")
        if not isinstance(recovery, str) or not recovery:
            problems.append(f"recovery_strategy 为空: {prefix!r}")
        if isinstance(prefix, str):
            if prefix in seen:
                problems.append(f"重复前缀: {prefix!r}")
            seen.add(prefix)

    assert not problems, "缓存键规格存在问题：" + repr(problems)


def test_command_dispatch_keys_use_real_production_prefixes():
    """回归：命令分发的三条登记键必须与生产代码真实前缀一致。

    早期登记用了裸名（pending_result / pending_result_stream /
    command_abort），而实际写入的是 sm:pending_result: / sm:command_stream:
    / sm:dispatch_abort:，导致登记信息无法用于容量评估。
    """

    from src.util.cache_keys import (
        CACHE_PREFIX_COMMAND_STREAM,
        CACHE_PREFIX_DISPATCH_ABORT,
        CACHE_PREFIX_PENDING_RESULT,
    )

    prefixes = set(_registered_prefixes())
    assert CACHE_PREFIX_PENDING_RESULT in prefixes
    assert CACHE_PREFIX_COMMAND_STREAM in prefixes
    assert CACHE_PREFIX_DISPATCH_ABORT in prefixes
    # 裸名不得再出现
    assert "pending_result" not in prefixes
    assert "pending_result_stream" not in prefixes
    assert "command_abort" not in prefixes
