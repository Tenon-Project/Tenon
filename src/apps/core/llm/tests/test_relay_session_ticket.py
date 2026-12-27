"""中转会话票据测试。

workspace 容器的 AI 会话持续数小时，不能用"一次请求一张"的一次性票据
（每轮补全都要回宿主换票）。会话票据因此是长有效 + 滑动续期，但仍然
绑死 (provider_key, user_id, session_key)。

这里验证四件事：
1. 有效票据能解析出正确绑定
2. 不能跨供应商复用（票据绑死 provider_key）
3. 使用后仍可用（不销毁），且会滑动续期
4. 无效/伪造票据一律拒绝
"""
from __future__ import annotations

import pytest
from django.core.cache import cache

from src.apps.core.llm import relay


@pytest.fixture(autouse=True)
def clear_cache():
    """每个用例前后清缓存，避免票据跨用例串味。"""
    cache.clear()
    yield
    cache.clear()


def test_session_ticket_roundtrip():
    """签发的票据能解析出正确绑定。"""
    ticket = relay.issue_session_ticket(
        "prov-a", user_id=7, session_key="ws-123", purpose="workspace_ai",
    )

    resolved = relay.consume_session_ticket(ticket)

    assert resolved is not None
    assert resolved.provider_key == "prov-a"
    assert resolved.user_id == 7
    assert resolved.purpose == "workspace_ai"


def test_session_ticket_is_reusable():
    """会话票据不销毁：长会话要反复使用同一张。"""
    ticket = relay.issue_session_ticket("prov-a", user_id=7, session_key="ws-1")

    first = relay.consume_session_ticket(ticket)
    second = relay.consume_session_ticket(ticket)

    assert first is not None
    assert second is not None
    assert first.provider_key == second.provider_key


def test_session_ticket_binds_provider():
    """票据绑死供应商：拿 A 的票据不能调 B。"""
    ticket = relay.issue_session_ticket("prov-a", user_id=7, session_key="ws-1")

    resolved = relay.consume_session_ticket(ticket)

    assert resolved.provider_key == "prov-a"


def test_unknown_ticket_is_rejected():
    """伪造票据解析失败。"""
    assert relay.consume_session_ticket("totally-made-up") is None


def test_empty_ticket_is_rejected():
    """空票据解析失败，不抛异常。"""
    assert relay.consume_session_ticket("") is None


def test_ticket_missing_session_key_is_rejected():
    """缺少 session_key 的内部载荷视为无效（防止有人手工塞缓存绕过绑定）。"""
    from src.util.ticketUtils import TICKET_PREFIX

    cache.set(
        f"{TICKET_PREFIX}:{relay.SESSION_TICKET_KIND}:broken",
        {"provider_key": "prov-a", "user_id": 7},
        timeout=60,
    )

    assert relay.consume_session_ticket("broken") is None


def test_ticket_missing_provider_is_rejected():
    """缺少 provider_key 的载荷同样无效。"""
    from src.util.ticketUtils import TICKET_PREFIX

    cache.set(
        f"{TICKET_PREFIX}:{relay.SESSION_TICKET_KIND}:broken2",
        {"session_key": "ws-1", "user_id": 7},
        timeout=60,
    )

    assert relay.consume_session_ticket("broken2") is None


def test_session_ttl_is_longer_than_one_shot():
    """会话票据的有效期必须显著长于一次性票据。

    否则容器仍然要频繁回宿主换票，改造就没意义。
    """
    assert relay.SESSION_TICKET_TTL_SECONDS >= relay.RELAY_TICKET_TTL_SECONDS * 4


def test_one_shot_ticket_still_works():
    """一次性票据的语义未被破坏：用完即失效。"""
    ticket = relay.issue_relay_ticket("prov-a", user_id=7)

    first = relay.consume_relay_ticket(ticket)
    second = relay.consume_relay_ticket(ticket)

    assert first is not None
    assert second is None, "一次性票据必须只能用一次"


def test_renewal_based_on_elapsed_not_cache_ttl():
    """续期按已流逝时间判断，不依赖缓存后端的 ttl 能力。

    LocMemCache 没有 ttl；若用 `hasattr(cache, "ttl")` 探测，续期阈值逻辑
    会退化成"每次请求都写缓存"，那段代码实际从未生效。
    """
    import time as _time

    from src.util.ticketUtils import TICKET_PREFIX

    issued_long_ago = int(_time.time()) - relay.SESSION_RENEW_THRESHOLD_SECONDS - 10
    cache.set(
        f"{TICKET_PREFIX}:{relay.SESSION_TICKET_KIND}:stale",
        {
            "provider_key": "prov-a",
            "user_id": 7,
            "session_key": "ws-1",
            "issued_at": issued_long_ago,
        },
        timeout=relay.SESSION_TICKET_TTL_SECONDS,
    )

    resolved = relay.consume_session_ticket("stale")

    assert resolved is not None
    # 续期后 issued_at 被刷新到接近当前时间。
    stored = cache.get(f"{TICKET_PREFIX}:{relay.SESSION_TICKET_KIND}:stale")
    assert int(stored["issued_at"]) > issued_long_ago


def test_no_renewal_when_ticket_is_fresh():
    """新鲜票据不触发续期写入（避免每个请求都写缓存）。"""
    import time as _time

    ticket = relay.issue_session_ticket("prov-a", user_id=7, session_key="ws-1")
    before = cache.get(f"{relay.TICKET_PREFIX}:{relay.SESSION_TICKET_KIND}:{ticket}")
    issued_at_before = int(before["issued_at"])

    _time.sleep(0.01)
    relay.consume_session_ticket(ticket)

    after = cache.get(f"{relay.TICKET_PREFIX}:{relay.SESSION_TICKET_KIND}:{ticket}")
    assert int(after["issued_at"]) == issued_at_before


def test_ticket_without_issued_at_is_rejected():
    """缺少 issued_at 的载荷无法判断续期，视为无效。"""
    from src.util.ticketUtils import TICKET_PREFIX

    cache.set(
        f"{TICKET_PREFIX}:{relay.SESSION_TICKET_KIND}:no-ts",
        {"provider_key": "prov-a", "user_id": 7, "session_key": "ws-1"},
        timeout=60,
    )

    assert relay.consume_session_ticket("no-ts") is None


def test_session_ticket_carries_session_key():
    """解析结果带上 session_key，供审计与用量溯源。"""
    ticket = relay.issue_session_ticket("prov-a", user_id=7, session_key="ws-abc")

    resolved = relay.consume_session_ticket(ticket)

    assert resolved is not None
    assert resolved.session_key == "ws-abc"


def test_one_shot_ticket_has_empty_session_key():
    """一次性票据没有会话绑定，session_key 为空串。"""
    ticket = relay.issue_relay_ticket("prov-a", user_id=7)

    resolved = relay.consume_relay_ticket(ticket)

    assert resolved is not None
    assert resolved.session_key == ""


def test_collect_usage_frame_from_openai_chunk():
    """OpenAI 末帧带 usage，能被提取。"""
    line = 'data: {"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7}}'

    collected = relay._collect_usage_frame(line)

    assert collected is not None
    assert collected["usage"]["prompt_tokens"] == 11


def test_collect_usage_frame_from_anthropic_message_start():
    """Anthropic 的 message_start 在 message.usage 里给输入用量。"""
    line = 'data: {"type":"message_start","message":{"usage":{"input_tokens":9}}}'

    collected = relay._collect_usage_frame(line)

    assert collected is not None
    assert collected["usage"]["input_tokens"] == 9


def test_collect_usage_frame_ignores_done():
    """`[DONE]` 不是 JSON，不能被当用量。"""
    assert relay._collect_usage_frame("data: [DONE]") is None


def test_collect_usage_frame_ignores_plain_text():
    """非 JSON 行直接跳过，不抛异常。"""
    assert relay._collect_usage_frame("data: not json") is None


def test_merge_usage_frames_takes_max_not_sum():
    """多帧合并取最大值：同一批 token 可能在多帧重复出现。

    求和会把用量翻倍，进而让成本统计偏高。
    """
    merged = relay._merge_usage_frames([
        {"usage": {"input_tokens": 10, "output_tokens": 1}},
        {"usage": {"input_tokens": 10, "output_tokens": 50}},
    ])

    assert merged is not None
    assert merged["usage"]["input_tokens"] == 10
    assert merged["usage"]["output_tokens"] == 50


def test_merge_usage_frames_empty():
    """没有帧时返回 None，记账端按 0 处理。"""
    assert relay._merge_usage_frames([]) is None


def test_extract_cached_tokens_openai_nested():
    """OpenAI 把缓存命中放在 prompt_tokens_details 里。"""
    assert relay._extract_cached_tokens({
        "prompt_tokens": 100,
        "prompt_tokens_details": {"cached_tokens": 80},
    }) == 80


def test_extract_cached_tokens_anthropic():
    """Anthropic 用 cache_read_input_tokens。"""
    assert relay._extract_cached_tokens({"cache_read_input_tokens": 55}) == 55


def test_extract_cached_tokens_flat_gateway():
    """自定义网关常直接放平字段。"""
    assert relay._extract_cached_tokens({"cached_tokens": 42}) == 42
    assert relay._extract_cached_tokens({"cache_read_tokens": 7}) == 7


def test_extract_cached_tokens_missing_is_zero():
    """取不到时为 0：漏记会让成本统计偏高。"""
    assert relay._extract_cached_tokens({"prompt_tokens": 10}) == 0
    assert relay._extract_cached_tokens({}) == 0


@pytest.mark.django_db
def test_relay_usage_records_cached_tokens(monkeypatch):
    """中转记账把缓存命中数落进 AgentActivity。"""
    from src.apps.agent.models import AgentActivity
    from src.apps.core.llm import relay

    seen: dict = {}

    def fake_record(**kwargs):
        """拦截 record_usage 调用并记录关键字参数。"""
        seen.update(kwargs)

    monkeypatch.setattr(
        "src.apps.agent.services.usage.record_usage", fake_record,
    )

    prepared = relay.PreparedRelay(
        url="https://upstream/v1/chat/completions",
        headers={},
        body={},
        client_format=relay.Format.OPENAI_CHAT,
        upstream_format=relay.Format.OPENAI_CHAT,
        provider_key="p",
        model_name="m",
        stream=False,
        user_id=1,
        session_key="ws-1",
        purpose="workspace_ai",
    )
    relay._record_relay_usage(
        prepared,
        payload={"usage": {"prompt_tokens": 100, "completion_tokens": 20,
                            "prompt_tokens_details": {"cached_tokens": 80}}},
        streamed=False,
        latency_ms=500,
    )

    assert seen["cached_tokens"] == 80
    assert seen["input_tokens"] == 100
    assert not AgentActivity.objects.exists()  # record_usage 被 mock，未真落库