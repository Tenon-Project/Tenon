"""LLM 治理层退避重试的单元测试。

覆盖限流判定与退避时长选择，以及受治理模型在限流下真的退避后重试
（而不是撞满短退避就失败）这一行为。不依赖真实上游：模型用桩替代，
sleep 被替换为记录函数以断言退避时长。
"""

from __future__ import annotations

import asyncio
from typing import ClassVar

import pytest
from pydantic_ai.exceptions import (
    ModelOverloadedError,
    ModelRateLimitError,
    ModelServerError,
)
from pydantic_ai.models.openai import OpenAIChatModel

from src.apps.core.llm.governance import (
    DEFAULT_RATE_LIMIT_BASE_DELAY,
    _is_rate_limited,
    _retry_delay,
)


def _rate_error(retry_after: float | None = None) -> ModelRateLimitError:
    """构造一个 pydantic_ai 风格的限流错误（无 status_code 属性）。"""
    return ModelRateLimitError(
        "deepseek-flash",
        "status_code: 429, model_name: deepseek-flash, body: {'type': 'rate_limit_error'}",
        provider_error_type="rate_limit_error",
        retry_after=retry_after,
    )


def test_is_rate_limited_by_provider_type() -> None:
    """pydantic_ai 的 429 错误没有 status_code，靠 provider 错误类型判定。"""
    assert _is_rate_limited(_rate_error()) is True


def test_is_rate_limited_by_status_code() -> None:
    """带显式 status_code=429 的异常（非 pydantic_ai 来源）也判定为限流。"""

    class _StatusError(RuntimeError):
        """携带显式 HTTP 状态码的伪造异常。"""

        status_code = 429

    assert _is_rate_limited(_StatusError()) is True


def test_is_rate_limited_by_overloaded() -> None:
    """overloaded 与 rate limit 语义等价，走限流退避。"""
    assert _is_rate_limited(ModelOverloadedError("m", "overloaded")) is True


def test_is_rate_limited_false_for_plain_server_error() -> None:
    """普通 5xx 不属于限流，走通用退避而不是限流长退避。"""
    assert _is_rate_limited(ModelServerError("m", "internal error")) is False
    assert _is_rate_limited(RuntimeError("connection reset")) is False


def test_is_rate_limited_by_text_marker() -> None:
    """文本里带 rate_limit / 429 标记的裸异常也能识别。"""
    assert _is_rate_limited(RuntimeError("upstream 429 too many requests")) is True
    assert _is_rate_limited(RuntimeError("rate_limit_exceeded")) is True


def test_retry_delay_prefers_explicit_retry_after() -> None:
    """上游显式 Retry-After 最权威，直接采用（封顶 30s）。"""
    assert _retry_delay(_rate_error(retry_after=15.0), 1) == 15.0
    # 超过封顶时压到限流上限。
    assert _retry_delay(_rate_error(retry_after=120.0), 1) == 30.0


def test_retry_delay_rate_limited_uses_long_backoff() -> None:
    """限流走 10s 起点、30s 封顶：TPM 窗口按分钟重置，短退避没有意义。"""
    error = _rate_error()
    assert _retry_delay(error, 1) == DEFAULT_RATE_LIMIT_BASE_DELAY
    assert _retry_delay(error, 2) == DEFAULT_RATE_LIMIT_BASE_DELAY * 2
    assert _retry_delay(error, 3) == 30.0


def test_retry_delay_generic_uses_short_backoff() -> None:
    """非限流可重试错误维持 0.8s 起点 / 8s 封顶的通用退避。"""
    error = ModelServerError("m", "boom")
    assert _retry_delay(error, 1) == 0.8
    assert _retry_delay(error, 2) == 1.6
    assert _retry_delay(error, 10) == 8.0


def test_retry_delay_ignores_invalid_retry_after() -> None:
    """retry_after 为 0 / 负数 / 非数值时回落到类型化退避。"""
    assert _retry_delay(_rate_error(retry_after=0), 1) == DEFAULT_RATE_LIMIT_BASE_DELAY
    assert _retry_delay(_rate_error(retry_after=-5), 1) == DEFAULT_RATE_LIMIT_BASE_DELAY


class _FlakyModel(OpenAIChatModel):
    """前 N 次抛限流错误、之后返回成功响应的桩模型。

    必须继承真实的 pydantic_ai ``Model``：``WrapperModel.__init__`` 会
    调 ``infer_model``，自定义对象会因不是 ``Model`` 或模型名字符串而崩。

    ``_answers_requests_itself=False`` 让 pydantic_ai 跳过特殊 token 恢复
    包装器——该包装器会访问响应 ``.parts`` / 流 ``._parts_manager``，而桩
    的返回值不是真实 ModelResponse/StreamedResponse；本测试只关心治理层
    退避行为，与特殊 token 恢复无关。
    """

    _answers_requests_itself: ClassVar[bool] = False

    def __init__(self, fail_times: int, error: BaseException | None = None) -> None:
        """初始化桩模型：记录失败次数、待抛错误与调用计数。"""
        from pydantic_ai.providers.openai import OpenAIProvider

        super().__init__(
            model_name="deepseek-flash",
            provider=OpenAIProvider(api_key="sk-test", base_url="http://127.0.0.1:1/v1"),
        )
        self.fail_times = fail_times
        self.error = error or _rate_error()
        self.calls = 0

    async def request(self, messages, model_settings, model_request_parameters):
        """前 fail_times 次抛注入错误，之后返回成功响应。"""
        self.calls += 1
        if self.calls <= self.fail_times:
            raise self.error
        return _fake_response()


class _FakeUsage:
    """最小 usage 桩：提供固定的 token 用量字段。"""

    input_tokens = 10
    output_tokens = 5
    cache_read_tokens = 0
    output_reasoning_tokens = 0


def _fake_response():
    """构造带固定 usage 的最小成功响应桩。"""
    from types import SimpleNamespace

    return SimpleNamespace(usage=_FakeUsage())


def _record_sleeps(monkeypatch: pytest.MonkeyPatch, sleeps: list[float]) -> None:
    """把 asyncio.sleep 替换成记录器：记下时长但只真等 0s，避免测试变慢。

    必须捕获 patch 之前的真实 sleep 闭包：lambda 里直接引用
    ``asyncio.sleep`` 会在补丁生效后递归到自己。
    """
    real_sleep = asyncio.sleep

    async def fake_sleep(seconds: float) -> None:
        """记录 sleep 时长并立即返回（真实等待压为 0）。"""
        sleeps.append(seconds)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)


@pytest.mark.asyncio
async def test_governed_model_retries_rate_limit_with_long_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    """限流两次后成功：必须真的按限流退避（10s/20s）等待并重试。"""
    from src.apps.core.llm.governance import build_governed_model

    sleeps: list[float] = []
    _record_sleeps(monkeypatch, sleeps)

    inner = _FlakyModel(fail_times=2)
    governed = build_governed_model(inner, provider_key="p", model_name="m")

    result = await governed.request([], {}, None)

    assert inner.calls == 3
    assert result.usage.input_tokens == 10
    # 限流退避：10s → 20s（Retry-After 未提供）。
    assert sleeps == [10.0, 20.0]


@pytest.mark.asyncio
async def test_governed_model_stops_retrying_on_auth_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """鉴权错误不可重试：立即上抛，不做无意义的等待。"""
    from pydantic_ai.exceptions import ModelAuthenticationError

    from src.apps.core.llm.governance import build_governed_model

    sleeps: list[float] = []
    _record_sleeps(monkeypatch, sleeps)

    inner = _FlakyModel(fail_times=5, error=ModelAuthenticationError("m", "invalid api key"))
    governed = build_governed_model(inner, provider_key="p", model_name="m")

    with pytest.raises(ModelAuthenticationError):
        await governed.request([], {}, None)

    assert inner.calls == 1
    assert sleeps == []


@pytest.mark.asyncio
async def test_governed_model_gives_up_after_max_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    """超过 max_retries 的持续限流最终上抛，不无限等待。"""
    from src.apps.core.llm.governance import build_governed_model

    sleeps: list[float] = []
    _record_sleeps(monkeypatch, sleeps)

    inner = _FlakyModel(fail_times=10)
    governed = build_governed_model(inner, provider_key="p", model_name="m", max_retries=2)

    with pytest.raises(ModelRateLimitError):
        await governed.request([], {}, None)

    assert inner.calls == 3  # 首次 + 2 次重试
    assert sleeps == [10.0, 20.0]


class _FlakyStreamModel(OpenAIChatModel):
    """流式桩模型：前 N 次开流失败、之后返回一个最小可用流。

    治理层用 `async with self.wrapped.request_stream(...)` 取流，因此桩的
    `request_stream` 必须**调用即返回异步上下文管理器**（与 pydantic_ai
    `Model.request_stream` 的语义一致），而不是普通协程。开流阶段的失败
    在 `__aenter__` 里抛出，正好模拟"连接还没建立就失败"。

    使用 pydantic_ai 官方测试流对象，符合流请求包装层的计时及用量契约；
    不需要请求真实上游。

    同 ``_FlakyModel``：``_answers_requests_itself=False`` 让 pydantic_ai
    跳过会访问流 ``._parts_manager`` 的特殊 token 恢复包装器。
    """

    _answers_requests_itself: ClassVar[bool] = False

    def __init__(self, fail_times: int, error: BaseException | None = None) -> None:
        """初始化流式桩模型：记录失败次数、待抛错误与调用计数。"""
        from pydantic_ai.providers.openai import OpenAIProvider

        super().__init__(
            model_name="deepseek-flash",
            provider=OpenAIProvider(api_key="sk-test", base_url="http://127.0.0.1:1/v1"),
        )
        self.fail_times = fail_times
        self.error = error or _rate_error()
        self.calls = 0

    def request_stream(self, messages, model_settings, model_request_parameters, run_context=None):
        """返回一个异步上下文管理器：`__aenter__` 做开流（含失败注入）。"""
        model = self

        class _StreamContext:
            """开流上下文：进入时计数并按需抛错，成功则交出流对象。"""

            async def __aenter__(self):
                """计数开流次数；未超过失败阈值时抛注入错误，否则交出流。"""
                model.calls += 1
                if model.calls <= model.fail_times:
                    raise model.error
                from pydantic_ai.messages import ModelResponse, TextPart
                from pydantic_ai.models import ModelRequestParameters
                from pydantic_ai.models.test import TestStreamedResponse

                return TestStreamedResponse(
                    model_request_parameters=ModelRequestParameters(),
                    _model_name=model.model_name,
                    _structured_response=ModelResponse(parts=[TextPart("ok")]),
                    _messages=[],
                    _provider_name="test",
                )

            async def __aexit__(self, *exc_info) -> None:
                """退出上下文：直接返回不吞异常。"""
                return None

        return _StreamContext()


@pytest.mark.asyncio
async def test_governed_model_retries_stream_only_before_delivery(monkeypatch: pytest.MonkeyPatch) -> None:
    """流式限流：开流前失败按限流退避重试，且流**只投递一次**。

    消费方拿到流后立刻中断（模拟消费者抛错）：投递标记已置位，这个错误
    不得再触发重试。
    """
    from src.apps.core.llm.governance import build_governed_model

    sleeps: list[float] = []
    _record_sleeps(monkeypatch, sleeps)

    inner = _FlakyStreamModel(fail_times=2)
    governed = build_governed_model(inner, provider_key="p", model_name="m")

    delivered: list[object] = []
    try:
        async with governed.request_stream([], {}, None) as stream:
            delivered.append(stream)
            raise RuntimeError("消费者中断")
    except RuntimeError as error:
        assert "消费者中断" in str(error)

    assert inner.calls == 3  # 首次 + 2 次开流重试
    assert sleeps == [10.0, 20.0]
    assert len(delivered) == 1


@pytest.mark.asyncio
async def test_governed_model_does_not_retry_mid_stream_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """流式中途失败（流已交给消费者）必须原样上抛，不重试、不等待。

    重试会重开一路上游请求——上游重复消耗、首请求用量丢失，而消费者拿
    到的仍是原异常，看不到任何重复，重试纯属浪费。
    """
    from src.apps.core.llm.governance import build_governed_model

    sleeps: list[float] = []
    _record_sleeps(monkeypatch, sleeps)

    inner = _FlakyStreamModel(fail_times=0)
    governed = build_governed_model(inner, provider_key="p", model_name="m")

    class _MidStreamError(RuntimeError):
        """模拟流式连接中途断开的可重试风格错误（这里也不得重试）。"""

    try:
        async with governed.request_stream([], {}, None):
            raise _MidStreamError("connection aborted mid-stream")
    except _MidStreamError:
        pass

    assert inner.calls == 1  # 开流一次即成，中途失败不触发第二次开流
    assert sleeps == []
