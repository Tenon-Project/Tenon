"""LLM 调用的横切能力：限流、重试、计量、错误归一。

设计要点：
- 这些能力**不属于任何一个适配器插件**。适配器只做协议翻译，横切逻辑
  统一在这里实现，避免每家适配器重复写一遍且行为不一致。
- 通过 `GovernedModel`（pydantic_ai 的 `WrapperModel` 子类）包住适配器构建
  的真实模型，对上层完全透明：流式、工具调用、usage 全部原样转发。

为什么用 `WrapperModel` 而不是自己实现 `Model`：
- 官方 `InstrumentedModel` / `FallbackModel` / `ConcurrencyLimitedModel` 都建在
  它之上，转发语义（provider/profile/system/prepare_*）已被逐项验证。
- 裸 `Model` 子类会失去 `profile`，进而静默丢掉 native tool 能力。
"""
from __future__ import annotations

import time
from datetime import datetime,timezone,timedelta
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, AsyncGenerator, Callable

from src.util.logger import Log

#: 限流窗口：每秒允许的请求数上限（进程内近似实现）。
DEFAULT_RATE_PER_SECOND = 8
#: 限流突发容量：允许瞬时打满的令牌数。
DEFAULT_BURST = 16
#: 可重试的错误特征（超时、限流、网络、5xx）。鉴权/参数错误不重试。
RETRYABLE_MARKERS = (
    "timeout", "timed out", "rate limit", "rate_limit", "429",
    "connection", "network", "502", "503", "504", "overloaded",
)
#: 默认重试次数（不含首次请求）。
DEFAULT_MAX_RETRIES = 2
#: 指数退避的初始等待秒数与上限。
DEFAULT_BASE_DELAY = 0.8
DEFAULT_MAX_DELAY = 8.0
#: 限流类错误（429 / rate limit）单独的退避起点与上限。
#: 上游 TPM/RPM 窗口按分钟重置，0.8 秒起退避几乎必然再次撞限，
#: 起点必须足够长才可能落在窗口重置之后。
DEFAULT_RATE_LIMIT_BASE_DELAY = 10.0
DEFAULT_RATE_LIMIT_MAX_DELAY = 30.0


@dataclass
class TokenBucket:
    """进程内令牌桶。

    为什么不用 Redis：项目要求每个 Redis key 登记 owner/TTL/丢失容忍度，
    而 LLM 限流对精确性要求不高（本机单进程即可生效，多进程时是近似值），
    引入 Redis 会带来 key 治理成本而收益有限。

    Attributes
    ----------
    rate:
        每秒补充的令牌数。
    burst:
        桶容量，允许的瞬时突发。
    """

    rate: float = DEFAULT_RATE_PER_SECOND
    burst: int = DEFAULT_BURST
    _tokens: float = field(default=0.0, init=False)
    _updated_at: float = field(default=0.0, init=False)

    def _refill(self) -> None:
        """按经过时间补充令牌，最多补到桶容量。"""
        now = time.monotonic()
        if self._updated_at == 0.0:
            self._updated_at = now
            self._tokens = float(self.burst)
            return
        elapsed = now - self._updated_at
        if elapsed <= 0:
            return
        self._tokens = min(float(self.burst), self._tokens + elapsed * self.rate)
        self._updated_at = now

    def try_consume(self, amount: float = 1.0) -> bool:
        """尝试消费令牌。

        Parameters
        ----------
        amount:
            需要的令牌数。

        Returns
        -------
        bool
            是否成功拿到令牌。
        """
        self._refill()
        if self._tokens < amount:
            return False
        self._tokens -= amount
        return True

    def retry_after(self, amount: float = 1.0) -> float:
        """估算还需要等待多少秒才能拿到令牌。"""
        self._refill()
        missing = max(0.0, amount - self._tokens)
        if self.rate <= 0:
            return 1.0
        return round(missing / self.rate, 3)


#: 按「供应商::模型」分桶，进程内共享。
_rate_buckets: dict[str, TokenBucket] = {}


def get_rate_bucket(scope: str, *, rate: float = DEFAULT_RATE_PER_SECOND, burst: int = DEFAULT_BURST) -> TokenBucket:
    """取得某个作用域的令牌桶（不存在则创建）。

    Parameters
    ----------
    scope:
        限流作用域，通常是 ``provider_key::model_name``。
    rate:
        新建桶时使用的补充速率。
    burst:
        新建桶时使用的容量。

    Returns
    -------
    TokenBucket
        该作用域共享的令牌桶。
    """
    bucket = _rate_buckets.get(scope)
    if bucket is None:
        bucket = TokenBucket(rate=rate, burst=burst)
        _rate_buckets[scope] = bucket
    return bucket


@dataclass(frozen=True)
class UsageRecord:
    """一次模型请求的用量快照。

    Attributes
    ----------
    provider_key:
        供应商标识。
    model_name:
        实际使用的模型名。
    purpose:
        调用用途（chat / editor_assist / terminal_audit 等）。
    input_tokens:
        输入 token 数。
    output_tokens:
        输出 token 数。
    streamed:
        是否为流式请求。
    latency_ms:
        请求耗时（毫秒）。
    cached_tokens:
        缓存命中的输入 token 数；上游未提供时为 0。
    reasoning_tokens:
        推理（思考）消耗的 token 数；上游未提供时为 0。默认值让旧的
        调用方无需改动即可继续工作。
    request_body:
        本次请求的正文快照（消息列表的 JSON 化结构），供审计落块。
        由包装器在**请求发出前**捕获；为空表示本进程未启用正文审计。
    response_body:
        本次响应的正文快照；流式请求在流结束后捕获。为空表示不可得
        （例如流中途失败——那种情况下正文本来就不完整）。
    """

    provider_key: str
    model_name: str
    purpose: str
    input_tokens: int
    output_tokens: int
    streamed: bool
    latency_ms: int
    cached_tokens: int = 0
    reasoning_tokens: int = 0
    request_body: object | None = None
    response_body: object | None = None
    finished_at:datetime=field(default_factory=lambda:datetime.now(timezone.utc))

    @property
    def started_at(self)->datetime:
        """按请求完成快照和实测耗时还原请求发起时间。"""
        return self.finished_at-timedelta(milliseconds=max(0,self.latency_ms))


def _is_retryable(error: BaseException) -> bool:
    """判断错误是否值得重试。

    Parameters
    ----------
    error:
        捕获到的异常。

    Returns
    -------
    bool
        超时/限流/网络/5xx 类错误返回 True；鉴权与参数错误返回 False。
    """
    text = str(error).lower()
    status = getattr(error, "status_code", None)
    if isinstance(status, int):
        # 4xx 中只有 429 值得重试；5xx 全部可重试。
        if 400 <= status < 500 and status != 429:
            return False
        if 500 <= status < 600 or status == 429:
            return True
    return any(marker in text for marker in RETRYABLE_MARKERS)


def _is_rate_limited(error: BaseException) -> bool:
    """判断错误是否为限流（429 / rate limit / overloaded）。

    限流与一般 5xx 不同：退避太短没有意义，必须等到窗口重置。

    Parameters
    ----------
    error:
        捕获到的异常。

    Returns
    -------
    bool
        限流类错误返回 True。
    """
    status = getattr(error, "status_code", None)
    if status == 429:
        return True
    # pydantic_ai 的 ModelAPIError 没有 status_code，用 provider 错误类型/码判定。
    provider_type = str(getattr(error, "provider_error_type", "") or "").lower()
    provider_code = str(getattr(error, "provider_error_code", "") or "").lower()
    if "rate" in provider_type or "rate" in provider_code or "overload" in provider_type:
        return True
    text = str(error).lower()
    return "rate limit" in text or "rate_limit" in text or "overloaded" in text or "429" in text


def _retry_delay(error: BaseException, attempt: int) -> float:
    """计算第 attempt 次重试前的等待秒数（attempt 从 1 起）。

    优先级：
    1. 上游显式的 Retry-After（秒），限流场景下最权威；
    2. 限流类错误走更长的退避（10s 起点 / 30s 封顶）；
    3. 其余可重试错误走通用退避（0.8s 起点 / 8s 封顶）。

    Parameters
    ----------
    error:
        捕获到的异常。
    attempt:
        当前是第几次重试（1 起）。

    Returns
    -------
    float
        等待秒数。
    """
    retry_after = getattr(error, "retry_after", None)
    if isinstance(retry_after, (int, float)) and not isinstance(retry_after, bool) and retry_after > 0:
        return min(float(retry_after), DEFAULT_RATE_LIMIT_MAX_DELAY)
    if _is_rate_limited(error):
        base = DEFAULT_RATE_LIMIT_BASE_DELAY
        cap = DEFAULT_RATE_LIMIT_MAX_DELAY
    else:
        base = DEFAULT_BASE_DELAY
        cap = DEFAULT_MAX_DELAY
    return min(cap, base * (2 ** (attempt - 1)))


def _messages_snapshot(messages: Any) -> object | None:
    """把 pydantic_ai 的消息序列序列化成可落块的 JSON 结构。

    审计要能回答"这次请求到底发了什么"，因此需要的是**完整消息内容**，
    而不是消息类型的名字。用 pydantic_ai 自带的 `ModelMessagesTypeAdapter`
    做序列化：手工遍历每种 part 类型会在 pydantic_ai 升级时静默丢字段。

    Parameters
    ----------
    messages:
        `ModelMessage` 序列。

    Returns
    -------
    object | None
        JSON 可序列化结构；无法序列化时返回 None（审计记不到正文，
        但不影响请求本身）。
    """
    if not messages:
        return None
    try:
        from pydantic_ai.messages import ModelMessagesTypeAdapter

        return ModelMessagesTypeAdapter.dump_python(list(messages), mode="json")
    except Exception as error:  # noqa: BLE001 - 快照失败不能影响请求
        Log.warning(f"[LLM] 请求正文快照失败: {error}")
        return None


def _response_snapshot(response: Any) -> object | None:
    """把一次响应序列化成可落块的 JSON 结构。

    Parameters
    ----------
    response:
        `ModelResponse` 或 `StreamedResponse`。

    Returns
    -------
    object | None
        正文快照；不可得时为 None。
    """
    messages = None
    try:
        if hasattr(response, "all_messages"):
            messages = response.all_messages()
        elif hasattr(response, "new_messages"):
            messages = response.new_messages()
    except Exception as error:  # noqa: BLE001 - 快照失败不能影响请求
        Log.warning(f"[LLM] 响应正文快照失败: {error}")
        return None
    return _messages_snapshot(messages)


def _usage_from_response(response: Any) -> tuple[int, int, int, int]:
    """从 pydantic_ai 的响应对象读取 token 用量。

    除输入/输出外还取缓存命中与推理 token：缓存命中影响成本口径（单价约
    为正常的 1/10），推理 token 则决定思考开关的实际开销，两者都曾是
    "字段存在但恒为 0" 的漏记点。

    Parameters
    ----------
    response:
        `ModelResponse` 或 `StreamedResponse`。

    Returns
    -------
    tuple[int, int, int, int]
        ``(输入 token, 输出 token, 缓存命中 token, 推理 token)``；
        读不到时对应项为 0。
    """
    usage = getattr(response, "usage", None)
    if usage is None:
        return 0, 0, 0, 0
    # StreamedResponse.usage 在 1.x 是可调用属性（deprecated_callable_property）。
    if callable(usage) and not hasattr(usage, "input_tokens"):
        try:
            usage = usage()
        except Exception:
            return 0, 0, 0, 0

    def _field(name: str) -> int:
        """读取一个数值字段；缺失或类型异常时返回 0。"""
        try:
            return max(0, int(getattr(usage, name, 0) or 0))
        except (TypeError, ValueError):
            return 0

    return (
        _field("input_tokens"),
        _field("output_tokens"),
        _field("cache_read_tokens"),
        _field("output_reasoning_tokens"),
    )


def _emit_usage(record: UsageRecord) -> None:
    """记录一次请求用量。

    先打结构化日志，再交给已注册的计量出口。日志始终输出（便于部署方
    接入自己的采集），落库出口由上层按需注入——网关本身不依赖 Agent
    业务模块，行内补全、终端审计等场景也可以只用日志。

    **出口在线程池执行**：出口要做正文落块（压缩 + 哈希 + 对象存储上传），
    而本函数处于模型请求的异步链路上。直接在事件循环线程里上传会让一次
    LLM 请求的收尾阻塞整个 loop——期间同进程的其他会话无法收发任何消息。
    出口失败仍只告警，不影响请求结果。

    Parameters
    ----------
    record:
        用量快照。
    """
    Log.info(
        "[LLM] provider={provider} model={model} purpose={purpose} "
        "in={input_tokens} out={output_tokens} streamed={streamed} latency_ms={latency}".format(
            provider=record.provider_key,
            model=record.model_name,
            purpose=record.purpose,
            input_tokens=record.input_tokens,
            output_tokens=record.output_tokens,
            streamed=record.streamed,
            latency=record.latency_ms,
        )
    )
    sink = _usage_sink
    if sink is None:
        return
    try:
        import asyncio

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is None:
            # 同步上下文（管理命令、调度任务）：直接执行，此时没有
            # 事件循环可被阻塞。
            sink(record)
        else:
            # 异步上下文：交给线程池，不阻塞 loop。
            #
            # **必须显式复制 contextvars**：Agent 用 contextvar 传用量归属
            # （哪个用户、哪个会话、哪个运行），而线程池的执行上下文是干净的
            # ——不复制的话落库的活动行会没有归属，用量统计直接丢掉这一笔。
            import contextvars

            ctx = contextvars.copy_context()
            loop.run_in_executor(
                None, lambda: ctx.run(_invoke_sink_safely, sink, record),
            )
    except Exception as error:  # noqa: BLE001 - 计量出口失败不能污染请求结果
        Log.warning(f"[LLM] 用量出口调度失败: {error}")


def _invoke_sink_safely(sink: "Callable[[UsageRecord], None]", record: UsageRecord) -> None:
    """在线程池里调用计量出口，异常只告警。

    Parameters
    ----------
    sink:
        已注册的出口。
    record:
        用量快照。
    """
    try:
        sink(record)
    except Exception as error:  # noqa: BLE001 - 计量出口失败不能污染请求结果
        Log.warning(f"[LLM] 用量出口执行失败: {error}")


#: 已注册的用量出口；None 表示只打日志。
_usage_sink: "Callable[[UsageRecord], None] | None" = None


def set_usage_sink(sink: "Callable[[UsageRecord], None] | None") -> None:
    """注册用量出口（可重复调用，后者覆盖前者）。

    Parameters
    ----------
    sink:
        接收用量快照的可调用对象。传 None 表示取消注册。

    Notes
    -----
    允许覆盖是为了让测试与多租户部署可以替换出口；生产只应注册一次，
    由 `apps.agent.services.usage.apply_governance_hook` 完成。
    """
    global _usage_sink
    _usage_sink = sink


def build_governed_model(
    wrapped: Any,
    *,
    provider_key: str,
    model_name: str,
    purpose: str = "chat",
    max_retries: int = DEFAULT_MAX_RETRIES,
    rate_per_second: float = DEFAULT_RATE_PER_SECOND,
    burst: int = DEFAULT_BURST,
) -> Any:
    """把适配器构建的模型包上横切能力。

    Parameters
    ----------
    wrapped:
        适配器返回的真实 pydantic_ai 模型。
    provider_key:
        供应商标识，用于限流作用域与计量。
    model_name:
        实际模型名。
    purpose:
        调用用途。
    max_retries:
        可重试错误的最大重试次数。
    rate_per_second:
        该作用域每秒请求上限。
    burst:
        瞬时突发容量。

    Returns
    -------
    Any
        包装后的模型，接口与原模型一致。
    """
    # 延迟导入：pydantic_ai 只在实际发请求的进程里需要，
    # 让 `manage.py check` 之类命令不因缺少依赖而失败。
    from pydantic_ai.models.wrapper import WrapperModel

    bucket = get_rate_bucket(
        f"{provider_key}::{model_name}",
        rate=rate_per_second,
        burst=burst,
    )

    class _GovernedModel(WrapperModel):
        """在转发的同时施加限流、重试与计量。

        继承 `WrapperModel` 而不是裸 `Model`：后者会丢掉 profile，
        进而静默关闭 native tool 支持。
        """

        def __init__(self, inner: Any) -> None:
            """包装适配器构建的真实模型。"""
            super().__init__(inner)

        async def _wait_for_slot(self) -> None:
            """等待限流令牌。

            本地令牌桶只在**并发**场景下短暂饱和（同一进程多个运行共享
            ``provider::model`` 作用域）。饱和时等待并让出执行权（yield），
            让出后再取一次令牌；令牌补充速率足够快，正常并发下第二次
            尝试必然成功，因此这里不抛错——抛错会把"本地排队"误报成
            "上游限流"，而真正的上游 429 由 ``request`` 的重试退避处理。
            """
            if bucket.try_consume():
                return
            import asyncio

            wait = max(0.05, min(1.0, bucket.retry_after()))
            await asyncio.sleep(wait)
            # 让出执行权后再试一次：sleep 期间桶已按速率补充，
            # 并发下的短暂排队到这里必然拿到令牌。
            if not bucket.try_consume():
                await asyncio.sleep(max(0.05, min(1.0, bucket.retry_after())))
                if not bucket.try_consume():
                    raise RuntimeError(
                        f"LLM 请求排队过久（{provider_key} / {model_name}），请稍后重试"
                    )

        async def request(self, messages, model_settings, model_request_parameters):  # noqa: D102 - 覆写基类
            """非流式请求：限流排队后转发，可重试错误按退避重试并计量。"""
            await self._wait_for_slot()
            started = time.monotonic()
            attempt = 0
            # 请求正文在发出前捕获一次：重试时消息是同一批，不必每次重算。
            request_body = _messages_snapshot(messages)
            while True:
                try:
                    response = await self.wrapped.request(
                        messages, model_settings, model_request_parameters
                    )
                except Exception as error:
                    attempt += 1
                    if attempt > max_retries or not _is_retryable(error):
                        raise
                    delay = _retry_delay(error, attempt)
                    Log.warning(
                        f"[LLM] {provider_key}/{model_name} 第 {attempt} 次重试，"
                        f"{delay:.1f}s 后继续: {error}"
                    )
                    import asyncio

                    await asyncio.sleep(delay)
                    continue
                input_tokens, output_tokens, cached_tokens, reasoning_tokens = _usage_from_response(response)
                _emit_usage(UsageRecord(
                    provider_key=provider_key,
                    model_name=model_name,
                    purpose=purpose,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    streamed=False,
                    latency_ms=int((time.monotonic() - started) * 1000),
                    cached_tokens=cached_tokens,
                    reasoning_tokens=reasoning_tokens,
                    request_body=request_body,
                    response_body=_response_snapshot(response),
                ))
                return response

        @asynccontextmanager
        async def request_stream(
            self, messages, model_settings, model_request_parameters, run_context=None,
        ) -> AsyncGenerator[Any]:
            """流式请求。

            重试只发生在「开流之前」：一旦首个事件已交给消费者，中途失败
            必须原样上抛——重开一路会让上层看到重复内容。
            """
            await self._wait_for_slot()
            started = time.monotonic()
            attempt = 0
            request_body = _messages_snapshot(messages)
            while True:
                # 投递标记：`yield stream` 一旦执行，流就已交给消费者。
                # 此后消费者在持有流的期间抛出的异常（流式中途超时等）
                # **不可重试**——重开一路会让上游重复消耗、首请求用量丢失，
                # 而消费者拿到的仍是原异常，重试纯属浪费。只有 `yield`
                # 之前（开流阶段）的失败才允许重试。
                delivered = False
                try:
                    async with self.wrapped.request_stream(
                        messages, model_settings, model_request_parameters, run_context
                    ) as stream:
                        # 投递标记在 yield **之前**置位：消费者持有流期间
                        # 抛出的异常（流式中途超时等）会直接抛进 `yield`
                        # 这一行，那时 `delivered` 必须已是 True——否则
                        # 会被误判为"开流阶段失败"而重开一路，上游重复
                        # 消耗、首请求用量丢失，消费者却只看到原异常。
                        delivered = True
                        # 直接 yield 内层流对象：包装一层 StreamedResponse 需要
                        # 转发 final_result_event（可写）与 parts_manager，
                        # 稍有不慎就会 IndexError 或丢 output，没有收益。
                        yield stream
                        input_tokens, output_tokens, cached_tokens, reasoning_tokens = _usage_from_response(stream)
                        _emit_usage(UsageRecord(
                            provider_key=provider_key,
                            model_name=model_name,
                            purpose=purpose,
                            input_tokens=input_tokens,
                            output_tokens=output_tokens,
                            streamed=True,
                            latency_ms=int((time.monotonic() - started) * 1000),
                            cached_tokens=cached_tokens,
                            reasoning_tokens=reasoning_tokens,
                            request_body=request_body,
                            response_body=_response_snapshot(stream),
                        ))
                    return
                except Exception as error:
                    if delivered:
                        raise
                    attempt += 1
                    if attempt > max_retries or not _is_retryable(error):
                        raise
                    delay = _retry_delay(error, attempt)
                    Log.warning(
                        f"[LLM] {provider_key}/{model_name} 流式请求第 {attempt} 次重试，"
                        f"{delay:.1f}s 后继续: {error}"
                    )
                    import asyncio

                    await asyncio.sleep(delay)

    return _GovernedModel(wrapped)


__all__ = [
    "DEFAULT_BURST",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_RATE_LIMIT_BASE_DELAY",
    "DEFAULT_RATE_LIMIT_MAX_DELAY",
    "DEFAULT_RATE_PER_SECOND",
    "TokenBucket",
    "UsageRecord",
    "build_governed_model",
    "get_rate_bucket",
    "set_usage_sink",
    "_is_rate_limited",
    "_retry_delay",
]
