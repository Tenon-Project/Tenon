"""从模型实际返回的用量构建可恢复的上下文快照。"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from pydantic_ai.messages import ModelMessage, ModelResponse

from src.apps.agent.models import AgentRun


@dataclass(frozen=True)
class ContextUsageSnapshot:
    """当前请求的真实上下文占用和本轮加权缓存命中率。"""

    current_tokens: int
    window_tokens: int
    cache_hit_ratio: float
    model_name: str

    def payload(self) -> dict[str, object]:
        """显式投影公开指标，不生成没有来源的类别占比。"""
        data: dict[str, object] = {"current_tokens": self.current_tokens,
                                  "cache_hit_ratio": self.cache_hit_ratio, "model_name": self.model_name}
        if self.window_tokens > 0:
            data.update(window_tokens=self.window_tokens, usage_ratio=self.current_tokens / self.window_tokens)
        return data


def snapshot_from_messages(messages: Sequence[ModelMessage], *, window_tokens: int, model_name: str) -> ContextUsageSnapshot | None:
    """使用最后一次模型请求占用及本轮所有模型响应的实际缓存计数。"""
    responses = [message for message in messages if isinstance(message, ModelResponse)]
    if not responses:
        return None
    last = responses[-1].usage
    if last.input_tokens <= 0:
        return None
    inputs = sum(max(0, response.usage.input_tokens) for response in responses)
    cached = sum(max(0, response.usage.cache_read_tokens) for response in responses)
    return ContextUsageSnapshot(max(0, last.input_tokens + last.output_tokens), window_tokens,
                                min(1.0, cached / max(1, inputs)), model_name)


def current_context_window(provider_key: str, model_name: str) -> int:
    """按当前供应商目录解析所选模型的上下文窗口。

    快照里的 `window_tokens` 是运行当时的目录配置（未声明时还是运行时的
    兜底值）。供应商配置更新后必须以下面这份最新目录为准展示，否则会话
    重开后展示的是旧窗口的冻结快照。

    Args:
        provider_key: 会话选择的供应商标识。
        model_name: 会话选择的模型名。

    Returns:
        int：目录当前声明的上下文窗口；供应商被删除、模型不在目录里或解析
        失败时返回 0，调用方保留快照原值（没有来源就不伪造）。
    """
    from src.apps.core.llm.gateway import LLMGatewayError, resolve_provider
    from src.apps.core.llm.providers import ProviderValidationError

    try:
        return resolve_provider(provider_key, model_name).context_window
    except (LLMGatewayError, ProviderValidationError):
        return 0


def latest_context(user_id: int, session_id: str) -> dict[str, object] | None:
    """只恢复当前用户本会话的上下文快照。

    快照随运行一起存进 `AgentRun.token_usage`（键 `context`）：它和运行是
    同一时刻的事实，单独建事件表只是把同一份数据多存一遍。取最近一次
    有快照的运行，跨用户查询由 `session__user_id` 挡掉。

    token 占用是历史事实，保持快照原值；上下文窗口不是——它是供应商
    配置，用户改完配置重开会话看到的就是改完后的值。因此恢复时按会话
    当前选择重新解析窗口，解析成功且与快照不一致时同时重算占用比例。
    """
    run = (
        AgentRun.objects.filter(session_id=session_id, session__user_id=user_id)
        .filter(token_usage__context__isnull=False)
        .order_by("-id")
        .only("id", "token_usage", "session__provider_key", "session__model_name")
        .first()
    )
    if run is None:
        return None
    value = (run.token_usage or {}).get("context")
    if not isinstance(value, dict):
        return None
    snapshot = dict(value)
    window = current_context_window(run.session.provider_key, run.session.model_name)
    if window > 0 and window != int(snapshot.get("window_tokens") or 0):
        snapshot["window_tokens"] = window
        current = int(snapshot.get("current_tokens") or 0)
        snapshot["usage_ratio"] = current / window
    return snapshot
