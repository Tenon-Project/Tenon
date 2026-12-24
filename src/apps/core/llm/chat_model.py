"""OpenAI 兼容流式响应的累计用量处理。"""
from collections.abc import AsyncIterator

from pydantic_ai.messages import ModelResponseStreamEvent
from pydantic_ai.models.openai import OpenAIChatModel, OpenAIStreamedResponse


class CompatibleChatStreamedResponse(OpenAIStreamedResponse):
    """每个分片中的 usage 是本次请求的累计快照。"""

    async def _get_event_iterator(self) -> AsyncIterator[ModelResponseStreamEvent]:
        """仅调整响应归并方式，不向供应商增加扩展请求参数。"""
        self._model_settings = {
            **(self._model_settings or {}), "openai_continuous_usage_stats": True,
        }
        async for event in super()._get_event_iterator():
            yield event


class CompatibleChatModel(OpenAIChatModel):
    """兼容仅结尾上报和逐分片上报累计用量的 Chat 模型。"""

    def _compatible_streamed_response(self) -> type[OpenAIStreamedResponse]:
        """使用 SDK 的响应扩展点统一累计用量。"""
        return CompatibleChatStreamedResponse

    if hasattr(OpenAIChatModel, "streamed_response_cls"):
        streamed_response_cls = property(_compatible_streamed_response)
    else:
        _streamed_response_cls = property(_compatible_streamed_response)
