"""通过真实 SDK 与 HTTP 流解码验证累计计量。"""
import json

import httpx
import pytest
from openai import AsyncOpenAI
from pydantic_ai import Agent
from pydantic_ai.providers.openai import OpenAIProvider

from src.apps.core.llm.chat_model import CompatibleChatModel


@pytest.mark.asyncio
@pytest.mark.parametrize("repeats", [1, 39])
@pytest.mark.parametrize("usage_mode", ["each", "final", "missing"])
async def test_cumulative_stream_usage_does_not_multiply(repeats,usage_mode):
    """结尾一次上报和 39 次重复上报得到相同上下文、用量和缓存计数。"""
    requests = []

    def respond(request):
        """Mock 上游响应：按 usage_mode 决定 usage 分布并拼成 SSE 流。"""
        requests.append(json.loads(request.content))
        chunks = []
        for index in range(repeats):
            chunks.append({
                "id": "usage-test", "created": 1, "model": "test-model", "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {"content": "好" if index == 0 else ""}, "finish_reason": None}],
                "usage": {"prompt_tokens": 37904, "completion_tokens": 104, "total_tokens": 38008,
                          "prompt_tokens_details": {"cached_tokens": 18000},
                          "completion_tokens_details": {"reasoning_tokens": 90}},
            })
        usage=chunks[-1]["usage"]
        if usage_mode!="each":
            for chunk in chunks:
                del chunk["usage"]
        chunks.append({"id": "usage-test", "created": 1, "model": "test-model", "object": "chat.completion.chunk",
                       "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
        if usage_mode=="final":
            chunks.append({"id":"usage-test","created":1,"model":"test-model","object":"chat.completion.chunk","choices":[],"usage":usage})
        body = "".join("data: " + json.dumps(chunk) + "\n\n" for chunk in chunks) + "data: [DONE]\n\n"
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=body)

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http_client:
        client = AsyncOpenAI(base_url="https://example.invalid/v1", api_key="test", http_client=http_client)
        model = CompatibleChatModel("test-model", provider=OpenAIProvider(openai_client=client))
        async with Agent(model).run_stream("你好") as result:
            assert await result.get_output() == "好"
            usage = result.new_messages()[-1].usage
        assert usage.input_tokens == (0 if usage_mode=="missing" else 37904)
        assert usage.output_tokens == (0 if usage_mode=="missing" else 104)
        assert usage.cache_read_tokens == (0 if usage_mode=="missing" else 18000)
        assert usage.output_reasoning_tokens == (0 if usage_mode=="missing" else 90)
        if usage_mode=="missing":
            assert usage.unmeasured_requests==1
        assert requests[0]["stream_options"] == {"include_usage": True}


@pytest.mark.asyncio
async def test_tool_rounds_count_each_request_once():
    """调用工具再回答时，全轮计量求和而上下文取最后一次请求。"""
    requests=[]
    def respond(request):
        """Mock 上游响应：首轮返回工具调用，第二轮返回最终回答。"""
        requests.append(json.loads(request.content))
        first=len(requests)==1
        delta={"tool_calls":[{"index":0,"id":"lookup-1","type":"function","function":{"name":"lookup","arguments":"{}"}}]} if first else {"content":"完成"}
        usage={"prompt_tokens":100 if first else 200,"completion_tokens":3 if first else 5,"total_tokens":103 if first else 205}
        chunks=[{"id":"tools-test","created":1,"model":"test-model","object":"chat.completion.chunk","choices":[{"index":0,"delta":delta,"finish_reason":None}],"usage":usage},
                {"id":"tools-test","created":1,"model":"test-model","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls" if first else "stop"}],"usage":usage}]
        body="".join("data: "+json.dumps(chunk)+"\n\n" for chunk in chunks)+"data: [DONE]\n\n"
        return httpx.Response(200,headers={"content-type":"text/event-stream"},text=body)
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http_client:
        client=AsyncOpenAI(base_url="https://example.invalid/v1",api_key="test",http_client=http_client)
        agent=Agent(CompatibleChatModel("test-model",provider=OpenAIProvider(openai_client=client)))
        @agent.tool_plain
        def lookup()->str:
            """返回已知结果。"""
            return "ready"
        async with agent.run_stream("查询") as result:
            assert await result.get_output()=="完成"
            # pydantic-ai 的 usage 是属性而非方法；调用它会在新版触发
            # PydanticAIDeprecationWarning 并污染测试输出。
            total=result.usage
            last=result.new_messages()[-1].usage
        assert (total.input_tokens,total.output_tokens,total.requests)==(300,8,2)
        assert (last.input_tokens,last.output_tokens)==(200,5)
        assert all(request["stream_options"]=={"include_usage":True} for request in requests)
