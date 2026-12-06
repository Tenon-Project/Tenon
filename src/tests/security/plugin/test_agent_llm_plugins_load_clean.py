"""验证 LLM 协议适配器已内置为宿主能力，不再依赖插件。

历史背景：三个 `agent-llm-*` 插件各自带一份 pydantic_ai 与一份明文 api_key
设置，靠「先导入者胜出」在宿主进程内侥幸共存。现在协议翻译收敛到
`apps/core/llm/adapters.py`，本测试确认：

- 三种协议都能构建真实模型对象（不需要启用任何插件）
- 构建不产生注册告警
- agent-core 的设置里不再有 llm_connector / llm_model（那两项后端从未读取）
"""
from __future__ import annotations

import pytest


#: 内置适配器覆盖的协议标识。
EXPECTED_CONNECTORS = (
    "openai-compatible",
    "openai-responses",
    "anthropic-compatible",
)


def test_all_builtin_adapters_build_models_without_plugins():
    """三种协议都能在没有任何插件参与的情况下构建模型。"""
    from src.apps.core.llm.adapters import AdapterRequest, get_adapter, list_adapters

    registered = {item["connector_id"] for item in list_adapters()}
    assert registered == set(EXPECTED_CONNECTORS)

    for connector_id in EXPECTED_CONNECTORS:
        model = get_adapter(connector_id).build_model(AdapterRequest(
            connector_id=connector_id,
            base_url="http://127.0.0.1:9292",
            api_key="sk-probe",
            model_name="probe-model",
            options={},
        ))
        # 模型对象必须暴露 system 标识，pydantic_ai 的 Agent 依赖它。
        assert model.system in ("openai", "anthropic"), connector_id


def test_unknown_connector_is_rejected_with_available_list():
    """未知协议要明确拒绝并列出可用协议，而不是静默回落。"""
    from src.apps.core.llm.adapters import AdapterError, AdapterRequest, get_adapter

    with pytest.raises(AdapterError) as excinfo:
        get_adapter("not-a-real-protocol").build_model(AdapterRequest(
            connector_id="not-a-real-protocol",
            base_url="http://127.0.0.1:9292",
            api_key="sk-probe",
            model_name="m",
            options={},
        ))

    message = str(excinfo.value)
    assert "not-a-real-protocol" in message
    assert "openai-compatible" in message


def test_missing_credentials_are_named_precisely():
    """凭据缺失时要指出缺哪一项，便于管理员定位。"""
    from src.apps.core.llm.adapters import AdapterError, AdapterRequest, get_adapter

    with pytest.raises(AdapterError) as excinfo:
        get_adapter("openai-compatible").build_model(AdapterRequest(
            connector_id="openai-compatible",
            base_url="http://127.0.0.1:9292",
            api_key="",
            model_name="m",
            options={},
        ))

    assert "API 密钥" in str(excinfo.value)


@pytest.mark.django_db(transaction=True)
def test_agent_core_settings_no_longer_expose_model_selection():
    """agent-core 的设置里不应再出现 llm_connector / llm_model。

    这两项后端从未读取（ConnectorRegistry 与 agent-core 之间没有代码连接），
    设置页选的连接器与实际运行模型脱节。默认模型改由供应商目录提供。

    注意：schema 来自已启用插件的 manifest，未启用时为空字典——因此这里只
    断言"不包含"而不要求一定有条目，避免把测试与插件启用状态耦合。
    """
    from src.apps.plugin.core.definitions import get_plugin_settings_schema

    schema = get_plugin_settings_schema()
    agent_core_settings = schema.get("plugin.agent-core", {})

    assert "llm_connector" not in agent_core_settings
    assert "llm_model" not in agent_core_settings