"""思考档位（thinking_mode）翻译为厂商参数的适配器层测试。

补全与对话都通过 ``build_model(model_settings={"thinking_mode": ...})`` 把
档位传给适配器；适配器按模型族翻译成 ``extra_body``。这里只测纯翻译函数，
不发任何网络请求。

边界重点：

- ``auto`` 恒为 None（跟随厂商默认），非法值回落 ``auto``；
- OpenAI 推理系列 ``off`` 映射 ``reasoning_effort=none``，``xhigh`` 折算 ``high``；
- 国产开源模型族只有 ``off`` 能落参数，其余档位交厂商默认（避免 400）；
- 无法识别的模型族一律 None。
"""

from __future__ import annotations

from src.apps.core.llm.adapters import _model_settings_for_reasoning, _thinking_mode


class TestThinkingModeParsing:
    """验证思考档位选项的解析与归一化。"""

    def test_empty_options_default_to_auto(self) -> None:
        """验证空选项时默认档位为 auto。"""
        assert _thinking_mode({}) == "auto"

    def test_invalid_value_falls_back_to_auto(self) -> None:
        """验证非法档位值回落为 auto。"""
        assert _thinking_mode({"thinking_mode": "extreme"}) == "auto"
        assert _thinking_mode({"thinking_mode": 123}) == "auto"

    def test_valid_values_pass_through(self) -> None:
        """验证合法档位值原样透传。"""
        for value in ("auto", "off", "low", "medium", "high", "xhigh"):
            assert _thinking_mode({"thinking_mode": value}) == value

    def test_value_is_normalized_to_lowercase(self) -> None:
        """验证档位值被归一化为小写。"""
        assert _thinking_mode({"thinking_mode": "HIGH"}) == "high"


class TestModelSettingsForReasoning:
    """验证思考档位按模型族翻译为厂商参数。"""

    def test_auto_returns_none_for_any_model(self) -> None:
        """验证任意模型的 auto 档位都不产生额外参数。"""
        assert _model_settings_for_reasoning("gpt-5", "auto") is None
        assert _model_settings_for_reasoning("qwen3-max", "auto") is None

    def test_openai_reasoning_series_maps_effort(self) -> None:
        """验证 OpenAI 推理系列把档位映射为 reasoning_effort。"""
        assert _model_settings_for_reasoning("gpt-5-mini", "high") == {"reasoning_effort": "high"}
        assert _model_settings_for_reasoning("o3", "low") == {"reasoning_effort": "low"}
        assert _model_settings_for_reasoning("o4-mini", "medium") == {"reasoning_effort": "medium"}

    def test_openai_xhigh_clamps_to_high(self) -> None:
        """验证 OpenAI 系列的 xhigh 档位折算为 high。"""
        assert _model_settings_for_reasoning("gpt-5", "xhigh") == {"reasoning_effort": "high"}

    def test_openai_off_maps_to_none_effort(self) -> None:
        """验证 OpenAI 系列的 off 档位映射为 reasoning_effort=none。"""
        assert _model_settings_for_reasoning("gpt-5", "off") == {"reasoning_effort": "none"}

    def test_cn_open_models_disable_thinking_on_off(self) -> None:
        """验证国产开源模型族在 off 档位落下关闭思考参数。"""
        for model in ("qwen3-max", "deepseek-chat", "kimi-latest", "moonshot-v1"):
            extra = _model_settings_for_reasoning(model, "off")
            assert extra is not None
            assert extra["thinking"] is False
            assert extra["chat_template_kwargs"] == {"enable_thinking": False}

    def test_cn_open_models_leave_effort_to_vendor(self) -> None:
        """国产模型族的 low/medium/high 各家参数未统一，交厂商默认最安全。"""
        for effort in ("low", "medium", "high", "xhigh"):
            assert _model_settings_for_reasoning("deepseek-chat", effort) is None

    def test_unknown_model_family_returns_none(self) -> None:
        """验证无法识别的模型族一律不产生额外参数。"""
        assert _model_settings_for_reasoning("claude-4-sonnet", "high") is None
        assert _model_settings_for_reasoning("llama-4", "off") is None
