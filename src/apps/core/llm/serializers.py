"""LLM 相关请求序列化器。

所有入参在到达服务层之前必须先经此处校验：字段未知、类型不符或超出范围
一律拒绝，避免把未经检查的数据送进补全服务。
"""
from __future__ import annotations

from rest_framework import serializers

from src.apps.core.llm.complete import SUPPORTED_LANGUAGES


class CompletionRequestSerializer(serializers.Serializer):
    """行内补全请求。"""

    language = serializers.ChoiceField(
        choices=sorted(SUPPORTED_LANGUAGES),
        help_text="编辑器语言标识，取值与前端编辑器语言一致",
    )
    prefix = serializers.CharField(
        allow_blank=False,
        max_length=20000,
        help_text="光标之前的文本",
    )
    suffix = serializers.CharField(
        required=False,
        allow_blank=True,
        default="",
        max_length=4000,
        help_text="光标之后的文本，仅用于让模型理解结构",
    )
    context_key = serializers.CharField(
        required=False,
        allow_blank=True,
        default="",
        max_length=256,
        help_text="上下文标识（如文件路径或编辑器用途），参与缓存键计算",
    )

    def validate(self, attrs: dict) -> dict:
        """拒绝未知字段，避免调用方传入未声明的参数。

        Args:
            attrs: 已通过字段校验的数据。

        Returns:
            dict: 校验后的数据。

        Raises:
            serializers.ValidationError: 存在未知字段时抛出。
        """
        allowed = {"language", "prefix", "suffix", "context_key"}
        unknown = set(self.initial_data) - allowed
        if unknown:
            raise serializers.ValidationError(f"补全请求包含未知字段: {', '.join(sorted(unknown))}")
        return attrs
