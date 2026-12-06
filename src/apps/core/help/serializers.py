"""系统文档 API 的输入校验器。"""

from __future__ import annotations

from collections.abc import Mapping

from rest_framework import serializers


class StrictQuerySerializer(serializers.Serializer):
    """拒绝未声明查询参数，避免调用方误以为筛选已生效。"""

    def to_internal_value(self, data: Mapping[str, object]) -> dict[str, object]:
        """在 DRF 字段转换前阻断未知字段。"""

        unknown_fields = sorted(set(data.keys()) - set(self.fields.keys()))
        if unknown_fields:
            raise serializers.ValidationError({field: "未知字段" for field in unknown_fields})
        return super().to_internal_value(data)


class HelpLanguageQuerySerializer(StrictQuerySerializer):
    """校验文档中心语言参数。"""

    language = serializers.CharField(required=False, default="zh-CN", max_length=24)


class HelpGroupDocumentsQuerySerializer(HelpLanguageQuerySerializer):
    """校验文档分组导航查询参数。"""

    owner_kind = serializers.ChoiceField(choices=("system", "plugin"))
    owner_id = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
    group_id = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")


class HelpSearchQuerySerializer(HelpLanguageQuerySerializer):
    """校验系统与插件文档检索参数。"""

    query = serializers.CharField(min_length=2, max_length=200)
    limit = serializers.IntegerField(required=False, default=10, min_value=1, max_value=20)


class HelpDocumentLookupSerializer(HelpLanguageQuerySerializer):
    """校验文档详情路径参数和语言查询参数。"""

    owner_kind = serializers.ChoiceField(choices=("system", "plugin"))
    owner_id = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
    document_id = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
