from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from rest_framework import serializers
from rest_framework.response import Response

from src.util.renderers import TenonJSONRenderer

# I18nText 权威定义位于 util/i18n_tools.py，此处重新导出以保持向后兼容。
from src.util.i18n_tools import I18nText, i18n_text, serialize_i18n_value  # noqa: F401


class PassthroughRepresentationMixin:
    def to_representation(self, instance):
        if isinstance(instance, Mapping):
            return dict(instance)
        return instance


class PaginationDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    maxPage = serializers.IntegerField(help_text="最大页数")
    currentPage = serializers.IntegerField(help_text="当前页码")


class EmptyDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    pass


def _set_help_text(field, help_text):
    field.help_text = help_text
    field._kwargs["help_text"] = help_text
    return field


def response_serializer(
    name,
    data_serializer=None,
    *,
    data_field=None,
    list_data=False,
    module=None,
    data_help_text=None,
):
    if data_field is not None:
        field = data_field
    elif data_serializer is not None and list_data:
        field = data_serializer(many=True, required=False, help_text=data_help_text)
    elif data_serializer is not None:
        field = data_serializer(required=False, help_text=data_help_text)
    else:
        field = EmptyDataSerializer(required=False, help_text=data_help_text)
    if data_help_text:
        field = _set_help_text(field, data_help_text)
    attrs = {"data": field}
    from rest_framework import serializers as drf_serializers

    class _Base(PassthroughRepresentationMixin, drf_serializers.Serializer):
        status = drf_serializers.IntegerField(help_text="业务状态码: 1=成功, 0=失败, -1=参数错误")
        message = drf_serializers.JSONField(required=False, help_text="结构化响应消息")
        code = drf_serializers.CharField(required=False, allow_blank=True, help_text="消息编码")

    serializer = type(name, (_Base,), attrs)
    if module:
        serializer.__module__ = module
    return serializer


def _render_response(data: dict, status: int) -> Response:
    response = Response(data, status=status)
    response.accepted_renderer = TenonJSONRenderer()
    response.accepted_media_type = "application/json"
    response.renderer_context = {}
    response.render()
    return response


def build_api_response(
    *,
    status: int,
    message: I18nText | str | dict | None = None,
    data: Any = None,
    http_status: int = 200,
    code: str | None = None,
    **extra,
) -> Response:
    payload: dict[str, Any] = {
        "status": status,
        "message": serialize_i18n_value(message) if message is not None else "",
    }
    if data is not None:
        payload["data"] = serialize_i18n_value(data)
    if code:
        payload["code"] = code
    payload.update(extra)
    return _render_response(payload, http_status)


def api_success(
    data: Any = None,
    *,
    message: I18nText | str | None = None,
    msg_key: str | None = None,
    msg_params: dict | None = None,
    http_status: int = 200,
    **extra,
) -> Response:
    if msg_key and message is None:
        message = I18nText(key=msg_key, params=msg_params)
    return build_api_response(
        status=1,
        message=message if message is not None else "",
        data=data,
        http_status=http_status,
        **extra,
    )


def api_fail(
    message: I18nText | str | None = None,
    *,
    msg_key: str | None = None,
    msg_params: dict | None = None,
    code: str | None = None,
    http_status: int = 200,
    **extra,
) -> Response:
    if msg_key and message is None:
        message = I18nText(key=msg_key, params=msg_params)
    return build_api_response(
        status=0,
        message=message if message is not None else "",
        http_status=http_status,
        code=code,
        **extra,
    )


def api_error(
    message: I18nText | str | None = None,
    *,
    msg_key: str | None = None,
    msg_params: dict | None = None,
    code: str | None = None,
    http_status: int = 400,
    **extra,
) -> Response:
    if msg_key and message is None:
        message = I18nText(key=msg_key, params=msg_params)
    return build_api_response(
        status=-1,
        message=message if message is not None else "",
        http_status=http_status,
        code=code,
        **extra,
    )
