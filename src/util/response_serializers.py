"""统一 API 响应结构与 DRF 响应序列化构造工具。"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from rest_framework import serializers
from rest_framework.response import Response

from src.util.renderers import TenonJSONRenderer

# I18nText 权威定义位于 util/i18n_tools.py，此处重新导出以保持向后兼容。
from src.util.i18n_tools import I18nText, i18n_text, serialize_i18n_value  # noqa: F401


class PassthroughRepresentationMixin:
    """序列化表现层直通：映射类型原样透出，不做字段裁剪。"""

    def to_representation(self, instance):
        """输出实例的原始表示。

        Args:
            instance: 待序列化的对象。

        Returns:
            Mapping 转为普通字典，其余类型原样返回。
        """
        if isinstance(instance, Mapping):
            return dict(instance)
        return instance


class PaginationDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分页元信息字段序列化器。"""

    maxPage = serializers.IntegerField(help_text="最大页数")
    currentPage = serializers.IntegerField(help_text="当前页码")


class EmptyDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """无业务字段的数据容器序列化器。"""

    pass


def _set_help_text(field, help_text):
    """同时更新字段与内部 kwargs 的帮助文本。

    Args:
        field: 目标序列化字段。
        help_text: 帮助文本内容。

    Returns:
        传入的字段对象本身。
    """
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
    """动态构造符合统一响应结构的 DRF 序列化器类型。

    Args:
        name: 生成的序列化器类名。
        data_serializer: data 字段使用的序列化器类。
        data_field: 直接指定的 data 字段实例，优先于 data_serializer。
        list_data: data 字段是否按列表形态构造。
        module: 生成类归属的模块名，用于 OpenAPI 展示。
        data_help_text: data 字段的帮助文本。

    Returns:
        含 status/message/code/data 字段的序列化器类型。
    """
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
        """统一响应结构的公共字段基类。"""

        status = drf_serializers.IntegerField(help_text="业务状态码: 1=成功, 0=失败, -1=参数错误")
        message = drf_serializers.JSONField(required=False, help_text="结构化响应消息")
        code = drf_serializers.CharField(required=False, allow_blank=True, help_text="消息编码")

    serializer = type(name, (_Base,), attrs)
    if module:
        serializer.__module__ = module
    return serializer


def _render_response(data: dict, status: int) -> Response:
    """用项目渲染器渲染已组装好的响应字典。

    Args:
        data: 响应体字典。
        status: HTTP 状态码。

    Returns:
        已完成渲染的 DRF Response。
    """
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
    """组装统一响应结构并渲染为 DRF Response。

    Args:
        status: 业务状态码，1 成功、0 失败、-1 参数错误。
        message: 响应消息，支持国际化对象、字符串或字典。
        data: 业务数据体，为 None 时不写入该字段。
        http_status: HTTP 状态码。
        code: 消息编码。
        **extra: 追加到响应体的其他字段。

    Returns:
        渲染完成的统一响应对象。
    """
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
    """构造业务成功响应。

    Args:
        data: 业务数据体。
        message: 显式响应消息，优先级高于 msg_key。
        msg_key: 国际化消息键。
        msg_params: 国际化消息参数。
        http_status: HTTP 状态码。
        **extra: 追加到响应体的其他字段。

    Returns:
        status 为 1 的统一响应对象。
    """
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
    """构造业务失败响应。

    Args:
        message: 显式响应消息，优先级高于 msg_key。
        msg_key: 国际化消息键。
        msg_params: 国际化消息参数。
        code: 消息编码。
        http_status: HTTP 状态码。
        **extra: 追加到响应体的其他字段。

    Returns:
        status 为 0 的统一响应对象。
    """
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
    """构造参数或接口层错误响应。

    Args:
        message: 显式响应消息，优先级高于 msg_key。
        msg_key: 国际化消息键。
        msg_params: 国际化消息参数。
        code: 消息编码。
        http_status: HTTP 状态码。
        **extra: 追加到响应体的其他字段。

    Returns:
        status 为 -1 的统一响应对象。
    """
    if msg_key and message is None:
        message = I18nText(key=msg_key, params=msg_params)
    return build_api_response(
        status=-1,
        message=message if message is not None else "",
        http_status=http_status,
        code=code,
        **extra,
    )
