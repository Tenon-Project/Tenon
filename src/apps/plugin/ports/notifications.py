"""宿主托管的通知投递契约（NotificationPort），供插件复用发送站内通知。"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping, Protocol, Sequence


_PLUGIN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_CATEGORY_OR_TEMPLATE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
# 站内跳转只允许单个前导斜杠路径：禁止 //host、协议相对、百分号编码与 .. 段
_SITE_PATH_RE = re.compile(r"^/(?!/)[A-Za-z0-9\-._~!$&'()*+,;=:@/?]*$")


def _has_dot_segment(path: str) -> bool:
    """拒绝包含 . 或 .. 路径段的跳转，避免相对解析逃逸出站内路由。"""
    return any(segment in {".", ".."} for segment in path.split("/"))


def _freeze_json_value(value: object, *, depth: int = 0) -> object:
    """把规范 JSON 值递归冻结为不可变结构（Mapping→MappingProxyType、list→tuple），限深 20 层。"""
    if depth > 20:
        raise ValueError("metadata 嵌套过深")
    if value is None or type(value) in {str, int, float, bool}:
        return value
    if type(value) in {dict, MappingProxyType}:
        frozen = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("metadata 对象键必须是字符串")
            frozen[key] = _freeze_json_value(item, depth=depth + 1)
        return MappingProxyType(frozen)
    if type(value) in {list, tuple}:
        return tuple(_freeze_json_value(item, depth=depth + 1) for item in value)
    raise ValueError("metadata 必须包含规范 JSON 值")


def _plain_json_value(value: object) -> object:
    """把冻结结构还原为可变 dict/list 的普通 JSON 值。"""
    if type(value) is MappingProxyType:
        return {key: _plain_json_value(item) for key, item in value.items()}
    if type(value) is tuple:
        return [_plain_json_value(item) for item in value]
    return value


def _canonical_metadata(value: object) -> Mapping[str, object]:
    """校验并规范化 metadata/variables：必须是 4096 字节以内的规范 JSON 对象。

    Raises:
        ValueError: 类型不符、含非规范 JSON 值或超出大小限制。
    """
    if value is None:
        return MappingProxyType({})
    if type(value) is dict:
        source = value
    elif type(value) is MappingProxyType:
        source = dict(value)
    else:
        raise ValueError("metadata 必须是 JSON 对象")
    frozen = _freeze_json_value(source)
    plain = _plain_json_value(frozen)
    try:
        encoded = json.dumps(
            plain,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (RecursionError, TypeError, ValueError) as exc:
        raise ValueError("metadata 必须包含规范 JSON 值") from exc
    if len(encoded.encode("utf-8")) > 4096:
        raise ValueError("metadata 必须是 4096 字节以内的规范 JSON 对象")
    return frozen


@dataclass(frozen=True, slots=True)
class _NotificationSendRequestBase:
    """通知发送请求的冻结字段载体：敏感字段（收件人/标题/内容）不参与 repr。"""

    plugin_id: str
    user_ids: Sequence[int] = field(repr=False)
    title: str = field(repr=False)
    content: str = field(repr=False)
    level: str = "info"
    category: str = ""
    template_key: str = ""
    variables: Mapping[str, object] | None = field(default=None, repr=False)
    # 可选站内跳转：只接受站内绝对路径，拒绝协议、主机与协议相对写法
    link_url: str = ""
    link_label: str = ""
    metadata: Mapping[str, object] | None = field(default=None, repr=False)
    idempotency_key: str = field(default="", repr=False)


@dataclass(frozen=True, slots=True, init=False)
class NotificationSendRequest(_NotificationSendRequestBase):
    """通知发送请求：构造时完成全部字段校验与规范化，失败即抛 ValueError。"""

    def __init__(
        self,
        plugin_id: str,
        user_ids: Sequence[int],
        title: str = "",
        content: str = "",
        level: str = "info",
        link_url: str = "",
        link_label: str = "",
        metadata: Mapping[str, object] | None = None,
        idempotency_key: str = "",
        category: str = "",
        template_key: str = "",
        variables: Mapping[str, object] | None = None,
    ):
        """构造通知发送请求，逐字段完成类型、格式、大小与取值校验。

        Args:
            plugin_id: 调用方插件 ID，须匹配插件 ID 格式。
            user_ids: 收件用户 ID 数组，1-100 个正整数，自动去重。
            title: 通知标题，100 字符以内；使用模板时允许为空。
            content: 通知内容，UTF-8 编码后不超过 20000 字节。
            level: 通知级别，info/success/warning/error。
            link_url: 站内跳转绝对路径，可为空；拒绝协议、主机与协议相对写法。
            link_label: 跳转链接显示文案，100 字符以内。
            metadata: 元数据 JSON 对象，规范化后不超过 4096 字节。
            idempotency_key: 幂等键，可为空；非空时须匹配幂等键格式。
            category: 通知类别标识，可为空。
            template_key: 模板键，可为空；指定后标题允许为空。
            variables: 模板变量 JSON 对象，规范化后不超过 4096 字节。

        Raises:
            ValueError: 任一字段类型、格式、大小或取值校验失败。
        """
        if type(plugin_id) is not str or not _PLUGIN_ID_RE.fullmatch(plugin_id):
            raise ValueError("plugin_id 无效")
        if type(user_ids) not in (list, tuple) or not 1 <= len(user_ids) <= 100:
            raise ValueError("user_ids 必须是用户 ID 数组")
        normalized_user_ids = []
        seen_user_ids = set()
        for item in user_ids:
            if type(item) is not int or item <= 0:
                raise ValueError("user_ids 必须是正整数数组")
            if item not in seen_user_ids:
                seen_user_ids.add(item)
                normalized_user_ids.append(item)
        if not normalized_user_ids:
            raise ValueError("user_ids 不能为空")
        if type(template_key) is not str or (template_key and not _CATEGORY_OR_TEMPLATE_RE.fullmatch(template_key)):
            raise ValueError("template_key 无效")
        if type(category) is not str or (category and not _CATEGORY_OR_TEMPLATE_RE.fullmatch(category)):
            raise ValueError("category 无效")
        if not template_key:
            if (
                type(title) is not str
                or not title.strip()
                or len(title) > 100
            ):
                raise ValueError("title 必须是 100 字符以内的非空字符串")
        else:
            if type(title) is not str or len(title) > 100:
                raise ValueError("title 必须是 100 字符以内的字符串")
        if type(content) is not str or len(content) > 20_000:
            raise ValueError("content 必须是 20000 字节以内的字符串")
        try:
            encoded_content = content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("content 必须是有效 UTF-8") from exc
        if len(encoded_content) > 20_000:
            raise ValueError("content 必须是 20000 字节以内的字符串")
        if level not in {"info", "success", "warning", "error"}:
            raise ValueError("level 必须是 info/success/warning/error")
        if type(link_url) is not str or len(link_url) > 500:
            raise ValueError("link_url 必须是 500 字符以内的字符串")
        if link_url and (
            not _SITE_PATH_RE.fullmatch(link_url)
            or _has_dot_segment(link_url)
        ):
            raise ValueError("link_url 必须是站内绝对路径")
        if type(link_label) is not str or len(link_label) > 100:
            raise ValueError("link_label 必须是 100 字符以内的字符串")
        if type(idempotency_key) is not str or (
            idempotency_key
            and not _IDEMPOTENCY_KEY_RE.fullmatch(idempotency_key)
        ):
            raise ValueError("idempotency_key 无效")
        _NotificationSendRequestBase.__init__(
            self,
            plugin_id=plugin_id,
            user_ids=tuple(normalized_user_ids),
            title=title,
            content=content,
            level=level,
            category=category,
            template_key=template_key,
            variables=_canonical_metadata(variables),
            link_url=link_url,
            link_label=link_label,
            metadata=_canonical_metadata(metadata),
            idempotency_key=idempotency_key,
        )

    def metadata_payload(self) -> dict[str, object]:
        """返回脱离冻结结构的普通 JSON 对象，供宿主持久化与哈希使用。"""

        return _plain_json_value(self.metadata)

    def variables_payload(self) -> dict[str, object]:
        """返回模板变量的普通 JSON 对象，供哈希与渲染使用。"""

        return _plain_json_value(self.variables)


@dataclass(frozen=True, slots=True)
class NotificationSendResult:
    """通知投递结果：成功/跳过计数与是否命中幂等重放。"""

    delivered_count: int
    skipped_count: int
    replayed: bool = False

    def __post_init__(self):
        """校验计数字段为非负整数、replayed 为 bool。"""
        if (
            type(self.delivered_count) is not int
            or self.delivered_count < 0
            or type(self.skipped_count) is not int
            or self.skipped_count < 0
        ):
            raise ValueError("通知投递计数无效")
        if type(self.replayed) is not bool:
            raise TypeError("replayed 必须是 bool")


class NotificationPort(Protocol):
    """通知投递端口契约：由宿主 Port 适配器实现，插件只依赖本接口。"""

    def send(self, request: NotificationSendRequest) -> NotificationSendResult:
        """发送通知并返回投递结果（含送达与跳过计数）。"""
        ...


__all__ = [
    "NotificationPort",
    "NotificationSendRequest",
    "NotificationSendResult",
]
