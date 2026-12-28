"""插件逻辑缓存命名空间客户端；物理 Redis key 始终由宿主生成。"""

from __future__ import annotations

from collections import namedtuple
from types import MappingProxyType
from typing import Any, Mapping, Protocol


def _namespace_name(value: str) -> str:
    """校验并归一化缓存命名空间名称，非法时抛出 ``ValueError``。"""
    name = str(value or "").strip()
    if not name or "__" in name or not name.replace("_", "a").isalnum():
        raise ValueError("缓存命名空间必须为声明的标识符")
    return name


def _freeze_key_fields(value: Mapping[str, Any]) -> Mapping[str, Any]:
    """把缓存键字段收敛为只读映射；为空时抛出 ``ValueError``。"""
    if not isinstance(value, Mapping) or not value:
        raise ValueError("缓存键必须包含已声明的字段")
    return MappingProxyType({str(key): item for key, item in value.items()})


class _CacheGateway(Protocol):
    """由宿主注入，SDK 仅通过固定操作调用。"""

    def call_cache(self, namespace: str, operation: str, request: object) -> object:
        """调用已声明的缓存命名空间。"""


class _ValidatedTuple:
    """禁止 namedtuple 辅助方法绕过缓存 DTO 的构造校验。"""

    __slots__ = ()

    @classmethod
    def _make(cls, iterable):
        """绕过 namedtuple 默认构造，回到公开校验入口。"""
        return cls(*tuple(iterable))

    def __eq__(self, other):
        """仅当类型相同且字段值相等时判定相等。"""
        return type(self) is type(other) and tuple.__eq__(self, other)

    def __ne__(self, other):
        """``__eq__`` 的反向判定。"""
        return not self == other

    def _replace(self, /, **changes):
        """按已声明字段替换值并重新走公开构造校验。"""
        unknown = set(changes).difference(self._fields)
        if unknown:
            names = ", ".join(sorted(unknown))
            raise ValueError(f"未声明字段: {names}")
        values = dict(zip(self._fields, tuple(self)))
        values.update(changes)
        return type(self)(**values)


_CacheKeyBase = namedtuple("_CacheKeyBase", ("fields",))



class CacheKey(_ValidatedTuple, _CacheKeyBase):
    """不可变逻辑缓存键。"""

    __slots__ = ()

    def __new__(cls, fields: Mapping[str, Any]):
        """构造不可变缓存键；字段映射必须非空且被冻结。"""
        return super().__new__(cls, _freeze_key_fields(fields))


_CacheReadBase = namedtuple("_CacheReadBase", ("key", "default"), defaults=(None,))


class CacheRead(_ValidatedTuple, _CacheReadBase):
    """不可变缓存读取请求。"""

    __slots__ = ()


_CacheWriteBase = namedtuple("_CacheWriteBase", ("key", "value", "ttl_seconds"))


class CacheWrite(_ValidatedTuple, _CacheWriteBase):
    """不可变缓存写入请求。"""

    __slots__ = ()

    def __new__(cls, key: CacheKey, value: Any, ttl_seconds: int):
        """构造写入请求；TTL 必须为正数。"""
        normalized_ttl_seconds = int(ttl_seconds)
        if normalized_ttl_seconds <= 0:
            raise ValueError("缓存 TTL 必须为正数")
        return super().__new__(cls, key, value, normalized_ttl_seconds)


class CacheNamespace:
    """单个 manifest 声明的逻辑命名空间。"""

    __slots__ = ("__gateway", "__name")

    def __init__(self, gateway: _CacheGateway, name: str):
        """绑定宿主网关注入并校验命名空间名称。"""
        self.__gateway = gateway
        self.__name = _namespace_name(name)

    def _dispatch(self, operation: str, request: object) -> object:
        """把操作与请求转发给宿主缓存网关。"""
        return self.__gateway.call_cache(self.__name, operation, request)

    def get(self, *, key: CacheKey, default: Any = None) -> Any:
        """读取缓存值；缺失时返回 ``default``。"""
        if not isinstance(key, CacheKey):
            raise TypeError("key 必须是 CacheKey")
        return self._dispatch("get", CacheRead(key=key, default=default))

    def set(self, *, key: CacheKey, value: Any, ttl_seconds: int) -> None:
        """写入缓存值并设置 TTL。"""
        if not isinstance(key, CacheKey):
            raise TypeError("key 必须是 CacheKey")
        self._dispatch("set", CacheWrite(key=key, value=value, ttl_seconds=ttl_seconds))

    def add(self, *, key: CacheKey, value: Any, ttl_seconds: int) -> bool:
        """仅在键不存在时写入；返回是否写入成功。"""
        if not isinstance(key, CacheKey):
            raise TypeError("key 必须是 CacheKey")
        return bool(self._dispatch("add", CacheWrite(key=key, value=value, ttl_seconds=ttl_seconds)))

    def delete(self, *, key: CacheKey) -> None:
        """删除指定缓存键。"""
        if not isinstance(key, CacheKey):
            raise TypeError("key 必须是 CacheKey")
        self._dispatch("delete", CacheRead(key=key))


class CacheClient:
    """插件缓存入口；不暴露 Redis 客户端、物理 key 或扫描能力。"""

    __slots__ = ("__gateway",)

    def __init__(self, gateway: _CacheGateway):
        """绑定宿主缓存网关。"""
        self.__gateway = gateway

    def namespace(self, name: str) -> CacheNamespace:
        """获取指定逻辑命名空间的缓存客户端。"""
        return CacheNamespace(self.__gateway, name)


__all__ = [
    "CacheClient",
    "CacheKey",
    "CacheNamespace",
    "CacheRead",
    "CacheWrite",
]
