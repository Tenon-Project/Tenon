"""有界、同一 owner 和命名空间的 Secret 批处理契约。"""
from dataclasses import dataclass, field
from datetime import datetime

from .secrets import SecretLookupRequest, SecretWriteRequest


@dataclass(frozen=True)
class SecretBatchRequest:
    """密钥批量读/写请求：限定同一所有者与命名空间，键数 1..256 且总量不超 8 MiB。"""

    plugin_id: str
    namespace: str
    key: str
    keys: tuple[str, ...]
    values: tuple[str, ...] | None = field(default=None, repr=False)
    expires_at: datetime | None = None
    actor_id: int | None = None

    def __post_init__(self):
        """校验键/值元组合法性并逐项复用单条请求的校验规则。"""
        SecretLookupRequest(self.plugin_id, self.namespace, self.key)
        if type(self.keys) is not tuple or not 1 <= len(self.keys) <= 256:
            raise ValueError('Secret batch requires 1..256 keys')
        if len(set(self.keys)) != len(self.keys):
            raise ValueError('Secret batch keys must be unique')
        for key in self.keys:
            SecretLookupRequest(self.plugin_id, self.namespace, key)
        if self.values is not None:
            if type(self.values) is not tuple or len(self.values) != len(self.keys):
                raise ValueError('Secret batch values must match keys')
            for key, value in zip(self.keys, self.values):
                SecretWriteRequest(self.plugin_id, self.namespace, key, value,
                    expires_at=self.expires_at, actor_id=self.actor_id)
            if sum(len(value.encode('utf-8')) for value in self.values) > 8 * 1024**2:
                raise ValueError('Secret batch exceeds 8 MiB')
