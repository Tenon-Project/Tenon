"""Runner 插件共享的 Secret 宿主替身。

两个 runner 插件（docker / venv）此前各自维护一份完全相同的
``tests/_secret_store.py``。两份文件同名且都在 ``tests/`` 下，裸名
``from _secret_store import SecretStore`` 会命中先导入的那份，虽然当前内容
一致而未暴露问题，但任一方改动就会让另一方静默用错实现。

替身本身与插件无关，因此集中到此处，插件测试统一从此导入。
"""
from __future__ import annotations

from collections.abc import Iterable

from src.apps.plugin.ports.secret_batches import SecretBatchRequest
from src.apps.plugin.ports.secrets import SecretWriteRequest
from src.plugin_sdk.secrets import SecretResolveResult

__all__ = ['SecretStore']


class SecretStore:
    """记录 Secret 写入请求并在解析时回放的最小宿主替身。

    调用方多为直接继承本类且自带 ``__init__`` 的桩插件（不会调用
    ``super().__init__()``），因此上下文表按需惰性建立，不能假定构造器已执行。
    """

    secret_contexts: dict[tuple[str, str], SecretWriteRequest]

    def _contexts(self) -> dict[tuple[str, str], SecretWriteRequest]:
        """返回 Secret 上下文表，首次访问时建立。"""
        if 'secret_contexts' not in self.__dict__:
            self.secret_contexts = {}
        return self.secret_contexts

    def host_store_secrets(
        self,
        namespace: str,
        key: str,
        items: Iterable[tuple[str, str]],
        **kwargs: object,
    ) -> None:
        """批量写入：先按批请求契约校验，再逐项落表。"""
        SecretBatchRequest(
            self.plugin_id,
            namespace,
            key,
            tuple(item[0] for item in items),
            tuple(item[1] for item in items),
            **kwargs,
        )
        for item_key, value in items:
            self.host_store_secret(namespace, item_key, value, **kwargs)

    def host_resolve_secrets(
        self, namespace: str, key: str, keys: Iterable[str],
    ) -> tuple[SecretResolveResult, ...]:
        """按密钥列表逐项解析。"""
        return tuple(self.host_resolve_secret(namespace, item_key) for item_key in keys)

    def host_delete_secrets(self, namespace: str, key: str, keys: Iterable[str]) -> None:
        """按密钥列表逐项删除。"""
        for item_key in keys:
            self.host_delete_secret(namespace, item_key)

    def host_store_secret(
        self, namespace: str, key: str, value: str, **kwargs: object,
    ) -> None:
        """记录单个 Secret 写入请求。"""
        self._contexts()[(namespace, key)] = SecretWriteRequest(
            self.plugin_id, namespace, key, value, **kwargs,
        )

    def host_resolve_secret(self, namespace: str, key: str) -> SecretResolveResult:
        """回放已记录的 Secret，返回带固定 claim 的解析结果。"""
        request = self._contexts()[(namespace, key)]
        return SecretResolveResult(
            self.plugin_id,
            namespace,
            key,
            f'plugin-secret://{self.plugin_id}/{namespace}/{key}',
            request.value,
            1,
            claim_token='test-claim',
            claim_id='00000000-0000-4000-8000-000000000001',
            claim_generation=1,
        )

    def host_delete_secret(self, namespace: str, key: str) -> None:
        """删除单个 Secret 记录；不存在时静默忽略。"""
        self._contexts().pop((namespace, key), None)
