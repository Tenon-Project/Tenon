"""Deploy key 服务与 outbox worker。

按仓库创建/撤销 Gitea deploy key，走 outbox 重试。创建操作调 Gitea
``POST /api/v1/repos/{owner}/{repo}/keys``，撤销调
``DELETE /api/v1/repos/{owner}/{repo}/keys/{id}``。404 容错（key 已不存在）。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import struct
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from ..client import GiteaApiError


class DeployKeyService:
    """创建/撤销 Gitea deploy key。"""

    def __init__(self, *, client, store) -> None:
        """初始化服务依赖。

        Args:
            client: Gitea API 客户端。
            store: deploy key 绑定存储仓储。
        """
        self._client = client
        self._store = store

    def create(
        self,
        *,
        organization_name: str,
        repository_name: str,
        title: str,
        public_key: str,
        read_only: bool = True,
    ) -> dict[str, object]:
        """创建 deploy key。

        Args:
            organization_name: Gitea 组织名。
            repository_name: Gitea 仓库名。
            title: key 标题，非空且不超过 120 字符。
            public_key: SSH 公钥内容（Ed25519）。
            read_only: 是否只读（默认 True）。

        Returns:
            Gitea 返回的 key 记录字典。

        Raises:
            ValueError: 标题或公钥为空/非法。
            RuntimeError: Gitea 响应不是字典。
        """
        if not str(title or "").strip() or len(str(title)) > 120:
            raise ValueError("deploy key title is invalid")
        if not str(public_key or "").strip():
            raise ValueError("deploy key public key is invalid")
        path = f"/repos/{organization_name}/{repository_name}/keys"
        result = self._client.request(
            "POST",
            path,
            json={
                "title": str(title),
                "key": str(public_key),
                "read_only": bool(read_only),
            },
        )
        if not isinstance(result, dict):
            raise RuntimeError("Gitea deploy key response is invalid")
        return result

    @staticmethod
    def fingerprint(public_key: object) -> str:
        """返回 OpenSSH 公钥的 SHA256 指纹并拒绝非 Ed25519 key。

        Args:
            public_key: OpenSSH 公钥字符串。

        Returns:
            ``SHA256:<base64>`` 形式的指纹字符串。

        Raises:
            ValueError: 公钥不是字符串、非 Ed25519 类型、base64
                解码失败或内部结构（算法名/密钥长度）不符。
        """
        if type(public_key) is not str:
            raise ValueError("deploy key public key is invalid")
        fields = public_key.strip().split()
        if len(fields) not in {2, 3} or fields[0] != "ssh-ed25519":
            raise ValueError("deploy key must be an Ed25519 public key")
        try:
            decoded = base64.b64decode(fields[1], validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("deploy key public key is invalid") from exc
        try:
            algorithm_size = struct.unpack(">I", decoded[:4])[0]
            algorithm_end = 4 + algorithm_size
            algorithm = decoded[4:algorithm_end]
            key_size = struct.unpack(">I", decoded[algorithm_end:algorithm_end + 4])[0]
            key_start = algorithm_end + 4
            key_end = key_start + key_size
        except (IndexError, struct.error) as exc:
            raise ValueError("deploy key public key is invalid") from exc
        if (
            algorithm != b"ssh-ed25519"
            or key_size != 32
            or key_end != len(decoded)
        ):
            raise ValueError("deploy key public key is invalid")
        digest = base64.b64encode(hashlib.sha256(decoded).digest()).decode("ascii").rstrip("=")
        return f"SHA256:{digest}"

    def ensure(
        self,
        *,
        organization_name: str,
        repository_name: str,
        title: str,
        public_key: str,
        read_only: bool,
    ) -> dict[str, object]:
        """幂等确认指定公钥和权限级别的 deploy key 存在。

        Args:
            organization_name: Gitea 组织名。
            repository_name: Gitea 仓库名。
            title: key 标题。
            public_key: SSH 公钥内容（Ed25519）。
            read_only: 期望的只读权限级别。

        Returns:
            既有或新建的 key 记录字典（新建时附 ``fingerprint``）。

        Raises:
            ValueError: 既有 key 的权限级别与期望冲突，或标题
                已被其他 key 占用。
            RuntimeError: key 列表响应非法。
        """
        fingerprint = self.fingerprint(public_key)
        path = f"/repos/{organization_name}/{repository_name}/keys"
        result = self._client.request("GET", path)
        if not isinstance(result, list):
            raise RuntimeError("Gitea deploy key list response is invalid")
        normalized_key = " ".join(public_key.strip().split()[:2])
        for item in result:
            if not isinstance(item, dict):
                raise RuntimeError("Gitea deploy key list response is invalid")
            item_key = str(item.get("key") or "")
            if " ".join(item_key.strip().split()[:2]) == normalized_key:
                if bool(item.get("read_only", True)) is not bool(read_only):
                    raise ValueError("deploy key access level conflicts with existing key")
                return dict(item)
            if str(item.get("title") or "") == title:
                raise ValueError("deploy key title belongs to another key")
        created = self.create(
            organization_name=organization_name,
            repository_name=repository_name,
            title=title,
            public_key=public_key,
            read_only=read_only,
        )
        created["fingerprint"] = fingerprint
        return created

    def find_matching_keys(self, *, organization_name: str, repository_name: str, title: str, public_key: str,
        require_unambiguous: bool = False, superseding_key: tuple[int, str] | None = None) -> tuple[int, ...]:
        """稳定读取目标密钥，仅排除已持久化的新代原生身份。

        通过两轮分页扫描比对结果的一致性，确认密钥列表在读取期间
        未发生变化；只返回与期望公钥指纹匹配的 key ID。

        Args:
            organization_name: Gitea 组织名。
            repository_name: Gitea 仓库名。
            title: 目标 key 标题。
            public_key: 期望的 SSH 公钥（为空时无法确认缺失）。
            require_unambiguous: 为 True 时要求匹配身份无歧义，
                遇到歧义直接报错。
            superseding_key: 已持久化的新代原生身份 (key_id,
                fingerprint)，允许在歧义检查中豁免。

        Returns:
            匹配的 key ID 元组（升序）。

        Raises:
            ValueError: 分页响应非法、超出扫描上限、身份在两轮
                扫描间变化、缺少公钥身份，或存在歧义身份。
        """
        expected = self.fingerprint(public_key) if public_key else None
        path = f'/repos/{organization_name}/{repository_name}/keys'

        def scan() -> tuple[frozenset[int], tuple[int, ...]]:
            """分页扫描全部部署密钥，返回 (已见 key ID 集合, 匹配指纹的 key ID 元组)。"""
            seen: set[int] = set()
            matched: list[int] = []
            for page in range(1, 102):
                rows = self._client.request('GET', path, params={'page': page, 'limit': 100})
                if type(rows) is not list or len(rows) > 100:
                    raise ValueError('deploy key recovery page is invalid')
                if page == 101 and rows:
                    raise ValueError('deploy key recovery exceeds its bound')
                for row in rows:
                    if type(row) is not dict or type(row.get('id')) is not int or row['id'] < 1 or row['id'] in seen:
                        raise ValueError('deploy key recovery identity changed')
                    seen.add(row['id'])
                    if row.get('title') == title:
                        if expected is None:
                            raise ValueError('deploy key absence cannot be confirmed without its public identity')
                        actual = self.fingerprint(row['key']) if type(row.get('key')) is str and row['key'].startswith('ssh-ed25519 ') else None
                        matches = actual == expected
                        if require_unambiguous and not matches and (row['id'], actual) != superseding_key:
                            raise ValueError('deploy key recovery has an ambiguous public identity')
                        if matches:
                            matched.append(row['id'])
                if len(rows) < 100:
                    return frozenset(seen), tuple(sorted(matched))
            raise ValueError('deploy key recovery exceeds its bound')

        first = scan()
        second = scan()
        if first != second:
            raise ValueError('deploy key recovery changed during lookup')
        return second[1]

    def revoke(
        self,
        *,
        organization_name: str,
        repository_name: str,
        key_id: int,
    ) -> None:
        """撤销 deploy key。404 容错（key 已不存在）。

        Args:
            organization_name: Gitea 组织名。
            repository_name: Gitea 仓库名。
            key_id: Gitea deploy key ID（正整数）。

        Raises:
            ValueError: key_id 非法。
            GiteaApiError: 除 404 以外的撤销失败。
        """
        if isinstance(key_id, bool) or not isinstance(key_id, int) or key_id <= 0:
            raise ValueError("deploy key id is invalid")
        path = f"/repos/{organization_name}/{repository_name}/keys/{key_id}"
        try:
            self._client.request("DELETE", path)
        except GiteaApiError as exc:
            if exc.status_code != 404:
                raise


class DeployKeyOutboxWorker:
    """处理 deploy key 创建、撤销与到期回收条目。"""

    def __init__(
        self,
        *,
        store,
        deploy_key_service: DeployKeyService,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """初始化 worker 依赖。

        Args:
            store: deploy key outbox 存储仓储。
            deploy_key_service: deploy key 服务，执行创建/撤销。
            clock: 当前时间提供函数，缺省返回 UTC 当前时间。
        """
        self._store = store
        self._service = deploy_key_service
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def process_one(self) -> dict[str, object]:
        """处理一条 outbox 条目。

        Returns:
            处理结果字典，``status`` 取 completed/retry/idle；
            非 idle 时附带 ``outbox_id``。
        """
        now = self._clock()
        item = self._store.claim_deploy_key_operation(now)
        if not item:
            return {"status": "idle"}
        outbox_id = str(item["id"])
        operation = str(item["operation"])
        try:
            if operation == "create":
                result = self._service.create(
                    organization_name=str(item["organization_name"]),
                    repository_name=str(item["repository_name"]),
                    title=str(item["title"]),
                    public_key=str(item["public_key"]),
                    read_only=bool(item["read_only"]),
                )
                key_id = result.get("id")
                if type(key_id) is not int or key_id < 1:
                    raise ValueError('deploy key create response ID is invalid')
                self._store.save_deploy_key_binding({
                    "owner_plugin_id": str(item["owner_plugin_id"]),
                    "project_id": str(item["project_id"]),
                    "code_repository_id": str(item["code_repository_id"]),
                    "consumer_resource_id": str(item["consumer_resource_id"]),
                    "purpose": str(item["purpose"]),
                    "gitea_repository_id": int(item["gitea_repository_id"]),
                    "organization_name": str(item["organization_name"]),
                    "repository_name": str(item["repository_name"]),
                    "key_id": key_id,
                    "key_fingerprint": self._service.fingerprint(str(item['public_key'])),
                    "title": str(item["title"]),
                    "read_only": bool(item["read_only"]),
                    "state": "active",
                    "idempotency_key": str(item["idempotency_key"]),
                })
            elif operation in {'expire', 'revoke_matching'}:
                self._expire(item, now)
            elif operation == "revoke":
                key_id = item.get("key_id")
                if type(key_id) is not int or key_id < 1:
                    raise ValueError('deploy key revocation ID is missing')
                self._service.revoke(
                    organization_name=str(item["organization_name"]),
                    repository_name=str(item["repository_name"]),
                    key_id=key_id,
                )
                self._store.mark_deploy_key_revoked(
                    owner_plugin_id=str(item["owner_plugin_id"]),
                    code_repository_id=str(item["code_repository_id"]),
                    consumer_resource_id=str(item["consumer_resource_id"]),
                    purpose=str(item["purpose"]),
                    expected_key_id=key_id,
                    now=now,
                )
            else:
                raise ValueError("deploy key operation is invalid")
        except GiteaApiError as exc:
            if exc.status_code == 404:
                self._store.complete_deploy_key_operation(outbox_id, now)
                return {"status": "completed", "outbox_id": outbox_id}
            self._fail_with_backoff(outbox_id, now, item)
            return {"status": "retry", "outbox_id": outbox_id}
        except Exception:
            self._fail_with_backoff(outbox_id, now, item)
            return {"status": "retry", "outbox_id": outbox_id}
        self._store.complete_deploy_key_operation(outbox_id, now)
        return {"status": "completed", "outbox_id": outbox_id}

    def _expire(self, item: dict[str, object], now: datetime) -> None:
        """处理到期回收：撤销匹配标题/指纹的原生 key 并更新绑定状态。

        Args:
            item: 已认领的 outbox 条目（operation 为 expire 或
                revoke_matching）。
            now: 当前时间。

        Raises:
            ValueError: 条目缺少只读标志、到期操作作用于非只读 key，
                或撤销所需身份字段缺失。
        """
        if type(item.get('read_only')) is not bool or item['operation'] == 'expire' and item['read_only'] is not True:
            raise ValueError('deploy key expiry must be read only')
        identity = {
            'owner_plugin_id': str(item['owner_plugin_id']),
            'code_repository_id': str(item['code_repository_id']),
            'consumer_resource_id': str(item['consumer_resource_id']),
            'purpose': str(item['purpose']),
        }
        binding = self._store.get_deploy_key_binding(**identity)
        fingerprint = self._service.fingerprint(str(item['public_key'])) if item['public_key'] else None
        superseding_key = None
        if (binding is not None and fingerprint is not None and binding.get('project_id') == item['project_id']
            and type(binding.get('key_id')) is int and binding['key_id'] > 0
            and type(binding.get('key_fingerprint')) is str and binding['key_fingerprint'] != fingerprint):
            superseding_key = (binding['key_id'], binding['key_fingerprint'])
        native_ids = self._service.find_matching_keys(
            organization_name=str(item['organization_name']),
            repository_name=str(item['repository_name']),
            title=str(item['title']),
            public_key=str(item['public_key']),
            require_unambiguous=item['operation'] == 'revoke_matching',
            superseding_key=superseding_key,
        )
        for native_id in native_ids:
            self._service.revoke(
                organization_name=str(item['organization_name']),
                repository_name=str(item['repository_name']),
                key_id=native_id,
            )
        if (
            binding is not None
            and fingerprint is not None
            and binding.get('project_id') == item['project_id']
            and binding.get('key_fingerprint') == fingerprint
            and binding.get('title') == item['title']
        ):
            if binding.get('key_id') is None:
                self._store.mark_deploy_key_revoked(**identity, expected_key_id=None, now=now,
                    expected_fingerprint=fingerprint, expected_title=str(item['title']))
            elif type(binding.get('key_id')) is int and binding['key_id'] > 0:
                if binding['key_id'] not in native_ids:
                    self._service.revoke(organization_name=str(item['organization_name']),
                        repository_name=str(item['repository_name']), key_id=binding['key_id'])
                self._store.mark_deploy_key_revoked(**identity, expected_key_id=binding['key_id'], now=now)

    def _fail_with_backoff(self, outbox_id: str, now: datetime, item: dict[str, object]) -> None:
        """按 bounded exponential backoff 调度重试。"""
        attempts = max(1, int(item.get("attempts") or 1))
        delay_seconds = min(300, 5 * (2 ** min(attempts - 1, 10)))
        available_at = now + timedelta(seconds=delay_seconds)
        self._store.fail_deploy_key_operation(outbox_id, "upstream_error", available_at)


__all__ = [
    "DeployKeyOutboxWorker",
    "DeployKeyService",
]
