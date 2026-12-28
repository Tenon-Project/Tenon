"""Deploy key 控制平面。

面向受信任调用插件的 deploy key 生命周期入口：ensure（幂等创建）、
policy（克隆策略）、status（状态查询）与 revoke（撤销/恢复回收），
全部操作做调用方隔离与项目委托范围校验。
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from uuid import UUID

from src.plugin_sdk.runtime import get_actor_user_id, get_invocation_project_ids
from src.plugin_sdk.errors import PluginNotFoundError, PluginConflictError

from ..dtos import MembershipAccessGuard

from .deploy_key import DeployKeyService


_CALLER = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")
_PURPOSE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


class DeployKeyControlPlane:
    """调用方隔离的中性 deploy-key 生命周期控制面。"""

    def __init__(
        self,
        *,
        caller_plugin_id: str,
        store,
        service: DeployKeyService,
        enqueue_revoke: Callable[..., None],
        audit: Callable[[int, str, str], object],
        ssh_known_hosts: str,
        training_snapshot: bool = False,
    ) -> None:
        """初始化控制平面并校验调用方身份。

        Args:
            caller_plugin_id: 调用插件标识，不得为 ``system`` 或 ``scm-gitea``。
            store: deploy key 绑定与恢复状态存储仓储。
            service: deploy key 服务，执行指纹计算与实际创建/撤销。
            enqueue_revoke: 撤销/到期回收任务的入队回调。
            audit: 审计回调，签名为 (user_id, 动作, 详情)。
            ssh_known_hosts: known_hosts 文本，留空合法。
            training_snapshot: 是否为 Training 原生快照模式（仅允许
                ``training-core``，且只读、purpose 固定为 code_snapshot）。

        Raises:
            PermissionError: 调用插件不可信，或快照模式下调用方
                不是 ``training-core``。
            ValueError: known_hosts 内容非法。
        """
        caller = str(caller_plugin_id or "")
        if not _CALLER.fullmatch(caller) or caller in {"system", "scm-gitea"}:
            raise PermissionError("trusted caller plugin is required")
        self._caller = caller
        if training_snapshot and caller != 'training-core':
            raise PermissionError('only Training Core may prepare native snapshots')
        self._training_snapshot = training_snapshot
        self._scope_owner = 'training-workspace' if training_snapshot else caller
        self._store = store
        self._service = service
        self._enqueue_revoke = enqueue_revoke
        self._audit = audit
        self._ssh_known_hosts = _known_hosts(ssh_known_hosts)

    def ensure(self, payload: object) -> dict[str, object]:
        """幂等确保指定公钥的 deploy key 存在并返回绑定回执。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id/
                consumer_resource_id/purpose/access/public_key/
                idempotency_key，可选 expires_at。

        Returns:
            公开绑定回执字典（含 grant_id、access、fingerprint、
            state 与 ssh_known_hosts）。

        Raises:
            ValueError: 字段非法、快照缺少固定到期时间、短期 key 的
                scope/到期不合法、撤销进行中或既有绑定与请求冲突。
            PermissionError: 项目超出委托范围、仓库归属不符或快照
                模式约束不满足。
            LookupError: 仓库绑定不可用。
            RuntimeError: Gitea deploy key 响应非法。
        """
        data = _object(payload, {
            "actor",
            "project_id",
            "code_repository_id",
            "consumer_resource_id",
            "purpose",
            "access",
            "public_key",
            "idempotency_key",
            'expires_at',
        })
        actor = _trusted_actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        consumer_id = _uuid(data.get("consumer_resource_id"), "consumer_resource_id")
        purpose = _purpose(data.get("purpose"))
        access = _access(data.get("access"))
        if self._training_snapshot and (purpose != 'code_snapshot' or access != 'read'):
            raise PermissionError('native snapshot grant must be read-only')
        idempotency_key = _idempotency_key(data.get("idempotency_key"))
        public_key = str(data.get("public_key") or "").strip()
        fingerprint = self._service.fingerprint(public_key)
        repository = self._owned_repository(project_id, repository_id)
        title = f"{self._scope_owner}-{purpose}-{consumer_id if purpose == 'code_snapshot' else consumer_id[:8]}"
        expires_at = data.get('expires_at')
        if purpose == 'code_snapshot' and expires_at is None:
            raise ValueError('snapshot deploy key requires a fixed expiry')
        if expires_at is not None:
            now = int(datetime.now(timezone.utc).timestamp())
            if type(expires_at) is not int or not now < expires_at <= now + 600 or access != 'read':
                raise ValueError('short-lived deploy key scope or expiry is invalid')
            self._enqueue_revoke(owner_plugin_id=self._scope_owner, project_id=project_id,
                code_repository_id=repository_id, consumer_resource_id=consumer_id, purpose=purpose,
                gitea_repository_id=int(repository['gitea_repository_id']), organization_name=str(repository['organization_name']),
                repository_name=str(repository['repository_name']), key_id=None, title=title,
                public_key=public_key, read_only=True, operation='expire', available_at=datetime.fromtimestamp(expires_at, timezone.utc),
                idempotency_key=f"deploy-key-expire:{hashlib.sha256(f'{self._scope_owner}:{idempotency_key}:{expires_at}'.encode()).hexdigest()}")
        existing = self._binding(repository_id, consumer_id, purpose)
        if existing is not None and existing.get('state') == 'revoking':
            raise ValueError('deploy key revocation is pending')
        if existing is not None and str(existing.get("state") or "") == "active":
            if (
                str(existing.get("key_fingerprint") or "") != fingerprint
                or bool(existing.get("read_only", True)) is not (access == "read")
            ):
                raise ValueError("deploy key binding conflicts with requested key")
            self._audit(
                actor,
                "scm.gitea.deploy_key.ensure",
                (
                    f"project_id={project_id} code_repository_id={repository_id} "
                    f"consumer_resource_id={consumer_id} purpose={purpose} "
                    f"access={access} replay=true"
                ),
            )
            return _public_binding(existing, ssh_known_hosts=self._ssh_known_hosts)

        remote = self._service.ensure(
            organization_name=str(repository["organization_name"]),
            repository_name=str(repository["repository_name"]),
            title=title,
            public_key=public_key,
            read_only=access == "read",
        )
        key_id = remote.get("id")
        if isinstance(key_id, bool) or not isinstance(key_id, int) or key_id <= 0:
            raise RuntimeError("Gitea deploy key response is invalid")
        binding = self._store.save_deploy_key_binding({
            "owner_plugin_id": self._scope_owner,
            "project_id": project_id,
            "code_repository_id": repository_id,
            "consumer_resource_id": consumer_id,
            "purpose": purpose,
            "gitea_repository_id": int(repository["gitea_repository_id"]),
            "organization_name": str(repository["organization_name"]),
            "repository_name": str(repository["repository_name"]),
            "key_id": key_id,
            "title": title,
            "key_fingerprint": fingerprint,
            "read_only": access == "read",
            "state": "active",
            "idempotency_key": idempotency_key,
        })
        self._audit(
            actor,
            "scm.gitea.deploy_key.ensure",
            (
                f"project_id={project_id} code_repository_id={repository_id} "
                f"consumer_resource_id={consumer_id} purpose={purpose} access={access}"
            ),
        )
        return _public_binding(binding, ssh_known_hosts=self._ssh_known_hosts)

    def policy(self, payload: object) -> dict[str, object]:
        """返回仓库的 SSH 克隆策略（克隆地址与 known_hosts）。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id。

        Returns:
            含 project_id、code_repository_id、ssh_clone_url 与
            ssh_known_hosts 的策略字典。

        Raises:
            PermissionError: 操作者与可信调用身份不符或仓库归属不符。
            LookupError: 仓库绑定不可用。
        """
        data = _object(payload, {'actor', 'project_id', 'code_repository_id'})
        actor = _trusted_actor(data.get('actor'), self._caller)
        project_id = _uuid(data.get('project_id'), 'project_id')
        repository_id = _uuid(data.get('code_repository_id'), 'code_repository_id')
        repository = self._owned_repository(project_id, repository_id)
        self._audit(actor, 'scm.gitea.deploy_key.status', f'project_id={project_id} code_repository_id={repository_id} policy=true')
        return {'project_id': project_id, 'code_repository_id': repository_id,
            'ssh_clone_url': str(repository['ssh_clone_url']), 'ssh_known_hosts': self._ssh_known_hosts}

    def status(self, payload: object) -> dict[str, object]:
        """查询指定 deploy key 绑定的当前状态。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id/
                consumer_resource_id/purpose。

        Returns:
            公开绑定回执字典。

        Raises:
            PermissionError: 操作者或仓库归属校验失败，或快照模式
                purpose 不符。
            LookupError: 仓库绑定不可用。
            PluginNotFoundError: deploy key 绑定与恢复状态均不可用。
        """
        data = _object(payload, {
            "actor",
            "project_id",
            "code_repository_id",
            "consumer_resource_id",
            "purpose",
        })
        actor = _trusted_actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        consumer_id = _uuid(data.get("consumer_resource_id"), "consumer_resource_id")
        purpose = _purpose(data.get("purpose"))
        if self._training_snapshot and purpose != 'code_snapshot':
            raise PermissionError('native snapshot grant purpose differs')
        self._owned_repository(project_id, repository_id, allow_archived=True)
        binding = self._binding(repository_id, consumer_id, purpose)
        if binding is None and purpose == 'code_snapshot':
            expiry = self._store.get_deploy_key_expiry(owner_plugin_id=self._scope_owner, code_repository_id=repository_id,
                consumer_resource_id=consumer_id, purpose=purpose)
            if expiry is not None:
                binding = {**expiry, 'key_fingerprint': self._service.fingerprint(expiry['public_key']),
                    'state': 'revoked' if expiry['state'] == 'completed' else 'revoking'}
        if binding is None:
            raise PluginNotFoundError('deploy key binding is unavailable', code='scm.deploy_key_not_found')
        self._audit(
            actor,
            "scm.gitea.deploy_key.status",
            (
                f"project_id={project_id} code_repository_id={repository_id} "
                f"consumer_resource_id={consumer_id} purpose={purpose}"
            ),
        )
        return _public_binding(binding, ssh_known_hosts=self._ssh_known_hosts)

    def revoke(self, payload: object) -> dict[str, object]:
        """撤销 deploy key；绑定缺失时走按公钥匹配的恢复回收路径。

        Args:
            payload: 请求映射，须含 actor/project_id/code_repository_id/
                consumer_resource_id/purpose/reason/idempotency_key，
                可选 membership 守卫三字段、public_key 与 access。

        Returns:
            公开绑定回执字典（撤销中或已撤销状态）。

        Raises:
            ValueError: reason、public_key 或其余字段非法。
            PermissionError: 操作者、仓库归属或快照模式约束校验失败。
            LookupError: 仓库绑定不可用。
            PluginConflictError: 恢复状态或撤销状态暂不可用，或
                绑定缺少公钥身份且无恢复记录。
        """
        data = _object(payload, {
            "actor",
            "project_id",
            "code_repository_id",
            "consumer_resource_id",
            "purpose",
            "reason",
            "idempotency_key",
            'membership_user_id',
            'membership_version',
            'membership_action',
            'public_key',
            'access',
        })
        membership_guard = MembershipAccessGuard.from_request(data)
        actor = _trusted_actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        repository_id = _uuid(data.get("code_repository_id"), "code_repository_id")
        consumer_id = _uuid(data.get("consumer_resource_id"), "consumer_resource_id")
        purpose = _purpose(data.get("purpose"))
        if self._training_snapshot and (purpose != 'code_snapshot' or membership_guard is not None or data.get('access', 'read') != 'read'):
            raise PermissionError('native snapshot revocation scope differs')
        reason = str(data.get("reason") or "").strip()
        if not reason or len(reason) > 120:
            raise ValueError("reason is invalid")
        idempotency_key = _idempotency_key(data.get("idempotency_key"))
        repository = self._owned_repository(project_id, repository_id, allow_archived=True)
        binding = self._binding(repository_id, consumer_id, purpose)
        recovery = None
        if binding is None or 'public_key' in data:
            access = _access(data.get('access'))
            public_key = data.get('public_key', '')
            if type(public_key) is not str:
                raise ValueError('recovery public key is invalid')
            public_key = public_key.strip()
            fingerprint = self._service.fingerprint(public_key) if public_key else ''
            key = 'deploy-key-recovery:' + hashlib.sha256(f'{self._scope_owner}:{repository_id}:{consumer_id}:{purpose}:{idempotency_key}:{fingerprint}'.encode()).hexdigest()
            self._enqueue_revoke(owner_plugin_id=self._scope_owner, project_id=project_id,
                code_repository_id=repository_id, consumer_resource_id=consumer_id, purpose=purpose,
                gitea_repository_id=int(repository['gitea_repository_id']), organization_name=str(repository['organization_name']),
                repository_name=str(repository['repository_name']), key_id=None,
                title=f"{self._scope_owner}-{purpose}-{consumer_id if purpose == 'code_snapshot' else consumer_id[:8]}",
                public_key=public_key, read_only=access == 'read', operation='revoke_matching', idempotency_key=key,
                **({'membership_guard': membership_guard} if membership_guard is not None else {}))
            recovered = self._store.get_deploy_key_recovery(owner_plugin_id=self._scope_owner, code_repository_id=repository_id,
                consumer_resource_id=consumer_id, purpose=purpose, idempotency_key=key)
            if recovered is None:
                raise PluginConflictError('deploy key recovery state is unavailable', code='scm.deploy_key_recovery_pending')
            recovery = {**recovered, 'key_fingerprint': fingerprint, 'state': 'revoked' if recovered['state'] == 'completed' else 'revoking'}
        if binding is None or recovery is not None and binding.get('key_fingerprint') != recovery['key_fingerprint']:
            self._audit(actor, 'scm.gitea.deploy_key.revoke', f'project_id={project_id} code_repository_id={repository_id} consumer_resource_id={consumer_id} purpose={purpose} recovery=true')
            return _public_binding(recovery, ssh_known_hosts=self._ssh_known_hosts)
        if binding.get('key_id') is None:
            if recovery is None:
                raise PluginConflictError('deploy key public identity is required', code='scm.deploy_key_recovery_pending')
            self._audit(actor, 'scm.gitea.deploy_key.revoke', f'project_id={project_id} code_repository_id={repository_id} consumer_resource_id={consumer_id} purpose={purpose} recovery=true')
            return _public_binding(recovery, ssh_known_hosts=self._ssh_known_hosts)
        if str(binding.get("state") or "") == "revoked" and membership_guard is None:
            self._audit(
                actor,
                "scm.gitea.deploy_key.revoke",
                (
                    f"project_id={project_id} code_repository_id={repository_id} "
                    f"consumer_resource_id={consumer_id} purpose={purpose} "
                    f"reason={reason} replay=true"
                ),
            )
            return _public_binding(recovery or binding, ssh_known_hosts=self._ssh_known_hosts)
        self._enqueue_revoke(
            owner_plugin_id=self._scope_owner,
            project_id=project_id,
            code_repository_id=repository_id,
            consumer_resource_id=consumer_id,
            purpose=purpose,
            gitea_repository_id=int(binding["gitea_repository_id"]),
            organization_name=str(binding["organization_name"]),
            repository_name=str(binding["repository_name"]),
            key_id=int(binding["key_id"]),
            title=str(binding["title"]),
            public_key="",
            read_only=bool(binding["read_only"]),
            operation="revoke",
            idempotency_key='deploy-key-revoke:' + hashlib.sha256(f'{self._scope_owner}:{repository_id}:{consumer_id}:{purpose}:{idempotency_key}:{binding["key_id"]}'.encode()).hexdigest(),
            **({'membership_guard': membership_guard} if membership_guard is not None else {}),
        )
        self._audit(
            actor,
            "scm.gitea.deploy_key.revoke",
            (
                f"project_id={project_id} code_repository_id={repository_id} "
                f"consumer_resource_id={consumer_id} purpose={purpose} reason={reason}"
            ),
        )
        result = self._binding(repository_id, consumer_id, purpose)
        if result is None:
            raise PluginConflictError('deploy key revocation state is unavailable', code='scm.deploy_key_recovery_pending')
        result = dict(result)
        if result['state'] == 'active' or recovery is not None and recovery['state'] != 'revoked':
            result['state'] = 'revoking'
        return _public_binding(result, ssh_known_hosts=self._ssh_known_hosts)

    def _owned_repository(self, project_id: str, repository_id: str, *, allow_archived: bool = False) -> dict[str, object]:
        """校验仓库绑定的委托范围与归属，返回绑定字典。

        Args:
            project_id: 项目 UUID。
            repository_id: 代码仓库 UUID。
            allow_archived: 是否允许 archived 状态的绑定。

        Returns:
            仓库绑定字典。

        Raises:
            PermissionError: 项目超出调用委托范围，或仓库归属
                其他调用插件/项目。
            LookupError: 仓库绑定不可用或状态不符合要求。
        """
        scope = get_invocation_project_ids()
        if scope and project_id not in scope:
            raise PermissionError('repository exceeds invocation project scope')
        binding = self._store.get_repository_binding(repository_id)
        if binding is None:
            raise LookupError("repository binding is unavailable")
        if str(binding.get("owner_plugin_id") or "") != self._scope_owner:
            raise PermissionError("repository belongs to another caller")
        if str(binding.get("project_id") or "") != project_id:
            raise PermissionError("repository belongs to another project")
        if str(binding.get("state") or "") not in ({'active', 'archived'} if allow_archived else {'active'}):
            raise LookupError("repository binding is unavailable")
        return dict(binding)

    def _binding(
        self,
        repository_id: str,
        consumer_id: str,
        purpose: str,
    ) -> dict[str, object] | None:
        """按归属、仓库、消费资源与用途四元组读取 deploy key 绑定。

        Args:
            repository_id: 代码仓库 UUID。
            consumer_id: 消费资源 UUID。
            purpose: 用途标识。

        Returns:
            绑定字典；不存在时返回 ``None``。
        """
        return self._store.get_deploy_key_binding(
            owner_plugin_id=self._scope_owner,
            code_repository_id=repository_id,
            consumer_resource_id=consumer_id,
            purpose=purpose,
        )


def _object(payload: object, allowed: set[str]) -> dict[str, object]:
    """校验请求映射并拒绝未知字段。

    Args:
        payload: 待校验的请求映射。
        allowed: 允许的字段集合。

    Returns:
        转换为普通字典的请求对象。

    Raises:
        ValueError: 值不是映射或含未知字段。
    """
    if not isinstance(payload, Mapping):
        raise ValueError("payload must be an object")
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError(f"unknown fields: {', '.join(sorted(str(item) for item in unknown))}")
    return dict(payload)


def _trusted_actor(value: object, caller: str) -> int:
    """校验操作者身份并与可信调用上下文比对。

    Args:
        value: actor 映射，字段须为 user_id（可附 caller_plugin_id）。
        caller: 受信调用插件标识。

    Returns:
        操作者用户主键（正整数）。

    Raises:
        ValueError: 字段非法、user_id 为布尔/无法转整数/非正数。
        PermissionError: 声明的调用方与受信调用方不一致，或操作者
            与可信调用上下文不符。
    """
    data = _object(value, {"user_id", "caller_plugin_id"})
    if data.get("caller_plugin_id") not in {None, "", caller}:
        raise PermissionError("actor caller does not match trusted caller")
    user_id = data.get("user_id")
    if isinstance(user_id, bool):
        raise ValueError("actor.user_id is invalid")
    try:
        normalized = int(user_id)
    except (TypeError, ValueError) as exc:
        raise ValueError("actor.user_id is invalid") from exc
    if normalized <= 0:
        raise ValueError("actor.user_id is invalid")
    context_actor = get_actor_user_id(None)
    if context_actor is not None and int(context_actor) != normalized:
        raise PermissionError("actor user does not match trusted invocation")
    return normalized


def _uuid(value: object, field: str) -> str:
    """校验并返回规范形式的 UUID 字符串。

    Args:
        value: 待校验的原始值。
        field: 用于错误提示的字段名。

    Returns:
        规范形式的 UUID 字符串。

    Raises:
        ValueError: 值无法解析为 UUID 或未采用规范形式。
    """
    try:
        normalized = str(UUID(str(value)))
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc
    if str(value) != normalized:
        raise ValueError(f"{field} must be a canonical UUID")
    return normalized


def _purpose(value: object) -> str:
    """校验用途标识格式。

    Args:
        value: 待校验的用途原始值。

    Returns:
        小写的用途标识。

    Raises:
        ValueError: 用途不符合命名格式。
    """
    normalized = str(value or "")
    if not _PURPOSE.fullmatch(normalized):
        raise ValueError("purpose is invalid")
    return normalized


def _access(value: object) -> str:
    """校验访问级别。

    Args:
        value: 待校验的访问级别原始值。

    Returns:
        ``read`` 或 ``write``。

    Raises:
        ValueError: 访问级别不在允许集合内。
    """
    normalized = str(value or "")
    if normalized not in {"read", "write"}:
        raise ValueError("access is invalid")
    return normalized


def _idempotency_key(value: object) -> str:
    """校验幂等键。

    Args:
        value: 待校验的幂等键原始值。

    Returns:
        去除首尾空白后的幂等键。

    Raises:
        ValueError: 幂等键为空或超过 160 字符。
    """
    normalized = str(value or "").strip()
    if not normalized or len(normalized) > 160:
        raise ValueError("idempotency_key is invalid")
    return normalized


def _known_hosts(value: object) -> str:
    """校验并规范化 ssh_known_hosts 文本。

    Args:
        value: known_hosts 原始文本，留空合法。

    Returns:
        逐行规范化的 known_hosts 文本（以换行结尾）；留空时返回
        空串。

    Raises:
        ValueError: 某行字段不足、密钥类型非 ssh-ed25519 或公钥
            内容非法。
    """
    text = str(value or "").strip()
    lines = tuple(line.strip() for line in text.splitlines() if line.strip())
    if not lines:
        # status/revoke 是纯查询/吊销路径，回执里只比对 grant/身份/状态字段，不消费
        # known_hosts；留空合法（settings_validation 同样允许留空）。需要非空 known_hosts
        # 的是 ensure/provisioning 写入路径，由调用方（如 training-workspace prepare）自行强制。
        return ""
    for line in lines:
        fields = line.split()
        if len(fields) < 3 or fields[1] != "ssh-ed25519":
            raise ValueError("ssh_known_hosts is invalid")
        DeployKeyService.fingerprint(" ".join(fields[1:3]))
    return "\n".join(lines) + "\n"


def _public_binding(
    binding: Mapping[str, object],
    *,
    ssh_known_hosts: str,
) -> dict[str, object]:
    """构造对外暴露的绑定回执（隐藏内部字段）。

    Args:
        binding: 内部绑定记录映射。
        ssh_known_hosts: 附带的 known_hosts 文本。

    Returns:
        公开回执字典，含 grant_id、code_repository_id、
        consumer_resource_id、purpose、access、fingerprint、state
        与 ssh_known_hosts。
    """
    return {
        "grant_id": str(binding.get("id") or ""),
        "code_repository_id": str(binding.get("code_repository_id") or ""),
        "consumer_resource_id": str(binding.get("consumer_resource_id") or ""),
        "purpose": str(binding.get("purpose") or ""),
        "access": "read" if bool(binding.get("read_only", True)) else "write",
        "fingerprint": str(binding.get("key_fingerprint") or ""),
        "state": str(binding.get("state") or ""),
        "ssh_known_hosts": ssh_known_hosts,
    }


__all__ = ["DeployKeyControlPlane"]
