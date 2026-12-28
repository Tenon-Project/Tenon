"""成员凭据撤销服务。

当成员角色降级为只读或被移除时，撤销其在 Gitea 侧派生的
OAuth 授权与个人访问令牌（PAT），并把清理工作派发为异步任务。
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from ..dtos import MembershipCredentialIdentity, MembershipCredentialRevocation


class MembershipCredentialService:
    """成员凭据撤销服务：按成员身份清理 Gitea 派生凭据。"""

    def __init__(self, *, store, dispatch: Callable[[str, dict[str, object], str], object],
                 audit: Callable[[str], object], now: Callable[[], datetime]):
        """初始化服务依赖。

        Args:
            store: 凭据存储适配器，提供 ``revoke_membership_credentials``。
            dispatch: 任务派发回调，签名为 (任务名, payload, 幂等键)。
            audit: 审计日志回调，接收单条字符串审计内容。
            now: 当前时间提供函数，返回带时区的 ``datetime``。
        """
        self._store = store
        self._dispatch = dispatch
        self._audit = audit
        self._now = now

    def revoke(self, item: dict[str, object]) -> None:
        """按成员条目撤销 Gitea 派生凭据并按需派发清理任务。

        Args:
            item: 成员条目字典，须含 ``project_id``、``user_id``、
                ``membership_version`` 与 ``desired_role``。

        Raises:
            ValueError: 角色不合法、凭据撤销结果类型不符，或计数非法。
        """
        role = item.get('desired_role')
        if type(role) is not str or role not in {'admin', 'write', 'read', 'removed'}:
            raise ValueError('membership credential role is invalid')
        if role in {'admin', 'write'}:
            return
        identity = MembershipCredentialIdentity.parse({'project_id': item['project_id'], 'user_id': item['user_id'],
                                                      'membership_version': item['membership_version'], 'desired_role': role})
        result = self._store.revoke_membership_credentials(
            project_id=identity.project_id, user_id=identity.user_id, membership_version=identity.membership_version,
            role=identity.desired_role, now=self._now(),
        )
        if type(result) is not MembershipCredentialRevocation or type(result.oauth_grants) is not int or type(result.pat_grants) is not int or min(result.oauth_grants, result.pat_grants) < 0:
            raise ValueError('membership credential revocation result is invalid')
        for count, task in ((result.oauth_grants, 'scm_gitea.credential_revocation'), (result.pat_grants, 'scm_gitea.pat_revocation')):
            if count:
                self._dispatch(task, {'batch_size': 20}, f'member-cleanup:{identity.project_id}:{identity.user_id}:{identity.membership_version}:{task}')
        if result.oauth_grants or result.pat_grants:
            self._audit(f'project_id={identity.project_id} user_id={identity.user_id} membership_version={identity.membership_version} oauth_grants={result.oauth_grants} pat_grants={result.pat_grants}')
