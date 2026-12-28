"""scm-gitea 后端跨层传输的不可变 DTO 定义。

集中声明成员凭据撤销结果、成员凭据身份与成员访问守卫等冻结数据类，
并配套严格的字段解析校验，供服务层与仓储层之间传递类型化数据。
"""

from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True, slots=True)
class MembershipCredentialRevocation:
    """成员凭据撤销操作的统计结果。

    Attributes:
        oauth_grants: 本次撤销的 OAuth 授权数量。
        pat_grants: 本次撤销的个人访问令牌（PAT）授权数量。
    """

    oauth_grants: int
    pat_grants: int


@dataclass(frozen=True, slots=True)
class MembershipCredentialIdentity:
    """成员凭据身份：标识某项目下某用户的成员凭据及其期望角色。

    Attributes:
        project_id: 项目 UUID 字符串。
        user_id: Panel 用户主键。
        membership_version: 成员关系版本号，用于并发与幂等控制。
        desired_role: 期望角色，取值为 ``read`` 或 ``removed``。
    """

    project_id: str
    user_id: int
    membership_version: int
    desired_role: str

    @classmethod
    def parse(cls, value: dict[str, object]) -> "MembershipCredentialIdentity":
        """从原始字典严格解析成员凭据身份。

        Args:
            value: 待解析的字典，键集合必须恰好为四个身份字段。

        Returns:
            解析成功的 ``MembershipCredentialIdentity`` 实例。

        Raises:
            ValueError: 字段集合不符、project_id 非法 UUID、
                user_id/membership_version 超出 63 位正整数范围，
                或 desired_role 不在允许集合内。
        """
        if type(value) is not dict or set(value) != {'project_id', 'user_id', 'membership_version', 'desired_role'}:
            raise ValueError('membership credential fields are invalid')
        project_id = value['project_id']
        if type(project_id) is not str or str(UUID(project_id)) != project_id:
            raise ValueError('membership credential project is invalid')
        for key in ('user_id', 'membership_version'):
            if type(value[key]) is not int or not 1 <= value[key] < 2**63:
                raise ValueError('membership credential identity is invalid')
        if type(value['desired_role']) is not str or value['desired_role'] not in {'read', 'removed'}:
            raise ValueError('membership credential role is invalid')
        return cls(project_id, value['user_id'], value['membership_version'], value['desired_role'])


@dataclass(frozen=True, slots=True)
class MembershipAccessGuard:
    """成员访问守卫：携带撤销/轮换密钥操作所需的最小身份信息。

    Attributes:
        user_id: 目标 Panel 用户主键。
        membership_version: 成员关系版本号。
        action: 操作类型，取值为 ``revoke`` 或 ``rotate``。
    """

    user_id: int
    membership_version: int
    action: str

    @classmethod
    def from_request(cls, value: dict[str, object]) -> "MembershipAccessGuard | None":
        """从请求字典中提取成员访问守卫；未携带守卫字段时返回 ``None``。

        Args:
            value: 请求 payload 字典，可能含零个、一个或三个守卫字段。

        Returns:
            三个守卫字段齐全且合法时返回 ``MembershipAccessGuard``；
            完全不含守卫字段时返回 ``None``。

        Raises:
            ValueError: 守卫字段只出现部分（不完整）、user_id 或
                membership_version 非法、action 不在允许集合内。
        """
        present = {'membership_user_id', 'membership_version', 'membership_action'} & set(value)
        if not present:
            return None
        if present != {'membership_user_id', 'membership_version', 'membership_action'}:
            raise ValueError('membership revocation guard fields are incomplete')
        user, version = value['membership_user_id'], value['membership_version']
        if type(user) is not int or not 1 <= user < 2**63 or type(version) is not int or not 1 <= version < 2**63:
            raise ValueError('membership revocation guard identity is invalid')
        action = value['membership_action']
        if type(action) is not str or action not in {'revoke', 'rotate'}:
            raise ValueError('membership key action is invalid')
        return cls(user, version, action)
