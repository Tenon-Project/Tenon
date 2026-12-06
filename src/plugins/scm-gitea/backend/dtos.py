from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True, slots=True)
class MembershipCredentialRevocation:
    oauth_grants: int
    pat_grants: int


@dataclass(frozen=True, slots=True)
class MembershipCredentialIdentity:
    project_id: str
    user_id: int
    membership_version: int
    desired_role: str

    @classmethod
    def parse(cls, value: dict[str, object]) -> "MembershipCredentialIdentity":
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
    user_id: int
    membership_version: int
    action: str

    @classmethod
    def from_request(cls, value: dict[str, object]) -> "MembershipAccessGuard | None":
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
