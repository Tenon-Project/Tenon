"""按真实最终用户与审批资源绑定调用宿主审批能力。"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from ._base import FixedSystemClient


APPROVAL_OWNER_CONTEXT_KEY = '_sdk_approval_owner'
APPROVAL_REVIEW_STATUSES = frozenset({'pending', 'approved', 'rejected', 'expired', 'cancelled'})


@dataclass(frozen=True, slots=True)
class ApprovalReviewScope:
    """插件业务对象与宿主审批请求的完整绑定。"""

    approval_id: str
    operation: str
    resource_id: str
    project_id: str
    requester_user_id: int

    def __post_init__(self) -> None:
        """拒绝非规范标识、控制字符和无效原请求者。"""
        for value in (self.approval_id, self.project_id):
            if type(value) is not str or str(UUID(value)) != value:
                raise ValueError('approval identity is invalid')
        for value, maximum in ((self.operation, 64), (self.resource_id, 255)):
            if type(value) is not str or not 1 <= len(value) <= maximum or any(ord(character) < 32 for character in value):
                raise ValueError('approval resource scope is invalid')
        if type(self.requester_user_id) is not int or not 1 <= self.requester_user_id < 2**63:
            raise ValueError('approval requester is invalid')


@dataclass(frozen=True, slots=True)
class ApprovalReviewRequest:
    """仅提交决定，不允许插件指定或替换审批人身份。"""

    scope: ApprovalReviewScope
    approved: bool
    note: str = ''

    def __post_init__(self) -> None:
        """校验决定类型与有界备注。"""
        if type(self.scope) is not ApprovalReviewScope or type(self.approved) is not bool:
            raise TypeError('approval decision is invalid')
        if type(self.note) is not str or len(self.note) > 2000:
            raise ValueError('approval note is invalid')


@dataclass(frozen=True, slots=True)
class ApprovalReviewDecision:
    """宿主确认的真实审批状态与处理人。"""

    approval_id: str
    status: str
    resolved_by_user_id: int
    resolution_note: str

    def __post_init__(self) -> None:
        """校验审批回执，拒绝宽松布尔或未知状态。"""
        if type(self.approval_id) is not str or str(UUID(self.approval_id)) != self.approval_id:
            raise ValueError('approval receipt identity is invalid')
        if type(self.status) is not str or self.status not in APPROVAL_REVIEW_STATUSES:
            raise ValueError('approval receipt status is invalid')
        if type(self.resolved_by_user_id) is not int or not 0 <= self.resolved_by_user_id < 2**63 or type(self.resolution_note) is not str:
            raise ValueError('approval receipt actor is invalid')


class ApprovalReviewClient(FixedSystemClient):
    """通过已声明的宿主系统服务读取或提交审批决定。"""

    def get_decision(self, scope: ApprovalReviewScope) -> ApprovalReviewDecision:
        """读取绑定业务资源的宿主决定。"""
        result = self._dispatch('approval_review', 'decision.read', scope)
        if type(result) is not ApprovalReviewDecision:
            raise TypeError('approval decision receipt is invalid')
        return result

    def decide(self, request: ApprovalReviewRequest) -> ApprovalReviewDecision:
        """让宿主以真实最终用户执行审批，不接收审批人覆盖参数。"""
        result = self._dispatch('approval_review', 'decision.submit', request)
        if type(result) is not ApprovalReviewDecision:
            raise TypeError('approval decision receipt is invalid')
        return result
