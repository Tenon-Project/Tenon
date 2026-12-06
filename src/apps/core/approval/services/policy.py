"""审批策略解析。策略结果在创建审批单时固化，后续配置变化不影响在途请求。"""
from __future__ import annotations

from dataclasses import dataclass


VALID_APPROVAL_OPERATING_MODES = frozenset({"standard", "small_team", "solo_owner"})


@dataclass(frozen=True)
class ApprovalPolicy:
    required_reviewers: int
    self_approval_allowed: bool = False
    requires_step_up: bool = False
    auto_approve: bool = False

    def create_request_kwargs(self) -> dict[str, object]:
        return {
            "required_reviewers": self.required_reviewers,
            "self_approval_allowed": self.self_approval_allowed,
            "requires_step_up": self.requires_step_up,
            "auto_approve": self.auto_approve,
        }


def get_approval_operating_mode() -> str:
    """读取当前审批运行模式；支持测试补丁、配置服务与设置表兜底。"""
    from src.apps.setting.entity import Config as config_module

    mode: object = None
    if config_module.config is not config_module.Config:
        mode = config_module.config().approval.operating_mode
    else:
        try:
            from src.apps.setting.models import Settings as SettingsModel

            row = SettingsModel.objects.filter(key="approval.operating_mode").only("value").first()
            if row is not None and str(row.value or "").strip():
                mode = row.value
        except Exception:
            mode = None

        if mode is None:
            try:
                from django.apps import apps

                cfg = apps.get_app_config("setting").get_config()
                value = cfg.approval.operating_mode
                mode = value.unwrap() if hasattr(value, "unwrap") else value
            except Exception:
                mode = None

    normalized = str(mode or "standard").strip()
    if normalized not in VALID_APPROVAL_OPERATING_MODES:
        raise ValueError("未知审批运行模式")
    return normalized


class ApprovalPolicyResolver:
    """按系统审批运行模式解析所需审批人数、自确认、二次验证与自动通过策略。"""

    def resolve(self, *, requested_reviewers: int, allow_solo_owner: bool = True) -> ApprovalPolicy:
        if requested_reviewers < 1:
            raise ValueError("requested_reviewers 必须大于等于 1")
        mode = get_approval_operating_mode()
        if not allow_solo_owner or mode == "standard":
            return ApprovalPolicy(required_reviewers=requested_reviewers)
        if mode == "small_team":
            return ApprovalPolicy(required_reviewers=1)
        if mode == "solo_owner":
            return ApprovalPolicy(
                required_reviewers=1,
                self_approval_allowed=True,
                requires_step_up=requested_reviewers > 1,
                auto_approve=True,
            )
        raise ValueError("未知审批运行模式")
