"""二次验证信任窗的边界、回落与安全约束。

背景：此前**不存在任何信任机制**——每次进入 step-up 路径都要重输验证码。
本文件验证窗口的语义边界，重点是"哪些路径**不**能被窗口豁免"——那些
恰恰是最需要每次都验的操作（登录、解绑 2FA）。
"""
from __future__ import annotations

import time

import pytest
from django.core.cache import cache
from django.test import override_settings

from src.apps.core.two_factor import trust


@pytest.fixture(autouse=True)
def _locmem_cache():
    """用本地内存缓存，避免测试依赖 Redis。"""
    with override_settings(CACHES={
        "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"},
    }):
        cache.clear()
        yield
        cache.clear()


@pytest.mark.django_db
def test_grant_and_read_window() -> None:
    """窗口写入后处于信任状态，并返回剩余时间。"""
    assert trust.trust_active(7) is False

    trust.grant_trust(7, seconds=600)

    assert trust.trust_active(7) is True
    assert 590 <= trust.trust_remaining(7) <= 600


def test_window_is_per_user() -> None:
    """窗口按用户记账，互不影响。"""
    trust.grant_trust(11, seconds=600)

    assert trust.trust_active(11) is True
    assert trust.trust_active(12) is False


def test_expired_window_is_not_trusted() -> None:
    """已过期的窗口读回 False（fail-closed）。"""
    trust.grant_trust(13, seconds=600)
    # 直接把过期时间改到过去，模拟自然过期。
    cache.set(f"{trust._cache_key(13)}", time.time() - 1, timeout=600)

    assert trust.trust_active(13) is False
    assert trust.trust_remaining(13) == 0


def test_garbage_value_is_not_trusted() -> None:
    """缓存里是垃圾数据时按无信任处理，而不是崩掉。"""
    cache.set(trust._cache_key(14), "not-a-timestamp", timeout=600)

    assert trust.trust_active(14) is False


def test_zero_seconds_does_not_grant() -> None:
    """`seconds=0` 表示"仅本次"：不写窗口。"""
    assert trust.grant_trust(15, seconds=0) == 0
    assert trust.trust_active(15) is False


def test_revoke_clears_window() -> None:
    """撤销后立即失去信任（解绑 2FA、改密时调用）。"""
    trust.grant_trust(16, seconds=600)
    assert trust.trust_active(16) is True

    trust.revoke_trust(16)

    assert trust.trust_active(16) is False


@pytest.mark.django_db
def test_resolve_converges_to_allowed_tiers(monkeypatch) -> None:
    """用户请求的时长收敛到允许档位，不接受任意秒数。"""
    monkeypatch.setattr(trust, "max_trust_seconds", lambda: 4 * 3600)

    # 未指定 → 默认 1 小时。
    assert trust.resolve_grant_seconds(None) == 3600
    # 恰好等于某档 → 原样保留。
    assert trust.resolve_grant_seconds(600) == 600
    # 介于两档之间 → 向下收敛（宁可短不可长）。
    assert trust.resolve_grant_seconds(1800) == 600
    # 超过上限 → 封顶到上限。
    assert trust.resolve_grant_seconds(999999) == 4 * 3600
    # 比最小档还小 → 取最小档。
    assert trust.resolve_grant_seconds(60) == 600
    # 显式 0 → 不授予。
    assert trust.resolve_grant_seconds(0) == 0


def test_max_hours_zero_disables_window(monkeypatch) -> None:
    """安全设置上限为 0 时，任何请求都不授予窗口（全部退化为仅本次）。"""
    monkeypatch.setattr(trust, "max_trust_seconds", lambda: 0)

    assert trust.resolve_grant_seconds(3600) == 0
    assert trust.resolve_grant_seconds(None) == 0


def test_setting_unavailable_falls_back_to_default_not_zero(monkeypatch) -> None:
    """设置读取失败回落到默认上限，而不是"禁用"。

    把配置异常解释成禁用会让功能静默消失：用户会先看到行为反复
    （有时候能免验有时候不能），再去找原因。
    """
    import django.apps as django_apps

    class _Boom:
        """模拟 apps 注册表抛错的应用配置容器。"""

        def get_app_config(self, _name):
            """总是抛出 RuntimeError，模拟 setting app 未就绪。"""
            raise RuntimeError("setting app 未就绪")

    monkeypatch.setattr(django_apps, "apps", _Boom())

    assert trust.max_trust_seconds() == trust.MAX_TRUST_HOURS_DEFAULT * 3600


@pytest.fixture
def _live_config():
    """用真实的配置服务，让设置改动真的被读到。

    为什么必须走 `ConfigService` 单例：`AppConfig.get_config()` 在
    `_service` 为空时回落到**默认值代理**（`SKIP_READY_DB_ACCESS=1` 的
    测试进程正是这种情况），此时无论 DB 里写什么都会读到默认值——用它
    测"设置是否生效"会得到假绿（实测踩过）。
    """
    from src.apps.setting.util.ConfigService import ConfigService

    service = ConfigService()
    yield service
    service._config = None


@pytest.mark.django_db
def test_setting_actually_governs_max_window(_live_config, monkeypatch) -> None:
    """管理员设置的上限**真的生效**（0 / 1 / 24 小时三档都要跟随）。

    审查发现的缺陷：`max_trust_seconds` 曾调 `ConfigItem.unwrap()`，而
    `get_config()` 返回的已是裸值 → AttributeError 被 except 吞掉 → 恒定
    回落默认 4 小时。因为设置默认值恰好也是 4，表面完全看不出问题：管理员
    把上限设成 0（禁用信任窗）**不生效**，用户仍能享受 1 小时免验证。
    """
    from src.apps.setting.models import Settings

    def _reload() -> None:
        """模拟应用在设置提交后重建配置（真实路径见 setting api）。"""
        _live_config._config = None

    for hours in (0, 1, 24, 4):
        Settings.objects.update_or_create(
            key="security.otp_trust_max_hours", defaults={"value": str(hours)},
        )
        _reload()
        assert trust.max_trust_seconds() == hours * 3600, (
            f"设置 {hours} 小时未生效——信任窗上限必须跟随管理员配置"
        )


@pytest.mark.django_db
def test_zero_setting_disables_window_end_to_end(_live_config) -> None:
    """上限设为 0 时，任何请求都拿不到窗口（安全配置必须真能禁用）。"""
    from src.apps.setting.models import Settings

    Settings.objects.update_or_create(
        key="security.otp_trust_max_hours", defaults={"value": "0"},
    )
    _live_config._config = None

    assert trust.max_trust_seconds() == 0
    assert trust.resolve_grant_seconds(3600) == 0
    assert trust.resolve_grant_seconds(None) == 0


@pytest.mark.django_db
def test_setting_is_capped_by_admin_limit(_live_config) -> None:
    """请求值超过上限时按上限封顶。"""
    from src.apps.setting.models import Settings

    Settings.objects.update_or_create(
        key="security.otp_trust_max_hours", defaults={"value": "1"},
    )
    _live_config._config = None

    # 请求 4 小时，上限 1 小时 → 收敛为 1 小时。
    assert trust.resolve_grant_seconds(4 * 3600) == 3600


def test_trust_granting_purposes_cover_planned_scenarios() -> None:
    """计划中的三个 step-up 场景都能登记窗口。

    审查发现：`verify_two_factor` 曾在 `purpose == "operation"` 时才登记，
    于是核心审批（`approval_emergency`）与修改安全设置（虽然传的是
    `operation` 但不带 `trust_seconds`）都**拿不到**窗口——它们只能"蹭"
    Agent 审批先登记的窗口。用户若没先做 Agent 审批，就永远无法免重复验证。

    本测试把允许授予窗口的用途固定下来：新增/删除用途必须显式改这里，
    避免以后又把某个场景漏掉。
    """
    from src.apps.auth.services.two_factor import TRUST_GRANTING_PURPOSES

    # 三场景中走 verify_two_factor 的两个：
    # - Agent 审批 step-up → operation
    # - 核心审批（会签）紧急确认 → approval_emergency
    assert "operation" in TRUST_GRANTING_PURPOSES
    assert "approval_emergency" in TRUST_GRANTING_PURPOSES


def test_sensitive_purposes_never_grant_trust() -> None:
    """解绑 2FA、生成恢复码等敏感用途**不得**授予窗口。

    它们是账户安全的关键操作，共享窗口等于给它们开豁免——而这些操作
    恰恰是"每次都要实核"的典型。
    """
    from src.apps.auth.services.two_factor import TRUST_GRANTING_PURPOSES

    for purpose in ("unbind", "recovery_code_generation", "login", "bind"):
        assert purpose not in TRUST_GRANTING_PURPOSES, (
            f"{purpose} 不应授予信任窗"
        )
