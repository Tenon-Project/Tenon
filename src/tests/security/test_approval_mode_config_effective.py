"""危险命令审批模式的配置生效回归测试。

背景（2026-11-17 Docker 真实验收挖出）：``apps/core/approval/hooks.py`` 的
``_get_config()`` 直接调用 ``apps.setting.entity.Config.config()``（即
``Config()`` 裸构造），而 ``Config()`` 只填充代码里的默认值、**不读取数据库**；
真正从 ``Settings`` 表加载的是 ``Settings.load_config(Config())``。

后果：管理员在「设置 → 终端审计」把 ``danger_command_mode`` 改成 ``block``
（数据库行确实写了 `terminal_audit.danger_command_mode = block`），审批判定
仍读到默认值 ``off`` → 危险命令被直接放行，审批门控形同不存在。

本测试固定「配置必须从数据库生效」这一契约。
"""
from __future__ import annotations

import pytest

from src.apps.core.approval.models import DangerLevel
from src.apps.setting.entity.Config import Config
from src.apps.setting.models import Settings


def _write_mode(mode: str) -> None:
    """把 danger_command_mode 持久化到 Settings 表（等价管理界面保存）。"""
    Settings.objects.update_or_create(
        key="terminal_audit.danger_command_mode",
        defaults={"value": mode, "use_verify": False},
    )


@pytest.mark.django_db
@pytest.mark.security
def test_danger_command_mode_from_database_is_effective():
    """DB 中的 danger_command_mode=block 必须被审批判定读到。"""

    from src.apps.core.approval.hooks import check_approval_required

    _write_mode("block")

    result = check_approval_required(
        {"shell": "sudo whoami", "requester_id": 1, "subject_id": "probe"}
    )

    assert result.get("requires_approval") is True or result.get("approved") is False, (
        "DB 中 danger_command_mode=block 时危险命令必须进入审批，实际: "
        f"{result!r}（说明 _get_config() 未从 Settings 加载）"
    )


@pytest.mark.django_db
@pytest.mark.security
def test_danger_command_mode_off_still_allows_commands():
    """mode=off 时危险命令不拦截（保持既有放行语义）。"""

    from src.apps.core.approval.hooks import check_approval_required

    _write_mode("off")

    result = check_approval_required(
        {"shell": "sudo whoami", "requester_id": 1, "subject_id": "probe"}
    )

    assert result.get("requires_approval") is not True
    assert result.get("approved") is True


@pytest.mark.django_db
def test_safe_command_never_requires_approval():
    """无害命令在任何模式下都不进审批。"""

    from src.apps.core.approval.hooks import check_approval_required

    _write_mode("block")

    result = check_approval_required(
        {"shell": "echo hello", "requester_id": 1, "subject_id": "probe"}
    )

    assert result.get("requires_approval") is not True


@pytest.mark.django_db
def test_config_loader_reads_persisted_value():
    """Settings.load_config 必须把 DB 值载入 Config 实体（加载口径基准）。"""

    _write_mode("block")

    loaded = Settings.load_config(Config())

    assert loaded.terminal_audit.danger_command_mode.value == "block"


@pytest.mark.django_db
def test_config_bare_construct_does_not_read_database():
    """回归防护：裸 Config() 不含 DB 值——提醒调用方必须走 load_config。"""

    _write_mode("block")

    bare = Config()

    assert bare.terminal_audit.danger_command_mode.value != "block", (
        "若裸 Config() 开始读取数据库，本测试与其调用方假设需同步调整"
    )


@pytest.mark.django_db
def test_rule_assessor_detects_sudo_as_medium():
    """规则层基线：sudo 属 MEDIUM，block 模式下应拦截。"""

    from src.apps.core.approval.services.rule_assessor import RuleAssessor

    level, pattern, categories = RuleAssessor().assess("sudo whoami")

    assert level >= DangerLevel.MEDIUM
    assert pattern
    assert categories
