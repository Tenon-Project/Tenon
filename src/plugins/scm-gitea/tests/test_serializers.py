"""scm-gitea 插件序列化稳定标识测试：用户名、邮箱、组织与仓库 slug 校验。"""

from __future__ import annotations

import pytest


def test_stable_user_name_is_immutable_numeric_and_gitea_safe():
    """验证稳定用户名不可变、纯数字且符合 Gitea 命名规则。"""
    from backend.serializers import stable_user_name

    assert stable_user_name(1) == "sm-u-1"
    assert stable_user_name("9007199254740991") == "sm-u-9007199254740991"


@pytest.mark.parametrize("value", [0, -1, True, "", "1.0", "abc", "1/2", "1 2"])
def test_stable_user_name_rejects_non_positive_integer_ids(value):
    """验证稳定用户名拒绝非正整数 ID。"""
    from backend.serializers import stable_user_name

    with pytest.raises(ValueError, match="user_id"):
        stable_user_name(value)


def test_stable_user_name_enforces_gitea_40_character_limit():
    """验证稳定用户名强制 Gitea 40 字符长度上限。"""
    from backend.serializers import stable_user_name

    with pytest.raises(ValueError, match="40"):
        stable_user_name("9" * 36)


def test_stable_user_email_uses_non_deliverable_address_when_panel_email_is_empty():
    """验证面板邮箱为空时稳定邮箱使用不可投递地址。"""
    from backend.serializers import stable_user_email

    assert stable_user_email(42, None) == "sm-u-42@users.invalid"
    assert stable_user_email(42, "user@example.test") == "user@example.test"
    with pytest.raises(ValueError, match="email"):
        stable_user_email(42, "invalid address")


def test_stable_project_organization_accepts_uuid_and_rejects_path_data():
    """验证稳定项目组织接受 UUID 并拒绝路径数据。"""
    from backend.serializers import stable_project_organization

    assert (
        stable_project_organization("123e4567-e89b-12d3-a456-426614174000")
        == "sm-p-123e4567e89b12d3a456426614174000"
    )
    with pytest.raises(ValueError, match="project_id"):
        stable_project_organization("../../admin")


@pytest.mark.parametrize("slug", ["repo", "repo-name", "repo.name", "r_1"])
def test_repository_slug_accepts_only_single_gitea_path_segment(slug):
    """验证仓库 slug 只接受单个 Gitea 路径段。"""
    from backend.serializers import repository_slug

    assert repository_slug(slug) == slug


@pytest.mark.parametrize("slug", ["", ".", "..", "a/b", "a\\b", " repo", "repo ", "x" * 101])
def test_repository_slug_rejects_empty_traversal_and_oversized_values(slug):
    """验证仓库 slug 拒绝空值、路径穿越与超长值。"""
    from backend.serializers import repository_slug

    with pytest.raises(ValueError, match="repository"):
        repository_slug(slug)
