from __future__ import annotations

import pytest


def test_stable_user_name_is_immutable_numeric_and_gitea_safe():
    from backend.serializers import stable_user_name

    assert stable_user_name(1) == "sm-u-1"
    assert stable_user_name("9007199254740991") == "sm-u-9007199254740991"


@pytest.mark.parametrize("value", [0, -1, True, "", "1.0", "abc", "1/2", "1 2"])
def test_stable_user_name_rejects_non_positive_integer_ids(value):
    from backend.serializers import stable_user_name

    with pytest.raises(ValueError, match="user_id"):
        stable_user_name(value)


def test_stable_user_name_enforces_gitea_40_character_limit():
    from backend.serializers import stable_user_name

    with pytest.raises(ValueError, match="40"):
        stable_user_name("9" * 36)


def test_stable_user_email_uses_non_deliverable_address_when_panel_email_is_empty():
    from backend.serializers import stable_user_email

    assert stable_user_email(42, None) == "sm-u-42@users.invalid"
    assert stable_user_email(42, "user@example.test") == "user@example.test"
    with pytest.raises(ValueError, match="email"):
        stable_user_email(42, "invalid address")


def test_stable_project_organization_accepts_uuid_and_rejects_path_data():
    from backend.serializers import stable_project_organization

    assert (
        stable_project_organization("123e4567-e89b-12d3-a456-426614174000")
        == "sm-p-123e4567e89b12d3a456426614174000"
    )
    with pytest.raises(ValueError, match="project_id"):
        stable_project_organization("../../admin")


@pytest.mark.parametrize("slug", ["repo", "repo-name", "repo.name", "r_1"])
def test_repository_slug_accepts_only_single_gitea_path_segment(slug):
    from backend.serializers import repository_slug

    assert repository_slug(slug) == slug


@pytest.mark.parametrize("slug", ["", ".", "..", "a/b", "a\\b", " repo", "repo ", "x" * 101])
def test_repository_slug_rejects_empty_traversal_and_oversized_values(slug):
    from backend.serializers import repository_slug

    with pytest.raises(ValueError, match="repository"):
        repository_slug(slug)
