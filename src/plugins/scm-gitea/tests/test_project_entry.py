"""scm-gitea 插件项目 Web 入口测试：调用方隔离、路径构造与绑定校验。"""

from __future__ import annotations

import pytest


PROJECT_ID = "123e4567-e89b-12d3-a456-426614174000"
REPOSITORY_ID = "11111111-1111-4111-8111-111111111111"


def binding(**changes):
    """构造默认的仓库绑定记录，可用 changes 覆盖字段。"""
    return {
        "owner_plugin_id": "training-workspace", "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID, "state": "active",
        "organization_name": "sm-p-123", "repository_name": "classifier",
        **changes,
    }


class Store:
    """测试替身：返回预置的仓库绑定列表。"""

    def __init__(self, rows):
        """初始化绑定行与调用记录。"""
        self.rows = list(rows)
        self.calls = []

    def list_repository_bindings(self, *, owner_plugin_id, project_id):
        """记录查询条件并返回绑定行列表。"""
        self.calls.append((owner_plugin_id, project_id))
        return list(self.rows)


def test_project_web_entry_is_caller_scoped_and_uses_configured_project_path():
    """验证 Web 入口按调用方隔离并使用配置的项目路径。"""
    from backend.services.project_entry import ProjectWebEntryService

    store = Store([binding()])
    result = ProjectWebEntryService(
        caller_plugin_id="training-workspace",
        store=store,
        public_url="http://localhost",
        public_base_path="/plugins/training",
    ).resolve({"project_id": PROJECT_ID})

    assert result == {
        "url": f"http://localhost/plugins/training/{PROJECT_ID}/gitea/sm-p-123/classifier",
    }
    assert store.calls == [("training-workspace", PROJECT_ID)]


def test_project_web_entry_rejects_unknown_fields_and_missing_binding():
    """验证未知字段与缺失绑定被拒绝。"""
    from backend.services.project_entry import ProjectWebEntryService

    service = ProjectWebEntryService(
        caller_plugin_id="training-workspace",
        store=Store([]),
        public_url="http://localhost",
        public_base_path="/plugins/training",
    )
    with pytest.raises(ValueError, match="fields"):
        service.resolve({"project_id": PROJECT_ID, "next": "/admin"})
    with pytest.raises(LookupError, match="binding"):
        service.resolve({"project_id": PROJECT_ID})


@pytest.mark.parametrize("caller", ["", "system", "scm-gitea", "INVALID"])
def test_project_web_entry_rejects_untrusted_callers(caller):
    """验证不可信调用方被拒绝。"""
    from backend.services.project_entry import ProjectWebEntryService

    with pytest.raises(PermissionError, match="trusted caller"):
        ProjectWebEntryService(
            caller_plugin_id=caller,
            store=Store([]),
            public_url="http://localhost",
            public_base_path="/plugins/training",
        )


def test_project_web_entry_supports_administrator_selected_subdomain():
    """验证 Web 入口支持管理员选择的子域名模式。"""
    from backend.services.project_entry import ProjectWebEntryService

    result = ProjectWebEntryService(
        caller_plugin_id="training-workspace",
        store=Store([binding()]),
        public_url="https://gitea.localhost",
        public_url_style="subdomain",
        public_base_path="/plugins/training",
    ).resolve({"project_id": PROJECT_ID})

    assert result == {"url": "https://gitea.localhost/sm-p-123/classifier"}


def service(rows):
    """构造带指定绑定行的 Web 入口服务实例。"""
    from backend.services.project_entry import ProjectWebEntryService
    return ProjectWebEntryService(
        caller_plugin_id="training-workspace", store=Store(rows),
        public_url="http://localhost", public_base_path="/gitea",
    )


def test_project_entry_opens_project_organization_or_selected_repository():
    """验证入口可打开项目组织或选定的仓库。"""
    rows = [binding(), binding(code_repository_id=PROJECT_ID, repository_name="second")]
    assert service(rows).resolve({"project_id": PROJECT_ID}) == {
        "url": f"http://localhost/gitea/{PROJECT_ID}/gitea/sm-p-123",
    }
    assert service(rows).resolve({"project_id": PROJECT_ID, "code_repository_id": PROJECT_ID}) == {
        "url": f"http://localhost/gitea/{PROJECT_ID}/gitea/sm-p-123/second",
    }


@pytest.mark.parametrize("change", [
    {"project_id": REPOSITORY_ID}, {"owner_plugin_id": "other-plugin"},
])
def test_project_entry_rejects_repository_scope_mismatch(change):
    """验证仓库作用域不匹配时被拒绝。"""
    with pytest.raises(PermissionError, match="scope"):
        service([binding(**change)]).resolve({"project_id": PROJECT_ID})


@pytest.mark.parametrize("repository_id", [None, 12, True, "", "not-a-uuid", REPOSITORY_ID.replace("-", "")])
def test_project_entry_rejects_noncanonical_selected_repository(repository_id):
    """验证非规范选定的仓库 ID 被拒绝。"""
    with pytest.raises(ValueError, match="UUID"):
        service([binding()]).resolve({"project_id": PROJECT_ID, "code_repository_id": repository_id})


def test_project_entry_does_not_select_archived_or_unbound_repositories():
    """验证不选择已归档或未绑定的仓库。"""
    with pytest.raises(LookupError):
        service([binding(state="archived")]).resolve({"project_id": PROJECT_ID})
    with pytest.raises(LookupError):
        service([binding()]).resolve({"project_id": PROJECT_ID, "code_repository_id": PROJECT_ID})


@pytest.mark.parametrize("name", [".", "..", "../admin", "a/b", "a?next=other", "a#fragment", "a%2fb", "a\\b"])
def test_project_entry_rejects_unsafe_repository_path(name):
    """验证不安全的仓库路径名被拒绝。"""
    with pytest.raises(ValueError):
        service([binding(repository_name=name)]).resolve({"project_id": PROJECT_ID})


def test_project_entry_rejects_duplicate_binding_identities():
    """验证重复的绑定身份被拒绝。"""
    with pytest.raises(ValueError, match="duplicate"):
        service([binding(), binding()]).resolve({"project_id": PROJECT_ID})


def test_project_entry_rejects_mixed_project_organizations():
    """验证混合的项目组织被拒绝。"""
    with pytest.raises(ValueError, match="organizations"):
        service([binding(), binding(code_repository_id=PROJECT_ID, organization_name="other")]).resolve({"project_id": PROJECT_ID})
