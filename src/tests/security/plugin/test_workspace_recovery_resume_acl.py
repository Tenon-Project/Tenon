"""工作区恢复续连 ACL 测试：跨属主或过期私有会话不得被派发。"""

from __future__ import annotations

from uuid import uuid4

import pytest

from src.tests.plugin_modules import load_plugin_module


@pytest.mark.unit
def test_recovery_resume_cannot_dispatch_cross_owner_or_stale_private_session(monkeypatch):
    """恢复续连在底层返回过期/被替换数据时仍复验私有身份事实。"""
    module = load_plugin_module("training-workspace", "services/access", exec_package_init=True)
    project_id, workspace_id = str(uuid4()), str(uuid4())
    actor = module.ActorContext(user_id=10, username="fixture-admin", is_superuser=True)
    service = module.WorkspaceAccessService(
        None, lifecycle=None, resolve_project_role=lambda *_: "admin",
        list_runtime_pools=lambda *_: [], require_code_access=lambda *_: 1,
    )
    baseline = {"id": workspace_id, "project_id": project_id, "owner_user_id": actor.user_id,
                "state": "stopped", "version": 4}
    dispatched = []
    monkeypatch.setattr(service, "_request", lambda *args, **kwargs: dispatched.append((args, kwargs)))
    monkeypatch.setattr(service, "ensure_private_editor",
                        lambda *_args, **_kwargs: pytest.fail("guarded resume must not create a session"))

    # Even if the lower-level selector returns stale/replaced data, the service
    # validates all private identity facts again before any storage or start action.
    for replacement in (None, {**baseline, "owner_user_id": 11},
                        {**baseline, "project_id": str(uuid4())}, {**baseline, "id": str(uuid4())},
                        {**baseline, "version": 5}, {**baseline, "state": "running"}):
        monkeypatch.setattr(service, "_private_editor_workspace",
                            lambda *_args, **_kwargs: (project_id, replacement))
        with pytest.raises(module.WorkspaceConflictError):
            service.resume_recovered_private_editor(actor, project_id=project_id,
                                                    workspace_id=workspace_id, expected_version=4)
    assert dispatched == []
