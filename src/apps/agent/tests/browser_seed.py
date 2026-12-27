"""智能体（Agent）浏览器验收库的种子脚本入口。"""
from __future__ import annotations

import os
import django


def seed() -> None:
    """播种 Agent 独立验收库。

    仅允许在 DJANGO_SETTINGS_MODULE 指向验收配置时执行，否则抛
    RuntimeError。创建管理员、成员、无权限三类用户，并铺出归档会话、
    长历史、表单交互确认与提问等待等浏览器验收场景。
    """
    if os.environ.get("DJANGO_SETTINGS_MODULE") != "src.apps.agent.tests.browser_settings":
        raise RuntimeError("此脚本仅允许用于 Agent 独立验收库")
    django.setup()
    from src.apps.agent import repositories as repo
    from src.apps.agent.models import AgentMessage, AgentQuestion
    from src.apps.install.api.install_state import mark_system_installed
    from src.apps.permission_manager.services import PermissionSeedService
    from src.apps.user_manager.models import User
    from src.tests.security.fixtures import grant_user_codes, make_user_super_admin
    from src.util.passwordUtils import encrypt_password

    mark_system_installed()
    PermissionSeedService().sync_tables(apply_default_groups=True)
    for name in ("agent_member", "agent_admin", "agent_denied"):
        hashed, salt = encrypt_password("Agent-acceptance-2026!")
        user, _ = User.objects.get_or_create(userName=name, defaults={"password": hashed, "passwordSalt": salt, "isNewUser": False})
        if name == "agent_admin":
            make_user_super_admin(user)
        elif name == "agent_member":
            grant_user_codes(user, "useAgent", group_key="agent_acceptance", group_name="Agent 成员")
        if name == "agent_denied" or user.agent_sessions.exists():
            continue
        archived = repo.create_session(user, title="发布校验-归档")
        repo.append_message(archived.pk, role="assistant", content="历史发布结果：三个节点已完成校验。")
        for index in range(35):
            repo.create_session(user, title=f"日常记录 {index + 1}")
        history = repo.create_session(user, title="完整历史")
        AgentMessage.objects.bulk_create([AgentMessage(session=history, role="assistant" if index % 2 == 0 else "user", seq=index, content_redacted=f"历史记录 {index:03d}") for index in range(1, 232)])
        session = repo.create_session(user, title="交互确认")
        session.provider_key = "acceptance-unavailable"
        session.save(update_fields=["provider_key"])
        run = repo.create_run(session.pk)
        repo.complete_run(run.pk)
        spec = {"root": "form", "elements": {
            "form": {"type": "Form", "props": {}, "children": ["name", "environment", "save"], "on": {"submit": {"action": "respond", "params": {"message": "配置任务", "values": {"$event": ""}}}}},
            "name": {"type": "Input", "props": {"name": "name", "label": "任务名称", "required": True, "maxLength": 30}},
            "environment": {"type": "Select", "props": {"name": "environment", "label": "运行环境", "required": True, "options": [{"label": "容器", "value": "docker"}, {"label": "Python", "value": "python"}]}},
            "save": {"type": "Button", "props": {"label": "保存配置", "submit": True, "buttonStyle": "primary"}},
        }}
        repo.append_message(session.pk, role="assistant", content="请确认任务配置。", run_id=run.pk, tool_calls=[{"tool_name": "present_ui", "tool_call_id": "acceptance-form", "status": "completed", "result": {"ui_version": 1, "ui_spec": spec}}])
        question_run = repo.create_run(session.pk)
        repo.complete_run(question_run.pk)
        repo.append_message(session.pk, role="assistant", content="请补充执行窗口。", run_id=question_run.pk)
        AgentQuestion.objects.create(session=session, run=question_run, request_id="acceptance-question-" + str(user.pk), questions=[{"id": "window", "question": "执行窗口是什么？"}], status="deferred", deferred=True)
    print("Agent acceptance users and sessions ready")


if __name__ == "__main__":
    seed()
