import pytest

from src.apps.agent.models import AgentSession, AgentSubagent
from src.apps.agent.tools.base import ToolContext
from src.apps.agent.tools.subagent import _tool_interrupt, _tool_list, _tool_wait
from src.apps.user_manager.models import User


@pytest.mark.django_db
@pytest.mark.parametrize("other_user", [False, True])
def test_subagent_access_requires_owner_and_parent_session(other_user):
    owner = User.objects.create(userName="scope-owner", password="x", passwordSalt="salt1")
    caller = User.objects.create(userName="scope-other", password="x", passwordSalt="salt2") if other_user else owner
    parent = AgentSession.objects.create(user=owner)
    target = AgentSubagent.objects.create(parent_session=parent, task="检查训练状态")
    context = ToolContext(user=caller, user_id=caller.pk,
                          session_id=parent.pk if other_user else AgentSession.objects.create(user=owner).pk)
    assert _tool_list({}, context)["total"] == 0
    for operation in (_tool_wait, _tool_interrupt):
        with pytest.raises(PermissionError):
            operation({"subagent_id": target.pk}, context)
