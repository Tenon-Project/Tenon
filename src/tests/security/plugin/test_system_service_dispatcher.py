from dataclasses import dataclass

import pytest

from src.apps.core.plugin_services.contracts import (
    PluginInvocationIdentity,
    SystemOperationGrant,
    SystemOperationSpec,
    SystemServiceSpec,
)
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.plugin_sdk.errors import PluginPermissionError, PluginValidationError


@dataclass(frozen=True)
class Request:
    user_ids: tuple[int, ...]


@dataclass(frozen=True)
class Response:
    users: tuple[int, ...] = ()


def _identity() -> PluginInvocationIdentity:
    return PluginInvocationIdentity(
        caller_plugin_id="sample-plugin",
        final_user_id=7,
        project_ids=("project-a",),
        invocation_id="inv-1",
        source="http",
    )


def test_user_display_names_require_grant_and_exclude_private_fields(db):
    from src.apps.user_manager.models import User
    from src.apps.user_manager.plugin_services import USERS_PLUGIN_SERVICE
    from src.plugin_sdk.system.users import UserDisplayName, UserDisplayNamesRequest

    actor = User.objects.create(userName="display-reader", password="x", passwordSalt="display-reader")
    author = User.objects.create(
        userName="display-author", realName="Project author", email="author@example.com",
        password="x", passwordSalt="display-author",
    )
    inactive = User.objects.create(
        userName="display-inactive", disable=True, password="x", passwordSalt="display-inactive",
    )
    identity = PluginInvocationIdentity("sample-plugin", actor.id, ("project-a",), "display", "http")
    audits = []
    dispatcher = SystemServiceDispatcher(SystemServiceRegistry((USERS_PLUGIN_SERVICE,)), audit_sink=audits.append)
    request = UserDisplayNamesRequest((author.id, inactive.id))
    with pytest.raises(PluginPermissionError):
        dispatcher.dispatch(identity, (), "users", "display_names.read", request)
    grant = SystemOperationGrant("users", "display_names.read", "show project authors")
    result = dispatcher.dispatch(identity, (grant,), "users", "display_names.read", request)
    assert result.users == (UserDisplayName(author.id, "Project author"),)
    assert not hasattr(result.users[0], "email")
    assert [audit.operation for audit in audits] == ["display_names.read"]


def _dispatcher(handler):
    operation = SystemOperationSpec(
        name="summaries.read",
        request_type=Request,
        response_type=Response,
        handler=handler,
        effect="read",
    )
    return SystemServiceDispatcher(SystemServiceRegistry((SystemServiceSpec("users", (operation,)),)))


def _delegated_dispatcher(handler):
    operation = SystemOperationSpec(
        name="execute",
        request_type=Request,
        response_type=Response,
        handler=handler,
        effect="write",
        audit="write",
        requires_delegation=True,
    )
    return SystemServiceDispatcher(SystemServiceRegistry((SystemServiceSpec("repair", (operation,)),)))


def test_dispatcher_uses_trusted_identity_not_request_fields():
    seen = []
    dispatcher = _dispatcher(
        lambda current_identity, current_request: (
            seen.append((current_identity, current_request)) or Response()
        )
    )
    request = Request(user_ids=(2,))
    identity = _identity()
    grant = SystemOperationGrant("users", "summaries.read", "render owner")

    dispatcher.dispatch(identity, (grant,), "users", "summaries.read", request)

    assert seen[0][0] == identity
    assert seen[0][1] == request


def test_dispatcher_rejects_undeclared_service_operation():
    dispatcher = _dispatcher(lambda identity, request: Response())

    with pytest.raises(PluginPermissionError, match="未获授权"):
        dispatcher.dispatch(_identity(), (), "users", "summaries.read", Request(user_ids=(2,)))


def test_dispatcher_rejects_untyped_request_before_handler():
    called = []
    dispatcher = _dispatcher(lambda identity, request: called.append(request) or Response())
    grant = SystemOperationGrant("users", "summaries.read", "render owner")

    with pytest.raises(PluginValidationError):
        dispatcher.dispatch(_identity(), (grant,), "users", "summaries.read", object())

    assert called == []


def test_dispatcher_rejects_missing_delegation_before_sensitive_handler():
    called = []
    dispatcher = _delegated_dispatcher(lambda identity, request: called.append(request) or Response())
    grant = SystemOperationGrant("repair", "execute", "execute approved repair")

    with pytest.raises(PluginPermissionError, match="审批委托"):
        dispatcher.dispatch(_identity(), (grant,), "repair", "execute", Request(user_ids=(2,)))

    assert called == []


def test_dispatcher_allows_host_bound_delegation_to_reach_sensitive_handler():
    called = []
    dispatcher = _delegated_dispatcher(lambda identity, request: called.append(identity) or Response())
    grant = SystemOperationGrant("repair", "execute", "execute approved repair")
    identity = _identity()
    identity.delegation_id = "approval-1"

    dispatcher.dispatch(identity, (grant,), "repair", "execute", Request(user_ids=(2,)))

    assert called == [identity]
