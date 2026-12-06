from django.http import HttpResponse
from django.test import RequestFactory
from rest_framework.request import Request

from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.permission_manager.util.api_permission import api_permission


def test_api_permission_accepts_drf_request_after_class_view_instance():
    @api_permission("scheduler.view")
    def protected_view(_view, _request):
        return HttpResponse("ok")

    django_request = RequestFactory().get("/api/scheduler/overview/")
    django_request.principal = AuthPrincipal.from_user(
        user_id=1,
        username="scheduler-admin",
        permissions=("scheduler.view",),
    )

    response = protected_view(object(), Request(django_request))

    assert response.status_code == 200
