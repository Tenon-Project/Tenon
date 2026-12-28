"""api_permission 装饰器对类视图实例 + DRF Request 的兼容性测试。"""

from django.http import HttpResponse
from django.test import RequestFactory
from rest_framework.request import Request

from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.permission_manager.util.api_permission import api_permission


def test_api_permission_accepts_drf_request_after_class_view_instance():
    """经类视图实例绑定的 api_permission 仍能校验 DRF Request 并放行。"""

    @api_permission("scheduler.view")
    def protected_view(_view, _request):
        """受保护视图：权限通过时返回 200。"""
        return HttpResponse("ok")

    django_request = RequestFactory().get("/api/scheduler/overview/")
    django_request.principal = AuthPrincipal.from_user(
        user_id=1,
        username="scheduler-admin",
        permissions=("scheduler.view",),
    )

    response = protected_view(object(), Request(django_request))

    assert response.status_code == 200
