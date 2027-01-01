"""软件仓库管理入口；列表永不返回凭证明文或密文。"""
from django.db import IntegrityError
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.response_serializers import api_success
from .models import RepoGroup
from .services.presets import PRESETS, import_preset


class PresetsView(APIView):
    """显式预设目录及原子导入入口。"""

    @api_permission("os_package_proxy.read")
    def get(self, request: Request) -> Response:
        """列出可导入预设，无需访问上游。"""
        return api_success(data=[{"slug": p.slug, "name": p.title, "format": p.format, "architecture": p.arch}
                                 for p in PRESETS])

    @api_permission("os_package_proxy.configure")
    def post(self, request: Request) -> Response:
        """仅接受目录中已有标识，绝不由客户端指定上游地址。"""
        if not isinstance(request.data, dict) or set(request.data) != {"preset"} or not isinstance(request.data["preset"], str):
            return Response({"code": "invalid_preset"}, status=400)
        try:
            group, created = import_preset(request.data["preset"])
        except ValueError:
            return Response({"code": "unknown_preset"}, status=400)
        except IntegrityError:
            return Response({"code": "repo_slug_conflict"}, status=409)
        return api_success(data={"group_id": group.group_id, "created": created, "enabled": group.enabled})


class GroupsView(APIView):
    """分页读取仓库组。"""

    @api_permission("os_package_proxy.read")
    def get(self, request: Request) -> Response:
        """按组标识稳定排序；避免读取未请求页。"""
        try:
            page = int(request.query_params.get("page","1"))
            size = int(request.query_params.get("pageSize","50"))
            if set(request.query_params) - {"page","pageSize"} or not 1 <= page <= 100000 or not 1 <= size <= 200:
                raise ValueError
        except ValueError:
            return Response({"code": "invalid_pagination"}, status=400)
        groups = RepoGroup.objects.order_by("group_id")
        rows = groups.values("id","group_id","name","os_family","enabled","policy_revision","is_frozen")
        start=(page-1)*size
        # A short nonempty page already tells us the exact total. This avoids
        # a second DB round trip per call without caching permissions or data.
        rows=list(rows[start:start+size+1])
        if len(rows)<=size and (not start or rows):total=start+len(rows)
        else:total=groups.count()
        return api_success(data={"total":total,"items":rows[:size]})
