"""验证内部 LFS JSON 归一化经真实 DRF 分发后仍保留原始请求体。"""

from django.http import JsonResponse
from rest_framework.test import APIRequestFactory

from src.apps.plugin import views


def test_lfs_metadata_raw_body_survives_drf_plugin_route_parser(monkeypatch):
    """验证 LFS 元数据路由透传原始请求体与内容类型头，不做末键覆盖式解析。"""
    raw = b'{"operation":"download","objects":[],"operation":"upload"}'
    captured = {}

    def handler(request, *, plugin_id, route_path):
        """捕获到达插件路由的原始请求体、解析结果与内容类型头。"""
        captured.update(body=request.body, parsed=request.data,
                        content_type=request.headers["Content-Type"],
                        original_type=request.headers["X-Original-LFS-Content-Type"])
        return JsonResponse({"objects": []}, content_type="application/vnd.git-lfs+json")

    monkeypatch.setattr(views.plugin_api, "plugin_route_handler", handler)
    request = APIRequestFactory().post(
        "/api/plugins/training-workspace/git-http/lfs-metadata", raw,
        content_type="application/json", HTTP_ACCEPT="application/json",
        HTTP_X_ORIGINAL_LFS_CONTENT_TYPE="application/vnd.git-lfs+json",
    )
    response = views.PluginRouteAPIView.as_view()(request, plugin_id="training-workspace", route_path="git-http/lfs-metadata")
    assert response.status_code == 200
    assert response["Content-Type"] == "application/vnd.git-lfs+json"
    assert captured["body"] == raw and captured["parsed"]["operation"] == "upload"
    # 插件的严格解码器（而非 DRF 的末键覆盖式 JSON 解析）能看到原始的重复键，
    # 从而有机会在安全边界上直接拒绝该请求。
    assert captured["content_type"] == "application/json"
    assert captured["original_type"] == "application/vnd.git-lfs+json"
