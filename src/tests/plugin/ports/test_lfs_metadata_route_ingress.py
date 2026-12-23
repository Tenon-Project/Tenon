"""The internal LFS JSON normalization preserves raw body through real DRF dispatch."""

from django.http import JsonResponse
from rest_framework.test import APIRequestFactory

from src.apps.plugin import views


def test_lfs_metadata_raw_body_survives_drf_plugin_route_parser(monkeypatch):
    raw = b'{"operation":"download","objects":[],"operation":"upload"}'
    captured = {}

    def handler(request, *, plugin_id, route_path):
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
    # The plugin strict decoder, not DRF's last-key-wins JSON parser, sees the
    # original duplicate and can reject it at the security boundary.
    assert captured["content_type"] == "application/json"
    assert captured["original_type"] == "application/vnd.git-lfs+json"
