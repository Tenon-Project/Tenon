"""scm-gitea 插件工作区 LFS 元数据测试：原生响应归一化且不暴露原生 action 凭据。"""
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from backend.serializers import stable_project_organization
from backend.services.workspace_lfs_metadata import workspace_lfs_metadata


def test_native_response_links_never_leave_provider():
    """验证原生响应链接不离开提供方且凭据不泄漏。"""
    project = str(uuid4())
    repo = {"organization_name": stable_project_organization(project), "repository_name": "repo"}
    oid = "a" * 64
    body = {"operation": "download", "objects": [{"oid": oid, "size": 5}], "transfers": ["basic"]}
    requests = []

    def request(method, url, **kwargs):
        """记录请求并返回带签名链接的原生 LFS 批量响应。"""
        requests.append((method, url, kwargs))
        return SimpleNamespace(status_code=200, json=lambda: {"objects": [{
            "oid": oid, "size": 5, "actions": {"download": {
                "href": "https://object-storage.test/signed?token=secret",
                "header": {"Authorization": "Bearer native-secret"},
            }},
        }]})

    result = workspace_lfs_metadata(request=request, base_url="http://gitea:3000/api/v1",
        project_id=project, repository=repo, username="sm-u-17", operation="download", metadata=body)
    assert result == {"objects": [{"oid": oid, "size": 5, "actions": ["download"]}]}
    assert requests[0][1] == f"http://gitea:3000/{repo['organization_name']}/repo.git/info/lfs/objects/batch"
    assert requests[0][2]["headers"]["X-WEBAUTH-USER"] == "sm-u-17"
    assert "Authorization" not in requests[0][2]["headers"]
    assert "secret" not in json.dumps(result)
    with pytest.raises(ValueError):
        workspace_lfs_metadata(request=request, base_url="http://gitea:3000/api/v1",
            project_id=project, repository=repo, username="sm-u-17", operation="upload", metadata=body)
    with pytest.raises(PermissionError):
        workspace_lfs_metadata(request=request, base_url="http://gitea:3000/api/v1",
            project_id=str(uuid4()), repository=repo, username="sm-u-17", operation="download", metadata=body)
    assert len(requests) == 1
