"""通过真实管理 API 和模型验证预设、权限、架构与源组匹配。"""
import pytest

from src.tests.base import BaseTestCase
from src.apps.os_package_proxy.models import RepoGroup, RepoGroupRule
from src.apps.os_package_proxy.services.arch import architecture
from src.apps.os_package_proxy.services.matching import AmbiguousMatch, NoMatch, SystemProfile, select_group
from src.apps.os_package_proxy.services.routing import yum_path, upstream_path


@pytest.mark.parametrize("left,right", [("amd64","x86_64"),("arm64","aarch64"),("loong64","loongarch64")])
def test_architecture_round_trip(left: str, right: str) -> None:
    assert architecture(left,"yum") == right
    assert architecture(right,"apt") == left


def test_only_selected_yum_partition_can_be_used() -> None:
    args = dict(variable=True,releasevers=("9",),basearches=("x86_64",))
    route = yum_path("9/x86_64/repodata/repomd.xml", **args)
    assert route.partition == "9/x86_64"
    assert upstream_path("https://repo.example/rocky/$releasever/BaseOS/$basearch",route) == (
        "https://repo.example/rocky/9/BaseOS/x86_64/repodata/repomd.xml")
    with pytest.raises(ValueError):
        yum_path("8/x86_64/repodata/repomd.xml", **args)


class PresetIntegration(BaseTestCase):
    """独立权限与实际 HTTP 导入流程。"""

    def test_import_select_duplicate_and_conflict(self) -> None:
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.regular_token}")
        self.assertEqual(self.client.post("/api/os-package-proxy/presets",{"preset":"ubuntu-noble-amd64"},format="json").status_code,403)
        self.assertFalse(RepoGroup.objects.exists())
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.admin_token}")
        self.assertEqual(self.client.get("/api/os-package-proxy/presets").status_code,200)
        for created in (True,False):
            result=self.client.post("/api/os-package-proxy/presets",{"preset":"ubuntu-noble-amd64"},format="json")
            self.assertEqual(result.status_code,200)
            self.assertEqual(result.json()["data"]["created"],created)
        group=RepoGroup.objects.get()
        self.assertFalse(group.enabled)
        self.assertEqual(group.memberships.get().repository.mirrors.count(),1)
        profile=SystemProfile("ubuntu","24.04","noble","x86_64","apt-get")
        with self.assertRaises(NoMatch):
            select_group(profile)
        group.enabled=True
        group.save(update_fields=("enabled",))
        self.assertEqual(select_group(profile),group)
        other=RepoGroup.objects.create(group_id="other",name="Other",os_family="debian")
        RepoGroupRule.objects.create(group=other, priority=100)
        with self.assertRaises(AmbiguousMatch):
            select_group(profile)
