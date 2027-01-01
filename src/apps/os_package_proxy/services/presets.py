"""显式导入的仓库配置；创建预设不会联网、安装密钥或接管节点。"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from django.db import transaction
from src.apps.os_package_proxy.models import RepoGroup, Repository, RepoGroupMembership, RepoGroupRule, RepoMirror
from .arch import RepoFormat


@dataclass(frozen=True)
class Preset:
    """单仓预设；第三方附加仓不自动匹配节点。"""

    slug: str
    title: str
    format: RepoFormat
    base_url: str
    arch: str
    release: str
    suites: tuple[str, ...] = ()
    components: tuple[str, ...] = ()
    linux_id: str = ""


PRESETS = (
    *(Preset(f"alpine-{v.replace('.','')}-{a}",f"Alpine {v} ({a})","apk","https://dl-cdn.alpinelinux.org/alpine",a,v,("v"+v,),("main","community"),"alpine") for v in ("3.22","3.23") for a in ("x86_64","aarch64")),
    *(Preset("openwrt-2512-"+slug,title,"apk","https://downloads.openwrt.org/releases",arch,"25.12",("25.12.5",),("base","luci","packages","routing","telephony"),"openwrt")
      for slug,title,arch in (("x86-64","OpenWrt 25.12 (x86/64)","x86_64"),("arm64","OpenWrt 25.12 (ARM64)","aarch64_generic"),("filogic","OpenWrt 25.12 (Filogic)","aarch64_cortex-a53"))),
    Preset("ubuntu-noble-amd64", "Ubuntu 24.04 LTS (AMD64)", "apt", "https://archive.ubuntu.com/ubuntu",
           "amd64", "24.04", ("noble", "noble-updates", "noble-security"), ("main", "restricted", "universe"), "ubuntu"),
    Preset("ubuntu-noble-arm64", "Ubuntu 24.04 LTS (ARM64)", "apt", "https://ports.ubuntu.com/ubuntu-ports",
           "arm64", "24.04", ("noble", "noble-updates", "noble-security"), ("main", "restricted", "universe"), "ubuntu"),
    Preset("debian-bookworm-amd64", "Debian 12 (AMD64)", "apt", "https://deb.debian.org/debian",
           "amd64", "12", ("bookworm", "bookworm-updates"), ("main",), "debian"),
    Preset("rocky9-baseos", "Rocky Linux 9 BaseOS", "yum",
           "https://dl.rockylinux.org/pub/rocky/$releasever/BaseOS/$basearch/os", "x86_64", "9", linux_id="rocky"),
    Preset("debian-ports-loong64", "Debian Ports (LoongArch64)", "apt", "https://deb.debian.org/debian-ports",
           "loong64", "unstable", ("unstable",), ("main",)),
    Preset("docker-ce-noble-amd64", "Docker CE · Ubuntu 24.04", "apt", "https://download.docker.com/linux/ubuntu",
           "amd64", "24.04", ("noble",), ("stable",)),
    Preset("nvidia-ubuntu2404-amd64", "NVIDIA CUDA · Ubuntu 24.04", "apt",
           "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/x86_64", "amd64", "24.04", ("/",)),
)


@transaction.atomic
def import_preset(slug: str) -> tuple[RepoGroup, bool]:
    """创建尚未启用的预设，重复导入不改变管理员已有设置。"""
    preset = next((p for p in PRESETS if p.slug == slug), None)
    if not preset:
        raise ValueError("未知仓库预设")
    apt = preset.format == "apt"
    group, created = RepoGroup.objects.get_or_create(group_id=slug, defaults={
        "name": preset.title, "os_family": preset.linux_id if preset.format=="apk" else "debian" if apt else "rhel", "enabled": False})
    if not created:
        return group, False
    origin = urlsplit(preset.base_url)
    allowed = [f"{origin.scheme}://{origin.netloc}"]
    repo = Repository.objects.create(repo_slug=slug, name=preset.title, format=preset.format,
        suites=list(preset.suites), components=list(preset.components), architectures=[preset.arch],
        allowed_releasevers=[] if apt else [preset.release], allowed_basearches=[] if apt else [preset.arch],
        use_path_variables=not apt, metadata_hosts=allowed, package_hosts=allowed)
    if preset.format=="apk":
        repo.allowed_releasevers=[];repo.allowed_basearches=[];repo.use_path_variables=False
        repo.apk_layout="alpine" if preset.linux_id=="alpine" else "openwrt_feed"
        if preset.linux_id=="alpine":repo.metadata_hosts=[*repo.metadata_hosts,"https://secdb.alpinelinux.org"]
        repo.apk_schema="v2" if preset.linux_id=="alpine" else "v3"
        repo.allowed_branches=list(preset.suites);repo.allowed_arches=[preset.arch];repo.allowed_feeds=list(preset.components)
        repo.signing_key_algorithm="apk_rsa_pem" if preset.linux_id=="alpine" else "apk_ecdsa_p256"
        repo.save()
    RepoGroupMembership.objects.create(group=group, repository=repo)
    RepoMirror.objects.create(repository=repo, base_url=preset.base_url)
    if preset.linux_id:
        RepoGroupRule.objects.create(group=group, linux_id=preset.linux_id, architecture=preset.arch,
                                     version_pattern=(preset.release if apt else preset.release+"*"))
    return group, True
