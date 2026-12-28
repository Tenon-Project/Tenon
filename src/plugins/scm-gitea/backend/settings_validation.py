"""Gitea 公共入口设置的请求校验。

校验公共 URL、SSH 域名与端口、known_hosts 主机公钥等候选值，
确保其结构与取值合法后再交由上层应用。
"""
from __future__ import annotations

import re
from collections.abc import Mapping

from .services.deploy_key import DeployKeyService
from .services.public_endpoint import (
    GiteaPublicEndpoint,
    deployment_gitea_public_base_path,
)
from .services.repository import validate_ssh_domain


_REQUEST_FIELDS = frozenset({"values", "changed_keys", "actor_user_id"})


def validate_public_endpoint_settings(value: object) -> dict[str, bool]:
    """校验 Gitea 公共入口设置请求的结构与取值。

    Args:
        value: 待校验的请求对象，须为仅含 values、changed_keys 与
            actor_user_id 三个字段的映射。

    Returns:
        校验通过时返回 {"valid": True}。

    Raises:
        ValueError: 请求字段、公共 URL、SSH 域名/端口、操作者或
            known_hosts 主机公钥不合法时抛出。
    """
    if not isinstance(value, Mapping) or set(value) != _REQUEST_FIELDS:
        raise ValueError("Gitea 公共入口设置验证请求无效")
    values = value["values"]
    changed_keys = value["changed_keys"]
    actor_user_id = value["actor_user_id"]
    if not isinstance(values, Mapping):
        raise ValueError("Gitea 公共入口设置候选值无效")
    if (
        not isinstance(changed_keys, list)
        or any(type(item) is not str for item in changed_keys)
    ):
        raise ValueError("Gitea 公共入口设置变更键无效")
    if (
        actor_user_id is not None
        and (
            isinstance(actor_user_id, bool)
            or not isinstance(actor_user_id, int)
            or actor_user_id < 1
        )
    ):
        raise ValueError("Gitea 公共入口设置操作者无效")

    public_url = values.get("public_url")
    url_style = values.get("public_url_style")
    base_path = values.get("public_base_path")
    GiteaPublicEndpoint(
        str(public_url or ""),
        url_style=str(url_style or ""),
        base_path=deployment_gitea_public_base_path(base_path),
    )

    ssh_domain = validate_ssh_domain(values.get("ssh_domain"))
    ssh_port = values.get("ssh_port")
    if isinstance(ssh_port, bool) or not isinstance(ssh_port, int) or not 1 <= ssh_port <= 65_535:
        raise ValueError("Gitea SSH 公共入口端口必须是 1..65535 的整数")
    known_hosts = str(values.get("ssh_known_hosts") or "").strip()
    if known_hosts:
        # OpenSSH 在非默认端口上用 `[host]:port` 形式记录主机键，IPv6 主机本身
        # 带冒号也必须带方括号，所以期望条目随配置端口动态生成。
        expected_host = f"[{ssh_domain}]:{ssh_port}"
        for line in known_hosts.splitlines():
            fields = line.strip().split()
            if (
                len(fields) != 3
                or fields[0] != expected_host
                or fields[1] != "ssh-ed25519"
                or not re.fullmatch(r"[A-Za-z0-9+/]+=*", fields[2])
            ):
                raise ValueError("Gitea SSH 主机公钥与配置的 SSH 入口不一致")
            DeployKeyService.fingerprint(f"{fields[1]} {fields[2]}")
    return {"valid": True}


__all__ = ["validate_public_endpoint_settings"]
