"""pip 中央代理管理 API 的类型化入参校验（T12）。

每个端点的请求体经显式字段白名单校验，未知字段拒绝；镜像凭证只接
收写入动作（不回显）；规则与直链字段在各自端点内收窄。
"""

from __future__ import annotations

import dataclasses
import re
from urllib.parse import urlsplit

from src.apps.package_proxy.services.target_platform import preheat_platform_tags
from src.apps.core.outbound.proxy import proxy_endpoint


class ValidationError(ValueError):
    """入参校验失败：字段缺失、未知字段或取值非法。"""

    def __init__(self, reason: str, detail: str = "") -> None:
        """构造稳定业务错误。"""
        super().__init__(f"{reason}" + (f"：{detail}" if detail else ""))
        self.reason = reason


def reject_unknown(payload: dict, allowed: set[str]) -> None:
    """未知字段默认拒绝。"""
    unknown = set(payload) - allowed
    if unknown:
        raise ValidationError("存在未知字段", ", ".join(sorted(unknown)))


def require_str(payload: dict, key: str, *, max_length: int, allow_empty: bool = False) -> str:
    """读取必填字符串字段。"""
    value = payload.get(key)
    if not isinstance(value, str):
        raise ValidationError(f"字段 {key} 必须是字符串")
    if not allow_empty and not value.strip():
        raise ValidationError(f"字段 {key} 不能为空")
    if len(value) > max_length:
        raise ValidationError(f"字段 {key} 超长（>{max_length}）")
    return value


def optional_str(payload: dict, key: str, *, max_length: int, default: str = "") -> str:
    """读取可选字符串字段（缺省空串）。"""
    if key not in payload or payload[key] is None:
        return default
    return require_str(payload, key, max_length=max_length, allow_empty=True)


def validate_https_url(value: str, *, key: str) -> str:
    """校验 https URL（凭证不得入 URL）。"""
    parts = urlsplit(value.strip())
    if parts.scheme != "https" or not parts.netloc:
        raise ValidationError(f"字段 {key} 必须是 https 地址")
    if parts.username or parts.password:
        raise ValidationError(f"字段 {key} 不得携带凭证")
    return value.strip()


@dataclasses.dataclass(frozen=True)
class GroupInput:
    """源组写入入参。"""

    group_id: str
    name: str
    description: str
    index_hosts: tuple[str, ...]
    file_hosts: tuple[str, ...]
    enabled: bool
    is_default: bool


def parse_group_input(payload: dict, *, partial: bool = False) -> dict:
    """校验源组写入载荷，返回类型化字段字典。

    Args:
        payload: 请求体（PUT 时可含 expected_revision 乐观版本，本函数
            不消费，由视图层比对）。
        partial: 部分更新模式（group_id 不可变，不要求提供）。
    """
    reject_unknown(
        payload,
        {"group_id", "name", "description", "index_urls", "index_hosts", "file_hosts", "enabled", "is_default", "expected_revision"},
    )
    result: dict = {}
    if not partial:
        result["group_id"] = require_str(payload, "group_id", max_length=64)
    if "name" in payload or not partial:
        result["name"] = require_str(payload, "name", max_length=120)
    if "description" in payload:
        result["description"] = optional_str(payload, "description", max_length=1000)
    if "index_urls" in payload:
        urls = payload["index_urls"]
        if not isinstance(urls, list) or len(urls) > 64 or (not partial and not urls):
            raise ValidationError("index_urls 必须包含 1–64 个 HTTPS 索引地址")
        validated = []
        for url in urls:
            if not isinstance(url, str) or len(url) > 500:
                raise ValidationError("索引地址格式无效")
            try:
                url = validate_https_url(url, key="index_urls")
                parts = urlsplit(url)
                if not parts.hostname or parts.port == 0 or parts.username is not None or parts.password is not None:
                    raise ValidationError("索引地址格式无效")
            except ValueError as exc:
                raise ValidationError("索引地址格式无效") from exc
            if parts.query or parts.fragment:
                raise ValidationError("索引地址不得包含查询参数或片段")
            if url not in validated:
                validated.append(url)
        result["index_urls"] = tuple(validated)
    for key in ("index_hosts", "file_hosts"):
        if key in payload or (not partial and "index_urls" not in payload):
            hosts = payload.get(key)
            if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
                raise ValidationError(f"字段 {key} 必须是字符串数组")
            result[key] = tuple(validate_https_url(h, key=key) for h in hosts)
    for key in ("enabled", "is_default"):
        if key in payload:
            value = payload[key]
            if not isinstance(value, bool):
                raise ValidationError(f"字段 {key} 必须是布尔值")
            result[key] = value
    return result


@dataclasses.dataclass(frozen=True)
class MirrorInput:
    """镜像写入入参（凭证单独动作写入，不回显）。"""

    index_url: str
    enabled: bool


def parse_mirror_input(payload: dict, *, partial: bool = False) -> dict:
    """校验镜像写入载荷。"""
    reject_unknown(payload, {"index_url", "enabled", "username", "secret", "proxy_url", "proxy_username", "proxy_secret"})
    result: dict = {}
    if "index_url" in payload or not partial:
        result["index_url"] = validate_https_url(
            require_str(payload, "index_url", max_length=500), key="index_url"
        )
    if "enabled" in payload:
        value = payload["enabled"]
        if not isinstance(value, bool):
            raise ValidationError("字段 enabled 必须是布尔值")
        result["enabled"] = value
    if "username" in payload or "secret" in payload:
        result["_credentials"] = (
            optional_str(payload, "username", max_length=200),
            optional_str(payload, "secret", max_length=500),
        )
    result.update(_proxy_options(payload))
    return result


def _proxy_options(payload: dict) -> dict:
    """缺省保留代理配置；代理用户名/密码必须成对替换或清除。"""
    result = {}
    if "proxy_url" in payload:
        url = optional_str(payload, "proxy_url", max_length=500)
        if url:
            try:
                proxy_endpoint(url)
            except ValueError as exc:
                raise ValidationError("代理端点无效") from exc
        result["proxy_url"] = url
    if "proxy_username" in payload or "proxy_secret" in payload:
        if not {"proxy_username","proxy_secret"} <= payload.keys():
            raise ValidationError("代理用户名与密码必须一起填写")
        pair = optional_str(payload,"proxy_username",max_length=200), optional_str(payload,"proxy_secret",max_length=500)
        if bool(pair[0]) != bool(pair[1]) or pair[0] and result.get("proxy_url") == "":
            raise ValidationError("代理凭证配置不完整")
        result["proxy_credentials"] = pair
    return result


def parse_rotation(payload: dict) -> dict:
    """校验镜像凭证轮转载荷（凭证必填并携带乐观版本）。"""
    reject_unknown(payload, {"index_url","username","secret","expected_revision","proxy_url","proxy_username","proxy_secret"})
    revision = payload.get("expected_revision")
    if type(revision) is not int or not 1 <= revision < 2**31:
        raise ValidationError("配置版本无效")
    options = _proxy_options(payload)
    if not options or "username" in payload or "secret" in payload:
        options["_credentials"] = (require_str(payload,"username",max_length=200), require_str(payload,"secret",max_length=500))
    return {
        "index_url": validate_https_url(require_str(payload, "index_url", max_length=500), key="index_url"),
        "expected_revision": revision,
        **options,
    }


def parse_rule_input(payload: dict, *, partial: bool = False) -> dict:
    """校验规则写入载荷。"""
    reject_unknown(
        payload,
        {"group_id", "rule_kind", "enabled", "priority", "platform", "architecture",
         "python_version", "package_pattern", "description"},
    )
    result: dict = {}
    if "group_id" in payload or not partial:
        result["group_id"] = require_str(payload, "group_id", max_length=64)
    if "rule_kind" in payload or not partial:
        rule_kind = require_str(payload, "rule_kind", max_length=16)
        if rule_kind not in ("default_group", "target_rule", "package_rule"):
            raise ValidationError("字段 rule_kind 取值非法")
        result["rule_kind"] = rule_kind
    for key in ("platform", "architecture", "python_version"):
        if key in payload:
            result[key] = optional_str(payload, key, max_length=16)
    if "package_pattern" in payload:
        result["package_pattern"] = optional_str(payload, "package_pattern", max_length=200)
    if "priority" in payload:
        priority = payload["priority"]
        if isinstance(priority, bool) or not isinstance(priority, int):
            raise ValidationError("字段 priority 必须是整数")
        result["priority"] = priority
    if "enabled" in payload:
        if not isinstance(payload["enabled"], bool):
            raise ValidationError("字段 enabled 必须是布尔值")
        result["enabled"] = payload["enabled"]
    if "description" in payload:
        result["description"] = optional_str(payload, "description", max_length=200)
    return result


def parse_origin_input(payload: dict, *, partial: bool = False) -> dict:
    """校验直链登记载荷。"""
    reject_unknown(
        payload, {"group_id", "url", "label", "sha256", "allowed_redirect_hosts", "enabled"},
    )
    result: dict = {}
    if "group_id" in payload or not partial:
        result["group_id"] = require_str(payload, "group_id", max_length=64)
    if "url" in payload or not partial:
        result["url"] = validate_https_url(
            require_str(payload, "url", max_length=1000), key="url"
        )
    if "label" in payload:
        result["label"] = optional_str(payload, "label", max_length=120)
    if "sha256" in payload:
        sha = optional_str(payload, "sha256", max_length=64)
        if sha and (len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha)):
            raise ValidationError("字段 sha256 必须是 64 位十六进制")
        result["sha256"] = sha
    if "allowed_redirect_hosts" in payload:
        hosts = payload["allowed_redirect_hosts"]
        if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
            raise ValidationError("字段 allowed_redirect_hosts 必须是字符串数组")
        result["allowed_redirect_hosts"] = tuple(hosts)
    if "enabled" in payload:
        if not isinstance(payload["enabled"], bool):
            raise ValidationError("字段 enabled 必须是布尔值")
        result["enabled"] = payload["enabled"]
    return result


def parse_preheat_input(payload: dict) -> dict:
    """校验预热创建载荷。"""
    reject_unknown(
        payload,
        {"requirements_text", "idempotency_key", "group_id", "target", "targets", "project_id"},
    )
    result: dict = {
        "requirements_text": require_str(payload, "requirements_text", max_length=2 * 1024 * 1024),
        "idempotency_key": require_str(payload, "idempotency_key", max_length=200),
    }
    if "group_id" in payload:
        result["group_id"] = optional_str(payload, "group_id", max_length=64)
    if "project_id" in payload:
        result["project_id"] = optional_str(payload, "project_id", max_length=64)
    def parse_target(target, *, batch=False):
        if not isinstance(target, dict):
            raise ValidationError("字段 target 必须是对象")
        reject_unknown(target, {
            "platform", "architecture", "python_version", "implementation", "abi", "accelerator", "glibc_version",
        })
        clean = {k: require_str(target, k, max_length=64) for k in target}
        if batch and (not {"platform", "architecture", "python_version"} <= clean.keys()
                      or not re.fullmatch(r"3\.\d{1,2}", clean["python_version"])):
            raise ValidationError("每个预热目标必须声明平台、架构和 Python 版本")
        if batch or "glibc_version" in clean:
            try:
                preheat_platform_tags(clean.get("platform", "linux").lower(),
                    clean.get("architecture", "").lower(), clean.get("glibc_version"))
            except ValueError as exc:
                raise ValidationError("目标平台配置无效", str(exc)) from exc
        return clean
    if "targets" in payload:
        targets = payload["targets"]
        if "target" in payload or type(targets) is not list or not 1 <= len(targets) <= 12:
            raise ValidationError("请选择 1 至 12 个预热目标")
        cleaned = [parse_target(target, batch=True) for target in targets]
        if len({tuple(sorted(target.items())) for target in cleaned}) != len(cleaned):
            raise ValidationError("预热目标不能重复")
        result["targets"] = cleaned
    elif "target" in payload:
        result["target"] = parse_target(payload["target"])
    return result


def parse_lock_input(payload: dict) -> dict:
    """校验锁定写入载荷。"""
    reject_unknown(payload, {"holder_kind"})
    holder_kind = require_str(payload, "holder_kind", max_length=16)
    if holder_kind not in ("admin", "plugin"):
        raise ValidationError("字段 holder_kind 取值非法")
    return {"holder_kind": holder_kind}
