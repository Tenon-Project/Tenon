"""认证 HTTP Port 的宿主实现，Secret 明文只在本模块内短暂存在。"""
from __future__ import annotations

from urllib.parse import unquote, urlsplit

from src.apps.plugin.ports.authenticated_http import AuthenticatedHttpRequest
from src.apps.plugin.ports.secrets import SecretLookupRequest


def _parse_secret_ref(secret_ref: str) -> tuple[str, str, str]:
    parsed = urlsplit(secret_ref)
    parts = tuple(unquote(part) for part in parsed.path.split("/") if part)
    if parsed.scheme != "plugin-secret" or not parsed.netloc or len(parts) != 2:
        raise ValueError("secret_ref_invalid")
    return parsed.netloc, parts[0], parts[1]


class AuthenticatedHttpPortAdapter:
    def __init__(self, *, secret_port=None, session=None):
        if secret_port is None:
            from src.apps.plugin.core.port_adapters import SecretPortAdapter

            secret_port = SecretPortAdapter()
        if session is None:
            raise ValueError("session 必填且必须是已绑定命名出口的网络 Port")
        self._secret_port = secret_port
        self._session = session

    def request(self, request: AuthenticatedHttpRequest):
        if not isinstance(request, AuthenticatedHttpRequest):
            request = AuthenticatedHttpRequest(**dict(request or {}))
        headers = dict(request.headers)
        # 匿名请求（空 secret_ref）不解析 Secret、不注入 Authorization，
        # 但出口白名单、方法白名单与 URL 校验照旧生效。
        if request.secret_ref:
            owner, namespace, key = _parse_secret_ref(request.secret_ref)
            if owner != request.plugin_id:
                raise PermissionError("secret_owner_mismatch")
            resolved = self._secret_port.resolve(SecretLookupRequest(
                plugin_id=request.plugin_id,
                namespace=namespace,
                key=key,
            ))
            if str(resolved.plugin_id) != request.plugin_id:
                raise PermissionError("secret_owner_mismatch")
            headers["Authorization"] = (
                f"{request.authorization_scheme} {resolved.value}"
            )
        request_kwargs = {
            "headers": headers,
            "json": dict(request.json_body) if request.json_body is not None else None,
        }
        if request.params:
            request_kwargs["params"] = dict(request.params)
        return self._session.request(
            request.method,
            request.url,
            **request_kwargs,
        )


__all__ = ["AuthenticatedHttpPortAdapter"]
