"""MCP 开放 API 外部客户端 E2E 驱动（Stage B，真实 HTTP）。

由 web_develop/tests/e2e/mcp-open-api-real.spec.ts 以 child_process 调用。
前置：Stage A 已在真实浏览器完成 登录 + TOTP 绑定 + 创建凭据 + consent 批准，
本驱动拿到 明文 key / client_id / 一次性 code / PKCE 对后，独立进程打
E2E_MCP_BASE（默认 8017）：

B1  client_credentials 换 base token（明文 key 作 client_secret；
    错误 secret → 401 invalid_client，不泄漏存在性差异）
B2  MCP SDK 客户端 tools/list（真实 SDK）：write 档 token 的列表
    不泄漏 system 档工具名（防枚举硬断言）
B3  system 档 tools/call → HTTP 403 + WWW-Authenticate 逐字段
    （error="insufficient_scope" / scope= / resource_metadata=）
B4  无 Bearer → 401 + resource_metadata；GET → 405；
    未知 grant_type → 400 unsupported_grant_type（RFC 错误体）
B5  authorization_code + PKCE 兑换 step-up token：scope 含
    mcp:danger、expires_in ≤ 600（短效）；code 一次性（重放
    400 invalid_grant）
B6  step-up token 重试：system 档工具调用不再 403（门禁放行）
B7  凭据吊销（Stage A 浏览器已吊销）→ base token 立即 401
    （复核层实时失效）

stdout 末行为结果 JSON：{ok, results{...}}。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid

import httpx

BASE = os.environ.get("E2E_MCP_BASE", "http://127.0.0.1:8017").rstrip("/")
MCP = BASE + "/api/mcp"
SECRET = os.environ["E2E_SECRET"]
CLIENT_ID = os.environ["E2E_CLIENT_ID"]
REDIRECT_URI = os.environ["E2E_REDIRECT_URI"]
VERIFIER = os.environ["E2E_VERIFIER"]
CHALLENGE = os.environ["E2E_CHALLENGE"]
STEPUP_CODE = os.environ["E2E_STEPUP_CODE"]

RES: dict[str, object] = {}


def post(path: str, body: dict | None = None, token: str | None = None) -> tuple[int, object, dict]:
    """发送带可选 Bearer 认证的 POST 请求，返回状态码、解析体与响应头。"""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    resp = httpx.post(BASE + path, json=body, headers=headers, timeout=20)
    ctype = resp.headers.get("content-type", "")
    data: object = resp.json() if "json" in ctype else resp.text
    return resp.status_code, data, dict(resp.headers)


def check(cond: bool, label: str) -> None:
    """断言条件成立，失败时抛出带上下文快照的 AssertionError。"""
    if not cond:
        raise AssertionError(f"{label} 失败 — 当前: {json.dumps(RES, ensure_ascii=False)[:800]}")


def b1_base_token() -> str:
    """B1：client_credentials 换取 base token，并验证错误 secret 的统一 401。"""
    status, body, _ = post(
        "/api/oauth/token",
        {
            "grant_type": "client_credentials",
            "client_id": CLIENT_ID,
            "client_secret": SECRET,
            "scope": "mcp:read mcp:write",
        },
    )
    body = body if isinstance(body, dict) else {}
    check(status == 200 and body.get("access_token"), f"B1 base token 签发 {status}")
    check("mcp:write" in str(body.get("scope", "")), f"B1 scope 含 mcp:write: {body.get('scope')}")
    check("mcp:danger" not in str(body.get("scope", "")), "B1 base token 永不含 danger scope")
    RES["base_token_scope"] = body.get("scope")
    RES["base_token_expires_in"] = body.get("expires_in")
    # 错误 secret：统一 401 invalid_client（与未知 client 同形态，不泄漏存在性）
    bad, bad_body, _ = post(
        "/api/oauth/token",
        {
            "grant_type": "client_credentials",
            "client_id": CLIENT_ID,
            "client_secret": "sk_sm_wrongsecret",
        },
    )
    check(
        bad == 401 and "invalid_client" in str(bad_body),
        f"B1 错误 secret 应 401 invalid_client: {bad} {bad_body}",
    )
    return str(body["access_token"])


def b2_mcp_list(token: str) -> None:
    """B2：真实 MCP SDK 客户端 tools/list，验证写档 token 不泄漏 system 工具。"""
    import asyncio

    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async def drive() -> list[str]:
        """建立 MCP 会话并返回工具名列表。"""
        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as client:
            async with streamable_http_client(MCP, http_client=client) as streams:
                async with ClientSession(*streams[:2]) as session:
                    info = await session.initialize()
                    RES["server_info"] = info.server_info.name
                    return [t.name for t in (await session.list_tools()).tools]

    names = asyncio.run(drive())
    check(len(names) > 0, "B2 tools/list 非空（subject 持 useAgent）")
    RES["tools_listed_count"] = len(names)
    RES["tools_sample"] = sorted(names)[:20]
    # 防枚举：write 档 token 的列表不得出现 system 档工具名
    system_leak = sorted(n for n in names if n in ("panel_list_dir", "node_shutdown", "panel_restart"))
    check(not system_leak, f"B2 写档 token 泄漏 system 工具: {system_leak}")
    RES["system_tools_leaked"] = 0


def b3_danger_gate(token: str) -> None:
    """B3：write 档 token 调 system 档工具 → 403 且 WWW-Authenticate 字段完整。"""
    resp = httpx.post(
        MCP,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "node_shutdown", "arguments": {}},
        },
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        timeout=20,
    )
    check(resp.status_code == 403, f"B3 system 档调 write archive 应 403: {resp.status_code}")
    www = resp.headers.get("www-authenticate", "")
    check('error="insufficient_scope"' in www, f"B3 WWW-Authenticate 缺 insufficient_scope: {www}")
    check('scope="' in www, f"B3 WWW-Authenticate 缺 scope 字段: {www}")
    check("resource_metadata=" in www, f"B3 WWW-Authenticate 缺 resource_metadata: {www}")
    body = resp.json()
    check(body.get("error") == "insufficient_scope", f"B3 错误体: {body}")
    RES["403_gate"] = "passed"


def b4_invalid_requests(base_token: str) -> None:
    """B4：无 Bearer、GET 方法、未知 grant_type 等非法请求的错误形态。"""
    r1 = httpx.post(
        MCP,
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        headers={"Content-Type": "application/json"},
        timeout=20,
    )
    check(
        r1.status_code == 401 and "resource_metadata" in r1.headers.get("www-authenticate", ""),
        f"B4 无 bearer 应 401+metadata: {r1.status_code} {r1.headers.get('www-authenticate')}",
    )
    r2 = httpx.get(MCP, headers={"Authorization": f"Bearer {base_token}"}, timeout=20)
    check(r2.status_code == 405, f"B4 GET 应 405: {r2.status_code}")
    r3, r3_body, _ = post(
        "/api/oauth/token", {"grant_type": "refreshing_token", "client_id": CLIENT_ID}
    )
    check(
        r3 == 400 and "unsupported_grant_type" in str(r3_body),
        f"B4 未知 grant_type 应 400: {r3} {r3_body}",
    )
    RES["invalid_requests"] = "passed"


def b5_stepup_exchange() -> str:
    """B5：authorization_code + PKCE 兑换 step-up token，验证短 TTL 与 code 一次性。"""
    status, body, _ = post(
        "/api/oauth/token",
        {
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": STEPUP_CODE,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": VERIFIER,
        },
    )
    body = body if isinstance(body, dict) else {}
    check(status == 200 and body.get("access_token"), f"B5 step-up 兑换 {status}: {body}")
    check("mcp:danger" in str(body.get("scope", "")), f"B5 scope 含 mcp:danger: {body.get('scope')}")
    check(
        int(body.get("expires_in") or 9999) <= 600,
        f"B5 step-up TTL 应 ≤10min: {body.get('expires_in')}",
    )
    RES["step_up_scope"] = body.get("scope")
    RES["step_up_expires_in"] = body.get("expires_in")
    # code 一次性：立刻重放必须 400 invalid_grant（票据已消费 / PKCE 哈希复用）
    replay, replay_body, _ = post(
        "/api/oauth/token",
        {
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": STEPUP_CODE,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": VERIFIER,
        },
    )
    check(
        replay == 400 and "invalid_grant" in str(replay_body),
        f"B5 code 重放须 400 invalid_grant: {replay} {replay_body}",
    )
    RES["code_single_use"] = "passed"
    return str(body["access_token"])


def b6_stepup_retry(allows_non_403: bool, step_up_token: str) -> None:
    """B6：step-up token 重试无副作用 system 工具，门禁必须放行（不再 403）。

    执行结局可以是 协议内成功 / 异步任务 / 业务错误——安全断言点是
    "档位不足门禁不再拦截"（B3 与 B6 的对照），全链路执行语义已由
    apps/mcp 单元安全测试覆盖。
    """
    resp = httpx.post(
        MCP,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "panel_list_dir",
                "arguments": {"path": os.environ.get("E2E_LIST_PATH", "/tmp")},
            },
        },
        headers={"Authorization": f"Bearer {step_up_token}", "Content-Type": "application/json"},
        timeout=60,
    )
    gate_passed = resp.status_code in (200,)  # 202 流式/错误体 → 协议层非 403
    text_snippet = (resp.text or "")[:240]
    RES["b6_http_status"] = resp.status_code
    RES["b6_response_head"] = text_snippet
    RES["b6_gate_passed"] = gate_passed and resp.status_code != 403
    if not allows_non_403:
        return
    check(resp.status_code != 403, f"B6 step-up 后仍被门禁拦截: {resp.status_code} {text_snippet}")


def b7_revoked_reject() -> None:
    """B7：凭据吊销后 base token 签发立即 401（复核层实时失效）。"""
    status, body, _ = post(
        "/api/oauth/token",
        {
            "grant_type": "client_credentials",
            "client_id": CLIENT_ID,
            "client_secret": SECRET,
        },
    )
    check(
        status == 401 and "invalid_client" in str(body),
        f"B7 吊销后 base token 应 401: {status} {body}",
    )
    RES["revoked_reject"] = "passed"


if __name__ == "__main__":
    # full      —— 凭据激活态：B1-B6（base → list → 403 → invalid → step-up → 重试）
    # post-revoke —— 吊销后：B7（authenticate 复核层实时 401）
    phase = os.environ.get("E2E_PHASE", "full").strip().lower()
    if phase == "post-revoke":
        b7_revoked_reject()
        RES["ok"] = True
        print(json.dumps({"ok": True, "results": RES}))
    else:
        base = b1_base_token()
        b2_mcp_list(base)
        b3_danger_gate(base)
        b4_invalid_requests(base)
        step_up = b5_stepup_exchange()
        b6_stepup_retry(True, step_up)
        RES["ok"] = True
        print(json.dumps({"ok": True, "results": RES}))
