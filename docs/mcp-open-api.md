# MCP 开放 API：外部 Agent 接入指南

Tenon 面板通过 **Model Context Protocol（MCP，Streamable HTTP）**对外暴露工具能力。
外部 Agent（LLM、脚本、其它面板）持 **API Key** 接入，以**凭据绑定的系统用户身份**执行——
节点权限、IDOR 防护、审批与审计全部复用宿主现有能力，不另建平行体系。

## 1. 能力与安全模型

### 1.1 三层授权

| 层 | 说明 |
|---|---|
| 认证 | MCP 面一律 Bearer `sk_sm_…` API Key 换发的 access token（`mcp` 系 JWT，会话/节点 JWT 被拒绝） |
| 授权 | token 携带 scope 档（`mcp:read` / `mcp:write` / `mcp:danger` / `mcp:system`），工具按档位门控；高档工具对低档 token 在 `tools/list` 中**直接不出现**（防枚举） |
| 执行 | 高危（DANGER/SYSTEM）调用需人工 step-up 批准后鉴权落地；READ/WRITE（无 requires_approval）直通 |

### 1.2 scope 与风险档映射

| 工具风险档（subject 权限视角） | scope | MCP 通道提权方式 |
|---|---|---|
| READ | `mcp:read` | —（直通） |
| WRITE（不含 requires_approval） | `mcp:write` | —（直通） |
| WRITE（声明 requires_approval） | `mcp:danger` | step-up（OAuth 2.0 Step-Up，2025-11-25 spec §"Discovering Additional Authorization"） |
| DANGER | `mcp:danger` | step-up |
| SYSTEM | `mcp:system` | step-up（consent 页强制 TOTP，信任窗关闭） |

Key 创建时选择 **risk_max**（只读 / 写入 / 危险级 / 系统级），为该凭据可换取 scope 的硬上限：
申请更高档只会**收窄到上限**，不越权抬升。系统级/危险级 Key 要求执行主体已绑定 TOTP，
否则创建被拒（fail-closed）。

### 1.3 非 MCP 通道（管理 API / 预留 CLI）

同一 ToolGrant 体系提供 `kind=two_factor` 通道：请求体内联回传 2FA 动态码，
`verify_otp_for_request` 严格模式校验通过后签发 10 分钟短效 grant。
两套 grant 在 `gate.execute_tool` 处是同一条鉴权路径；本迭代未开放外部 REST 工具调用端点
（CLI 通道为预留能力，未来只调用同一 grant 服务，零新架构）。

## 2. 凭据管理（面板内）

入口：`系统管理 → 设置 → 开放 API 凭据`（权限码 `manageOpenApi`，默认仅超管角色）。

| 操作 | 2FA | 说明 |
|---|---|---|
| 创建 | 必填 TOTP | 明文 Key（`sk_sm_…`）**仅在创建响应/明文框出现一次**，DB 只存 SHA-256 哈希 |
| 轮换 | 必填 TOTP | 旧明文与已签发全部 token（含 step-up）立即失效 |
| 吊销 | — | 同样立即失效，不可恢复 |
| 调用记录 | — | 近 100 条：时间/工具/耗时/状态/结果摘要（脱敏） |

创建时登记 `redirect_uri`（step-up 回跳地址）：step-up 票据签发的回跳白名单 =
**登记地址（完整 URL 精确匹配，可指向任受控 host）** ∪ 面板回环 host
（`127.0.0.1` / `localhost` / `[::1]`）∪ 请求同域 host；code 兑换时回跳地址
还必须与票据绑定值严格相等（防 code 注入任意地址）。
默认限流 **60 次 / 60 秒 + 并发 4**（创建表单可调）。

## 3. OAuth 接入（MCP 通道）

### 3.1 端点速查

```
# MCP 数据面（Streamable HTTP，POST）
{base}/api/mcp

# 异步任务查询（预计 >60s 的工具转后台，返回 task_id 后轮询）
GET {base}/api/mcp/task?task_id=<task_id>

# OAuth（RFC 8414 / 9728 元数据 + 令牌端点 + step-up 会话）
GET  {base}/.well-known/oauth-protected-resource      # 资源元数据（发现入口）
GET  {base}/.well-known/oauth-authorization-server    # 授权服务器元数据
POST {base}/api/oauth/token                           # 令牌端点
POST {base}/api/oauth/mcp/stepup/ticket               # step-up 会话票据（登录态，须为主持 subject）
GET  {base}/api/oauth/mcp/stepup/check?ticket=        # consent 页载荷
POST {base}/api/oauth/mcp/stepup/approve              # TOTP 批准（消费票据）
POST {base}/api/oauth/mcp/stepup/deny                 # 拒绝（同样消费票据）
```

### 3.2 基础 token（client credentials）

明文 Key 本身即 client 凭证：

```bash
curl -s {base}/api/oauth/token \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "client_id": "mcpk_…",
    "client_secret": "sk_sm_…",
    "scope": "mcp:read mcp:write"
  }'
# → { access_token, token_type: "Bearer", expires_in: 604800, scope }
```

- base token 有效期 **7 天**；scope 恒 ≤ `mcp:write`（即使 key 上限更高，请求更高端
  只收窄到 write 档）。仅限 `client_credentials` 与 `authorization_code` 两种 grant，
  无 refresh grant——base token 过期后直接重新 `client_credentials` 即可（密钥未轮换则
  仍可换新 token）。
- 认证失败统一 `401` + `WWW-Authenticate: Bearer realm="panel", error="invalid_client"`，
  不泄漏"client 是否存在"。

### 3.3 MCP 客户端初始化（Python SDK 示例）

```python
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

TOKEN = exchange_base_token()          # 3.2 的 access_token

async def main():
    h = {"Authorization": f"Bearer {TOKEN}"}
    with httpx.AsyncClient(headers=h) as client:
        async with streamablehttp_client("http://panel:8017/api/mcp", httpx_client=client) as (r, w, _):
            async with ClientSession(r, w) as s:
                await s.initialize()
                tools = await s.list_tools()
                for t in tools.data:                 # 按 token scope 档已过滤
                    print(t.name, t.inputSchema)
                res = await s.call_tool("group_list", {})
                print(res.content[0].text)
```

长耗时工具返回
`{"type":"async_task","task_id":"…","hint":"…轮询结果…"}`；
随后 `GET /api/mcp/task?task_id=…`（同一 Bearer，仅发起凭据可查，防 IDOR）轮询
`queued/running/succeeded/failed/timeout`。结果 TTL 1 小时，超期任务自然消失；
同 `request_id` 幂等不重执行。

### 3.4 高危工具的 step-up（OAuth 2025-11-25）

低档 token 调用 DANGER/SYSTEM 工具时，服务端不执行，而是返回：

```
HTTP 403
WWW-Authenticate: Bearer realm="panel",
    error="insufficient_scope",
    scope="mcp:read mcp:write mcp:danger mcp:system",
    error_description="<i18n 说明>",
    resource_metadata="https://panel/.well-known/oauth-protected-resource"
```

客户端据此发起 step-up 重授权（Authorization Code + PKCE）：

```python
import hashlib, base64, httpx

def pkce():
    v = base64.urlsafe_b64encode(hashlib.sha256(b"").digest()[:32])  # 实际用 os.urandom(32)
    return v.decode().rstrip("="), base64.urlsafe_b64encode(hashlib.sha256(v).digest()).decode().rstrip("=")

verifier, challenge = pkce()

# 1) 票据预取：登录身份必须正是 key 绑定的执行 subject（面板登录态）
t = httpx.post(f"{base}/api/oauth/mcp/stepup/ticket",
    headers={"Authorization": f"Bearer {subject_login_jwt}", "Cookie": subject_cookie},  # 或登录态请求
    json={"client_id": CLIENT_ID,
          "scope": "mcp:read mcp:write mcp:system",
          "code_challenge": challenge,
          "redirect_uri": "http://127.0.0.1:8473/mcp-callback"})
ticket = t.json()["ticket"]; consent_url = t.json()["consent_url"]

# 2) 把 consent_url 交给真人（subject 本人浏览器）：
#    /mcp/stepup?ticket=… 展示客户端名称/scope/逐档风险，强制 TOTP 批准
#    → 回跳 redirect_uri?code=<一次性 code>

# 3) 兑换 step-up token（10 分钟，一次性 code）
r = httpx.post(f"{base}/api/oauth/token", json={
    "grant_type": "authorization_code",
    "client_id": CLIENT_ID,
    "code": code,
    "redirect_uri": "http://127.0.0.1:8473/mcp-callback",
    "code_verifier": verifier})
step_up_token = r.json()["access_token"]
# → 携 step_up_token 重试原工具调用 → 200
```

结论要点：

- step-up 会话（ticket）**TTL 10 分钟**；authorization_code **TTL 60 秒**且**单次**：
  兑换完成/拒绝/超时后即失效，重放 `400 invalid_grant`。
- step-up token **TTL 10 分钟**，仅覆盖本轮高危执行；过期重新 consent（无 refresh，
  MCP 规范明示客户端 MAY 中止）。
- consent 页 TOTP **关闭信任窗**（`allow_trust_window=False`）——即使刚登录过也须输入动态码。
- 批准/拒绝均消费票据并重投回跳（防二次点击）。

## 4. 速率、幂等与审计

- **限流**：按 client_id 固定窗口 + 并发上限（Redis 原子计数），超限
  `429` + `Retry-After`；body 1MiB → `413`；非 POST → `405`。
- **幂等**：`tools/call` 携带幂等键；同键重复请求返回同一结果/任务，不重执行。
- **实时失效**：每个 base/step-up token 内嵌凭据版本戳（`kver`）；吊销或
  轮换都会递增凭据 `version`，`parse_token` 逐请求比对版本与实时
  `is_active` 状态，不匹配即拒——因此存量 token 在吊销/轮换后**下一个
  请求即失效**（强失效独立于缓存，`mcp:token_state:*` 的 10 s TTL 只是
  状态缓存的主动清除加速）。无 refresh token，base token 7 天到期后
  重新走 client_credentials 换取。主体被禁用同样全链拒绝（fail-closed）。
- **审计**：所有凭据管理动作（创建/轮换/吊销/调用记录）与 MCP 工具调用均落审计（
  `api_key.*`、`mcp.tool_call` 事件），redactor 抹除 Key/代码/参数明文；DB 无明文 Key。
- **缓存键**（`util/cache_keys.py` 统一登记 owner/TTL/丢失容忍）：
  `mcp:cred:{key摘要}`（凭据快照，60 s）、`mcp:rate:{client_id}:{bucket}`（限流窗口）、
  `mcp:cc:{client_id}`（并发计数，600 s 兜底）、`mcp:token_state:{client_id}`
  （吊销复查，≤10 s 生效）、`mcp:code:{client_id}:{nonce}`（step-up code 一次性，60 s）、
  `auth_ticket:mcp_stepup:{ticket}`（consent 票据，600 s）、`mcp_token_blacklist:{jti}`
  （显式吊销黑名单，900 s）、`mcp:tool_catalog:{subject}:{level}`（工具目录投影，
  300 s 且内嵌运行时指纹，插件启停/权限集变更即重算）。

## 5. 运维与故障语义

| 场景 | 表现 |
|---|---|
| Key 泄露 | 立即轮换/吊销（旧文案与各 token 全失效） |
| 执行主体离职/禁用 | 该 Key 全链拒绝，工具调用 fail-closed |
| step-up token 过期 | 重新 consent；Token 不桥接、无 refresh |
| 工具备选回缩 | `tools/list` 按当前 subject 权限实时计算（300 s 缓存，插件启停事件失效） |

## 6. 与 Agent 内置工具的关系

宿主 Agent 的内置工具域与插件声明的 `agent_tools`，经 MCP 面向外部 Agent 暴露为同一份
工具目录（subject 权限内 ∩ token scope 档），超时/审批/审计同源。外部 Agent 不继承面板
管理员身份——一律以凭据绑定 subject 的实际权限为准。
