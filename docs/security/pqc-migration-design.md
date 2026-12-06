# Tenon 全栈后量子密码（PQC）加固架构设计（CNSA 2.0 / NIST Level 5）

## 1. 设计目标与算法基线

针对量子计算（Shor 算法对 RSA/ECC/Ed25519 的彻底破坏、Grover 算法对 128-bit 对称/哈希原语的强度折半），Tenon 全栈按 **CNSA 2.0 / NIST Level 5** 标准实施后量子密码加固：

| 密码学能力 | 原算法 | 目标算法（Level 5 / CNSA 2.0） | 迁移策略 |
|---|---|---|---|
| 浏览器↔Panel 密码传输 | `RSA-2048 OAEP-SHA256` | `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` | 协议直切（`pqc1` 信封，拒绝 RSA） |
| Node 插件 Bundle 签名 | `Ed25519` | `ML-DSA-87`（FIPS 204） | 协议直切（`tenon.node-plugin-bundle.v2`，拒绝 Ed25519） |
| Workspace Runtime 票据 / 发布证明 / 扩展验签 | `Ed25519` | `ML-DSA-87` | 协议直切（`wrt2` / `TENON_RUNTIME_RELEASE_V2`） |
| Workspace Runtime 内部 CA / mTLS 证书 | `Ed25519` X.509 | `ML-DSA-87` X.509（OpenSSL 3.5+）；OpenSSL 3.0 / LoongArch 能力探测降级 `ECDSA-P384` | 能力探测 + `RUNTIME_PKI_ALGORITHM` 控制 |
| TLS 传输层（Nginx / Node 客户端） | `TLS 1.2 + 1.3`（无 PQ KEX）、`rsa:2048` 自签 | 强制 `TLS 1.3` + `SecP384r1MLKEM1024:X25519MLKEM768`；x86/arm64 容器升至 Debian trixie（OpenSSL 3.5+） | 容器升级 + 能力探测回退 |
| 静态敏感数据加密（DB / 配置） | `Fernet`（`AES-128-CBC + HMAC-SHA256`） | 统一 `HKDF-SHA384` + `AES-256-GCM`（`enc:v2:`） | 新写 `v2`，兼容读旧 Fernet + 离线迁移命令 + 开关封禁 |
| Panel→Node 终端临时凭据 | `Fernet`（TTL 45s） | `HKDF-SHA384` + `AES-256-GCM`（AAD/TTL） | 协议直切（`enc:v2:`） |
| 用户口令哈希 | `PBKDF2-HMAC-SHA256 (100k)` | `Argon2id`（`cryptography` 原生） | 新建 `Argon2id`，兼容校验旧 PBKDF2 并在登录时惰性升级 |
| JWT 与 WS / Node Auth 签名 | `HS256` / `HMAC-SHA256` | `HS512` / `HMAC-SHA512`（Payload 摘要 `SHA-512`） | 协议直切（Panel / Node / 前端同步） |
| 业务弱哈希清理 | 头像 `MD5`（前端 `spark-md5`） | `SHA-256`（移除 `spark-md5`） | 直接替换 |

---

## 2. 线缆与存储格式规范

### 2.1 对称加密信封（`enc:v2:`）
- **密钥派生**：`HKDF(SHA384, length=32, salt=b"tenon.aead.v2", info=domain.encode("ascii"))`
- **编码格式**：`enc:v2:<urlsafe_b64_no_pad(nonce_12B || ciphertext || tag_16B)>`
- **AAD**：绑定 `domain.encode("ascii")`（如 `node_token`、`plugin_secret`、`registry_password`、`install_config`、`node_ssh_credential`、`plugin_sensitive_cache`、`pwd_kem_seed`、`node_terminal_credential`）。
- **兼容控制**：`TENON_ALLOW_LEGACY_FERNET_READ`（默认 `"1"`；通过 `python3 manage.py migrate_crypto_secrets` 完成存量重加密后，可设 `"0"` 彻底拒绝旧 Fernet）。

### 2.2 浏览器 ↔ Panel 密码传输信封（`pqc1`）
- `GET /api/auth/public-key` 返回：
  ```json
  {
    "algorithm": "ML-KEM-1024+HKDF-SHA384+AES-256-GCM",
    "envelope_version": "pqc1",
    "key_id": "kem_<ts>_<hex>",
    "public_key": "<base64(1568B raw ML-KEM-1024 public key)>",
    "expires_at": 1796553600
  }
  ```
- 密文格式：`pqc1.<key_id>.<b64url(kem_ct_1568B)>.<b64url(nonce_12B)>.<b64url(aead_ct_plus_tag16B)>`
- AEAD 密钥：`HKDF-SHA384(ikm=shared_secret_32B, salt=key_id.encode("ascii"), info=b"tenon.pwd.transport.pqc1", length=32)`
- AEAD AAD：`f"pqc1.{key_id}".encode("ascii")`
- Redis 键规范（登记于 `src/util/cache_keys.py`）：
  - `auth:pwd_kem:active`（owner=`apps.core.crypto.password_kem`，TTL=`300s`，丢失自动生成新密钥）
  - `auth:pwd_kem:key:<key_id>`（owner=`apps.core.crypto.password_kem`，TTL=`600s` 双窗口宽限，存 `enc:v2:` 加密后的 64B seed 与公钥）

### 2.3 Node 插件 Bundle 签名（`tenon.node-plugin-bundle.v2`）
- `signature_schema`: `"tenon.node-plugin-bundle.v2"`
- `signature_scheme`: `"ml-dsa-87"`
- `key_id`: `mldsa87:<sha256(public_bytes_2592B)[:24]>`
- 公钥严格长度 `2592B`，签名严格长度 `4627B`。

### 2.4 Workspace Runtime 票据与发布证明（`wrt2` / `TENON_RUNTIME_RELEASE_V2`）
- 能力票据：`wrt2.<key_id>.<b64url_claims>.<b64url_mldsa87_sig>`，域分离符 `b"tenon.runtime.ticket.v2\x00"`，最大载荷 `16384B`（Gateway POST 兑换上限提升至 `24 KiB`）。
- 发布证明：`TENON_RUNTIME_RELEASE_V2\0`，`schema_version = 2`，签名为精确 6170 字符 base64url（4627 字节）。
- 内部 PKI：`runtime_tls_supports_mldsa87()` 探测系统 OpenSSL ≥ 3.5 且 `SSLContext` 可加载 `ML-DSA-87` 证书；否则告警回退 `ECDSA-P384`（`RUNTIME_PKI_ALGORITHM=ml-dsa-87` 可强制 fail-fast）。

---

## 3. 外部互操作豁免清单（受 `scripts/check_crypto_policy.py` 审计）

| 组件/文件 | 豁免原语 | 豁免原因 |
|---|---|---|
| `src/apps/core/crypto/symmetric.py` | `Fernet` 只读兼容 | 存量 DB/`config.json` 密文平滑迁移，可通过 `TENON_ALLOW_LEGACY_FERNET_READ=0` 关闭 |
| `src/util/s3Utils.py` | `Content-MD5` | S3 `PutBucketCors` API 协议强制要求 |
| `src/plugins/message/message-aliyun-sms/backend/__init__.py` | `HMAC-SHA1` | 阿里云 SMS OpenAPI v1 签名协议规范要求 |
| `src/plugins/ups/ups-core/` & `ups-driver-nut/` | `SNMP MD5/SHA/DES/AES` 枚举 | 外部硬件 UPS SNMPv3 协议兼容性配置枚举 |
| `src/plugins/scm-gitea/` & `training-workspace/` & `source_archive_adapter.py` | `ssh-ed25519` Deploy Key | OpenSSH/Gitea 尚未标准化 ML-DSA SSH 用户公钥；传输层优先启用 PQ KEX |
| `src/apps/core/runtime_control/pki.py` & `node_agent/security/tls.py` | `ECDSA-P384` / `TLSv1_2` 可选兼容 | 本地 macOS / LoongArch OpenSSL 3.0 运行时能力兼容（默认安全策略仍强制 TLS 1.3） |
| 显式标注 `usedforsecurity=False` 的哈希 | `MD5`/`SHA1` | 非安全短标识符生成（如 TDengine 表名截断、语言包缓存键） |

---

## 4. 5 阶段实施与验证标准

1. **Phase 1**：中性对称内核（`AES-256-GCM`）+ 存量 Fernet 替换与 `migrate_crypto_secrets` + `Argon2id` 惰性升级 + `JWT HS512` + 头像 `SHA-256` & 移除 `spark-md5`。
2. **Phase 2**：`ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM` 浏览器↔Panel 密码传输（`@noble/post-quantum` + `@noble/ciphers` + Redis 双窗口托管），删除 `rsaUtils.py` / `rsaEncrypt.*`。
3. **Phase 3**：Panel↔Node 协议切换（Bundle `ML-DSA-87`、WS/Auth `HMAC-SHA512`、终端凭据 `AES-256-GCM`、`actions.json` 契约对齐）。
4. **Phase 4**：Workspace Runtime `ML-DSA-87` 票据/证明/扩展验签与 OpenSSL 能力感知 PKI。
5. **Phase 5**：`Dockerfile*` 升级至 Debian `trixie`（OpenSSL 3.5+）、Nginx & Node TLS 1.3 + `SecP384r1MLKEM1024`、SSH PQ KEX、`scripts/check_crypto_policy.py` 与安全矩阵更新。
6. **Phase 6**：全量单测/安全测试 + 真实 Docker 容器（OpenSSL 3.5+ TLS 1.3 PQ KEX、ML-DSA-87 mTLS、Panel↔Node 联动）+ 真实浏览器端到端验证。
