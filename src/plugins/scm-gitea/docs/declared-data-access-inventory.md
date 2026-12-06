# SCM Gitea 声明式数据迁移矩阵

本文件记录 `scm-gitea` 从 V1 `ScmStore` 迁移到 SDK V3 仓储的逐项清单。历史
`backend/services/store.py` 已删除；`plugin.yaml` 已声明 API V2，运行时只允许通过
`backend/repositories.py` 的 SDK V3 数据路径访问这些表。

## 不变量

- 所有 18 张表均属于 `scm-gitea` 插件命名空间，作用域为 `plugin`；跨插件 owner
  约束由 `owner_plugin_id` 的已声明过滤和服务层的可信调用方校验共同实现。
- 每个创建或 upsert 路径必须有持久化 `idempotency_key`，并保留已有自然唯一约束。
  当前没有该字段的表必须先增加字段和唯一索引，再迁移调用方。
- 当前使用 `select_for_update()` 的状态转换必须改为 `ctx.data.transaction()` 加读取后的
  `expected_version` 更新；相应表必须有 `version` 字段。不得以“最后写入覆盖”替代。
- Secret 只保留 `*_secret_ref` 字段。V3 仓储、审计快照和异常不得读取、返回或记录明文。
- 网络、Secret 删除、Worker 投递和审计均在数据事务提交后执行；WebHook/SSO/OAuth 的
  幂等或消费标记必须与其持久化状态在同一数据事务内。

## 模型与固定仓储操作

| 模型 | 历史 `ScmStore` 操作 | V3 固定访问形状 | 必需过滤 / 排序 / 并发 |
| --- | --- | --- | --- |
| `GiteaUserMapping` | `get_user_mapping`、`save_user_mapping` | 按 `user_id` list/get，幂等 create 或 CAS update | `user_id:eq`；`user_id` 自然唯一；新增 `version`、`idempotency_key` |
| `GiteaObjectMapping` | `get_object_mapping`、`save_object_mapping` | 按 `object_type + local_object_id` 查找、创建或 CAS 更新 | `object_type:eq`、`local_object_id:eq`、`gitea_object_id:eq`；保留两组自然唯一约束；新增技术并发字段 |
| `GiteaTeamMapping` | `get_team_mapping`、`save_team_mapping` | 按 `project_id + role` 查找、创建或 CAS 更新 | `project_id:eq`、`role:eq`；保留组合唯一；新增技术并发字段 |
| `GiteaRepositoryBinding` | get/by-Gitea-id/save/list、Webhook push 更新 | 固定 get/list/create/update；调用方先按唯一业务键查找 | `code_repository_id:eq`、`gitea_repository_id:eq`、`owner_plugin_id:eq`、`project_id:eq`、`state:eq`；排序 `repository_name,created_at`；新增技术幂等字段 |
| `GiteaDesiredMembership` | 保存期望成员、完成/失败同步 | 固定 get/list/create/update；`membership_version` 是领域单调版本 | `project_id:eq`、`user_id:eq`、`membership_version:eq`；以技术 `version` CAS 防止并发回退 |
| `GiteaMembershipOutbox` | enqueue/claim/complete/fail | 固定 get/list/create/update；短事务内 claim、随后事务外调用 Gitea | `idempotency_key:eq`、`state:eq`、`available_at:lte`；排序 `available_at,created_at`；CAS 更新 `state/attempts` |
| `GiteaDeployKeyOutbox` | create/revoke/expire、claim/complete/fail、到期复查 | 到期意图在原生创建前持久化；SDK事务外按仓库/标题/公钥查找并删除；完成的expire意图每30分钟可重新排入，单批最多100项 | `operation:eq`、`state:eq`、`available_at:lte`、`updated_at:lte`；复查按`updated_at,id`排序且CAS更新，不复查create/revoke；查询与排序需使用清单授权 |
| `GiteaWebhookDelivery` | `record_webhook_delivery`、`apply_webhook_delivery` | 按 `delivery_id` 幂等 create，随后同一事务更新 delivery 与 binding | `delivery_id:eq`、`gitea_repository_id:eq`、`event:eq`；payload hash 冲突必须拒绝 |
| `GiteaCredentialGrant` | 创建、读取、撤销标记 | 固定 get/create/update | `id:eq`、`workspace_id:eq`、`project_id:eq`、`user_id:eq`、`owner_plugin_id:eq`；撤销使用 `expected_version` |
| `GiteaOAuthUserGrant` | get/save/rotate/replace | 按 `user_id` get/create/update | `user_id:eq`；保留现有 OAuth 领域 `version` 并映射为仓储 CAS 版本 |
| `GiteaOAuthAuthorizationState` | create/consume/list cleanup/delete | 按 `user_id`、`state_hash` get/list/create/update/delete | `user_id:eq`、`state_hash:eq`、`expires_at:lte`、`consumed_at:is_null`；消费与删除均 CAS，旧 Secret 在提交后删除 |
| `GiteaSsoTicketNonce` | issue/consume/cleanup | create、按 nonce/user/audience 查询、CAS consume、限量 list/delete | `nonce_hash:eq`、`user_id:eq`、`audience:eq`、`consumed_at:is_null`、`expires_at:gt/lte`；排序 `expires_at` |
| `GiteaSsoAssertion` | issue/get/revoke/cleanup | create/get/list/update/delete | `assertion_hash:eq`、`user_id:eq`、`revoked_at:is_null`、`expires_at:gt/lte`；撤销使用技术 CAS |
| `GiteaSsoRevocationWatermark` | 单调推进用户会话撤销水位 | 按 `user_id` 幂等 create 或 CAS update | `user_id:eq`、`revoked_after:is_null/lte/gt`；同一 event 重放幂等，ticket issue/exchange 与水位竞争同一版本 |
| `GiteaStorageScan` | 记录周期核算代次 | 只追加 create，按 generation 读取重放结果 | `generation:eq`、`scan_key:eq`、`status:eq`；generation 与 scan key 均唯一，同代摘要冲突拒绝 |
| `GiteaStorageUsageFact` | 记录 repository/LFS/附件/Package/S3存储 用量 | 只追加 create，按 generation 与 scope 读取 | `generation:eq`、`scope_type:eq`、`scope_id:eq`、`source_type:eq`；代次、scope、source 组合唯一，未知值保持 null 而非写零 |
| `GiteaProjectStorageState` | 保存每个项目最近可信核算视图 | 按 `project_id` 幂等 create 或 CAS update | `project_id:eq`、`generation:eq/gt/gte`、`accounting_status:eq/in`；旧 generation 拒绝，失败只标记 stale 并保留上一份用量 |
| `GiteaStorageGovernanceTask` | 持久化 incomplete/stale 治理重试 | create/list/CAS update | `project_id:eq`、`source_generation:eq`、`state:eq/in`、`available_at:lte`；排序 `available_at,created_at,id`，有限退避与终态 |
| `GiteaProviderBootstrap` | status/create/claim/update/reconcile | get/list/create/update；单例 `provider_key=default` 维持唯一 | `id:eq`、`idempotency_key:eq`、`provider_key:eq`、`state:eq/in`、`updated_at:lte`、`service_token_secret_ref:ne`；排序 `created_at,id` 或 `updated_at,id`；所有状态变更 CAS |

## 事务边界

1. **Webhook 应用**：读取活动 repository binding、按 `delivery_id` 创建/校验 delivery、更新
   binding 的提交哈希和 delivery 的 processed 状态，全部在一次 `ctx.data.transaction()` 内。
2. **成员 Outbox**：claim、complete、fail 分别是短事务；调用 Gitea team API 绝不位于事务内。
3. **OAuth**：授权 state 的替换/消费与用户 grant 的替换必须 CAS；被替换或过期的
   `code_verifier_secret_ref` 在提交后通过 Secret Port 删除。
4. **SSO**：nonce 消费、assertion 撤销和过期清理由固定查询加 CAS/delete 完成，不能依赖
   进程内锁或 Redis；用户撤销水位与 ticket issue/exchange 在同一事务中竞争 CAS 版本。
5. **Provider bootstrap**：单例创建、claim 与状态更新使用数据库唯一约束和 CAS；对 Gitea
   的 bootstrap、token 撤销和 Secret 提升只在提交后由 Worker 执行。
6. **存储核算**：一个 generation 的 scan、usage facts、项目最新状态和治理任务在同一
   `ctx.data.transaction()` 中提交；Gitea/S3存储 网络采集在事务前完成。采集失败只追加 failed
   scan 并把既有状态标记为 stale，不覆盖上一代字节或计数。

## 迁移验收

- `backend/services/store.py` 与其 ORM 集成测试已删除；`backend/repositories.py` 不含
  `.objects`、`get_database()`、`select_for_update()`、`transaction.atomic` 或 Django
  QuerySet 返回值。
- `plugin.yaml` 的 18 个 `database_models` 覆盖本表全部字段和上表列出的最小操作；没有
  `database_access`、`cache_keys` 或 V1 数据权限。
- SCM 插件测试新增 FakeHost V3 流程，至少覆盖 Webhook 重放、成员 Outbox 领取、OAuth/SSO
  消费重放、bootstrap 单例、跨 owner 拒绝、存储 generation 重放/冲突/回退、采集失败保留
  与治理任务收敛；Django 集成测试在符合 `requirements.txt` 的 Django 5.2 运行时复跑。
