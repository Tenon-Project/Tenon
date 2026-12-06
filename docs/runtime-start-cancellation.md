# Runtime 启动取消契约

## 调用

`plugin.ctx.call_capability("runtime.control.cancel_start", payload)`

该能力要求显式 `runtime.control` 权限及可信后台 Worker 调用。HTTP、无调用上下文或仅有读取权限的调用拒绝。没有新增 HTTP 路由。

请求体字段必须恰为：

```json
{
  "resource_id": "00000000-0000-4000-8000-000000000001",
  "request_id": "00000000-0000-4000-8000-000000000002",
  "idempotency_key": "original-start-key"
}
```

两个 ID 必须为规范 UUID；幂等键必须是原 prepare/start 的幂等键，1–128 个 ASCII 字母、数字、冒号、点、下划线或连字符，且以字母或数字开始。调用插件及最终用户身份来自宿主上下文，不接受请求体中的身份、Host、Pool、Lease 或上游地址字段。

## 响应

```json
{
  "resource_id": "00000000-0000-4000-8000-000000000001",
  "request_id": "00000000-0000-4000-8000-000000000002",
  "state": "cancelled",
  "lease_id": null,
  "fencing_epoch": 0,
  "placement_version": 0,
  "forced_with_unsaved_risk": false
}
```

- `cancelled`：原请求已被持久禁止再次分配，且不存在该请求的租约，或其租约已释放。
- `pending`：原请求已被持久禁止再次分配，但原租约的缺席或释放尚未确认。不得据此标记回收完成。
- 有租约时返回其规范 UUID 和正整数 epoch/version；无租约时只允许 `cancelled`、空 lease 和两个整数 0。响应不含物理 Host、网络地址或 Secret。
- `forced_with_unsaved_risk` 来自已记录的停止结果；无租约时必须为 false。已派发或无法确认派发历史的过期运行时通过零宽限缺席回收时保留强制退出风险，不能因本地绑定已清空而擅自改为 false。

## 缺席读取

`plugin.ctx.call_capability("runtime.lease.absence", resource_id)` 要求显式 `runtime.lease.read`，返回且仅返回 `{"resource_id": "…", "absent": true}` 两字段。查询固定为调用插件拥有的资源。只有没有尚未确认释放的租约时 `absent` 才为 true；过期、撤销中或失败但尚未释放的租约仍返回 false。

该读取不执行 Gateway IO，也不是未来状态的承诺；调用方必须结合持久操作归属、事务/CAS和已取消的原请求，拒绝把迟到的缺席响应应用到新启动。原 `runtime.lease.resolve` 仍只返回未过期的有效租约，继续用于认证及续期，不能将其 `active=false` 当作资源已经回收。

## 并发和恢复

原请求通过调用插件、Resource、Request 和原幂等键共同定位。取消不查询资源的最新租约，也不修改其他请求的新租约。

数据库启动围栏与 placement/lease 分配位于同一事务边界；取消先持久化围栏，迟到的 prepare 无法在取消返回后重新分配。派发标记在 Gateway 调用前持久化。只有确认尚未派发的准备租约可以在取消事务内释放；已派发且状态不确定的租约保留容量，由精确 stop 或现有过期租约缺席确认流程释放。历史租约缺少派发围栏时按状态不确定处理，不推断为从未启动。

Gateway IO、Secret 读取和停止请求不在数据库事务内执行。清理失败保留取消围栏，Worker 可以重试；不存在忙等待或请求内轮询。中性 Runtime 的现有 30 秒后台派发继续处理过期租约，只有缺席确认后才释放其分配。

首次取消与注册审计动作 `runtime.start.cancelled` 在同一事务内经现有审计仓储落库，包含调用插件、Resource、Request 与可信 actor。不再通过提交后事件进行首次落库，以免失败后留下无审计的取消事实；审计写入失败时围栏和事务内释放一同回滚。重放不重复记录首次取消审计。Gateway 成功后的围栏检查与租约激活也在同一事务内完成，取消与激活按原围栏串行。

启用前需要应用 `runtime.0003_runtime_start_fence`。调用插件应在 prepare 前持久化原请求，并为失败/取消操作持久化清理进度；不能只依靠内存中的 prepare 响应。
