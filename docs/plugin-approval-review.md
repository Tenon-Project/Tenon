# 插件委托审批契约

插件需要最终用户确认或团队审批自己的敏感操作时，使用 `ctx.approval_execution`。
该客户端通过宿主中性的 `approval_execution` 系统服务登记委托，审批生命周期由
Guard 的 `plugin.delegated.execute` 类型承接；插件不得读写宿主审批表，也不得
自行决定审批人。

## 请求与响应

- `ApprovalExecutionRequest`：运行、工具调用、插件、Hook、操作、系统服务/操作、
  规范 payload 摘要与是否需要二次验证。未知字段和未规范化的 payload 一律拒绝。
- `ApprovalExecutionDecisionRequest`：审批 UUID、精确 bool 决定、可选的二次验证
  码与方法；插件不能自报“已验证”。
- `ApprovalExecutionDecision`：审批 UUID、公开状态（pending/approved/rejected）
  与是否完成二次验证。

`request` 发起或复用同一幂等键的委托；`decide` 以可信调用身份中的最终用户投票；
`bind` 只在 Guard 记录已批准且 payload 指纹一致时把绑定注入执行上下文。宿主在
进入上下文前和真正执行前各校验一次，避免决定/过期竞态放行。

## 资源与身份边界

- 调用身份来自宿主 invocation，插件不能替换最终用户、审批人或所属插件。
- 委托 payload 摘要覆盖操作与参数；摘要不一致、审批属于其他插件或请求者不匹配
  时拒绝绑定。
- `requires_step_up` 由调用方声明，二次验证由宿主按真实用户事实校验；插件不能
  通过请求参数绕过。
- 审批状态与最终结果只读自 Guard；插件不能直接修改状态或伪造终态。

## 验证

`src/tests/security/plugin/test_approval_execution_delegation.py`、
`src/tests/security/test_node_install_approval_delegation.py` 与
`src/plugins/install-repair-agent/tests/integration/test_approved_repair_flow.py`
覆盖身份绑定、作用域、非法类型、二次验证、幂等竞争、真实终态与消费标记。
