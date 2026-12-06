# 插件审批决定契约

`ctx.approval_review` 通过中性的 `approval_review` 系统服务读取及提交绑定业务对象的审批。插件必须在清单 `system_services` 声明 `decision.read`、`decision.submit` 的用途。它不提供宿主 ORM、审批人覆盖参数或绕过审批策略的入口。

## 请求与响应

- `ApprovalReviewScope`：规范审批 UUID、操作、资源、规范项目 UUID、原请求者 ID。操作最长64字符、资源最长255字符，拒绝控制字符。
- `ApprovalReviewRequest`：scope、精确 bool 决定、最长2000字符备注；不接受未知字段。
- `ApprovalReviewDecision`：审批 UUID、真实状态、真实处理人 ID、处理备注。状态为 pending/approved/rejected/expired/cancelled。

`get_decision(scope)` 只读。`decide(request)` 从可信调用身份获取最终用户，校验 `approval.review` 后调用宿主原审批服务；自审批限制、待决审批人、多人票数、二次验证和过期策略全部保留。

## 资源与身份边界

SDK创建审批时从宿主 invocation 注入内部来源标记，禁止插件自行提供。重复 token 在预读与创建返回后均核对实际存储记录的操作、资源、请求者和完整上下文；返回实际终态，不能将并发复用的异资源请求当作本次审批。

读取和写入均校验来源插件、项目调用范围、操作、资源及原请求者。历史无来源记录只允许原请求者或原审批人读取终态，不能通过本服务投票。对领域资源的访问授权仍由插件完成。

决定在宿主事务内锁定审批记录并执行，写后异常整体回滚。服务分发记录当前最终用户的审计；原审批审计与提交后Hook继续生效。终态重复决定不产生新投票。

宿主审批与插件业务事务分别提交；调用方应先保存待审批意图，再根据已确认的宿主事实在原业务事务内完成状态、处理人和事件。宿主已完成而本地失败时，仅恢复未消费的本地意图；已消费的批准不得用于后续转换。

## 验证

`apps/core/approval/tests/test_plugin_review.py` 验证身份、声明、作用域、非法类型、多人、二次验证、过期、事务回滚、审计、同键竞争和真实终态回执。插件自己的领域及HTTP测试保存在各插件内。
