# LP 权限系统验收

日期：2026-12-02，最终收尾复验于 2026-12-03。范围为权限系统重构及后续复查修复，不包含工作区并行进行的存储、Training、UPS、Node 和宿主进程功能。

## 功能矩阵

| 功能 | 模型与服务 | API、页面与入口 | 权限、审计与验证 |
| --- | --- | --- | --- |
| 权限组与继承 | PermissionGroup、GroupInheritance、GroupPermissionNode；共同图锁、修订与事务回滚 | `/api/permissions/groups`、组详情、nodes、parents；系统管理中的角色管理 | 权重与有效权限子集限制、禁止自提权、循环继承拒绝；服务测试和浏览器创建/编辑/刷新恢复 |
| 用户多组与直授 | UserGroupMembership、UserPermissionNode、UserPermissionRevision；最终状态校验 | `/api/permissions/users/{id}` 及 groups、nodes；用户权限弹窗 | 普通用户、自修改、跨作用域、过期边界与旧修订检查；用户级联删除和直接撤权回归 |
| 权限求值与排查 | 三态、通配符、上下文、组权重、继承和动态到期；组图与用户修订一致读取 | `/api/permissions/check`、权限排查页、HTTP/WS/Agent 共用鉴权 | 显式拒绝优先；目录外精确规则、未来备用路径和多作用域回归 |
| 晋升轨道 | PermissionTrack、PermissionTrackStep；共同锁与用户修订 | tracks、promote、demote；专业模式轨道面板 | 禁用步骤不参与选步且旧成员被清理；重新启用不会恢复双等级成员 |
| 缓存与插件目录 | 主库版本与业务同事务递增；Redis 失败登记恢复状态 | 宿主鉴权、插件有效清单同步 | 两独立进程与真实 Redis 故障；仅移除插件权限时目录失效、回滚保持原目录 |
| 初始化与升级 | 0015 冻结映射并保留旧 ID/外键；0018 完成标记；0020 修订模型；增量种子同步 | 安装、启动同步、迁移命令和 admin CLI | 带数据 SQLite 升级、停用旧授权不复活、迁移文件纳管检查 |
| CLI 与清理 | CLI 写入共同图锁与行锁并推进修订；过期清理有界批处理 | admin CLI；`permission.cleanup_expired` 定时任务 | CLI 撤权后旧 Web 草稿 409、回滚、预览、保护条件；PostgreSQL 两事务竞争实测 |
| 编辑器与移动布局 | 加载/保存会话隔离、加载期间禁止编辑、重复提交防护 | 组/用户弹窗、父组到期预览与重试；桌面、移动端、暗色模式 | 迟到成功/409、失败重试、备用拒绝、四语言、移动长名称及表格内横向操作回归 |

写入审计沿用宿主审计发布器，在事务提交后记录；未建立插件专属旁路或前端模拟业务状态。

## 自动化测试

后端命令均使用 `DJANGO_SETTINGS_MODULE=Tenon.settings DEBUG=True SKIP_READY_DB_ACCESS=1`。

| 实际命令 | 结果 |
| --- | --- |
| `python3 -m pytest src/tests/security/test_lp_permission_security_and_cache.py src/apps/plugin/tests/security/test_definition_sync_cache.py src/tests/integration/migrations/test_permission_migration.py src/tests/unit/permission_manager/test_permission_cache_invalidation.py -q` | 74 passed，10 subtests passed；无失败、跳过或 pytest warnings；正常退出 |
| `python3 -m pytest src/apps/command_tool/tests.py src/tests/integration/api/test_management_commands.py -q` | 45 passed；无失败、跳过或 pytest warnings；正常退出 |
| `python3 -m pytest src/apps/permission_manager/tests.py src/apps/permission_manager/test_lp_engine.py src/apps/user_manager/tests.py src/apps/user_manager/tests src/tests/security/test_privilege_escalation_admin_guard.py src/tests/security/test_disable_user_cascade.py src/tests/unit/test_user_manager_hardening.py src/tests/unit/test_user_manager_api.py src/tests/integration/api/test_permission_api.py src/tests/integration/api/test_command_execution_features.py src/tests/plugin/test_devtools_api.py src/apps/agent/tests/security/test_agent_configuration.py src/apps/group/group_task/tests.py src/apps/group/manager/tests.py -q` | 439 passed，4 subtests passed，1 failed：UPS 清单缺日文权限标签；未跳过或修改断言 |
| `npm run type-check` | 通过 |
| `npx vitest run src/components/permission/PermissionEditorDialogs.test.ts src/i18n/localeParity.test.ts src/shared/auth/permissionEditor.test.ts src/shared/api/permission.test.ts src/layouts/admin/permission_group_layout.test.ts` | 5 文件、65 passed；无失败或跳过 |
| `npx playwright test tests/e2e/permission-presets.spec.ts --reporter=list` | 4 passed；API fixture 浏览器测试，包含移动长名称与操作可达、两视口预设保存、父规则到期失败后重试 |
| `npm run test:run -- --reporter=json --outputFile=/tmp/sm-lp-final-vitest.json` | 596 文件；3753 passed / 24 failed / 0 skipped，未通过；JSON 中嵌套 suite 计数不作为文件数 |

独立只读审查从需求完整性、逻辑正确性、边界情况、代码质量、测试覆盖和实际运行证据六方面核验，结论为本次修复范围 PASS。审查员独立执行新增后端 6 项及 8 个 subtests、前端组件/i18n 16 项，均通过；未把实现方的结果冒称为自己重复执行。

## 真实服务与浏览器

- 隔离 SQLite、独立 Redis 空间和真实 Django HTTP 服务：通过登录表单完成管理员创建、编辑、预设应用、列表刷新恢复；普通用户直接访问受限 URL 跳转 403。桌面、390px 移动布局及暗色截图已视觉复核。
- 独立 HTTP 客户端按公钥加密密码登录：普通用户列表/排查/写入均 403，未知字段 400，不存在资源 404，有效修订写入 200，旧修订 409，最终名称和描述未被非法修改。8 项断言通过。
- 两独立后端进程：读进程连接真实 Redis 并预热允许结果；写进程连接不可达 Redis，撤权仍提交；原读进程立即得到拒绝。写侧保留实际连接失败、set/delete 失败和恢复状态登记日志。
- 独立 PostgreSQL 15 容器：CLI 撤权事务持锁，另一连接的 Web 保存等待共同图锁；通过 `pg_blocking_pids()` 确认真实阻塞。撤权提交后旧草稿返回 409，权限节点仍被删除，组修订已递增。

## 发布检查与限制

- Django check：0 issues；`makemigrations --check --dry-run permission_manager`：无待生成迁移。
- `check_plugin_boundaries.py`、`check_architecture.py plugin-boundary`：通过；`check_plugin_sandbox.py`：34 个插件扫描通过。
- `check_migrations_shipped.py --require-submodules --json`：419 个迁移均已纳管，无缺失或未检查子模块。0020 已存在于当前提交链。
- 最终完整前端套件为 3753 passed / 24 failed / 0 skipped，9 个文件未通过。随后原样重跑全部 9 文件得到 78 passed / 4 failed，3 文件仍失败：Node control 存储目录多出 `storage`、Node 实现加载 15 秒超时、Training README 和项目代码页挂载各 5 秒超时。其它插件加载、SDK 和 Agent 组件失败在定向重跑未复现；未将它们直接判为环境问题。最终全量中的权限相关测试文件均通过。
- 工具配置警告来源：npm 用户配置 `store-dir`、Vite 对未来 native config loader 的提示、测试进程同时设置 NO_COLOR/FORCE_COLOR。最终完整前端日志另有 3 次 ECONNRESET，来自 Node HTTP 客户端 socket 关闭回调，尚未定位到具体测试；均未通过屏蔽日志或关闭警告隐藏。
- 本次验证覆盖关键权限链路，并非所有管理员/普通用户、大数据量及故障恢复场景的完整验收。尚未实测 PostgreSQL 过期清理与并发续期、所有部署形态或生产升级。
- 已执行旧版 0015/0016 且旧表已删除的历史环境，需要部署前清点数据；修改迁移文件不会自动恢复已经丢失的数据。
- 其它工作区改动保留，不属于本次提交。全仓测试尚未全绿，不据此宣称可无条件发布。

最终 9 个失败文件的定向复跑命令：

```bash
npx vitest run \
  src/scripts/plugins/runtimeLoader.test.ts \
  src/shared/plugin-sdk/index.test.ts \
  src/components/agent/assistant-ui/session-menu-behavior.test.ts \
  src/modules/nodes/node-control/operations/registry.test.ts \
  src/views/agent/components/tools/ToolCallRenderer.test.ts \
  ../src/plugins/training/training-core/tests/security/projectWorkspaceEntry.spec.ts \
  ../src/plugins/training/training-core/tests/frontend_vitest/unit/CodeWorkspaceEnhancements.spec.ts \
  ../src/plugins/training/training-core/tests/frontend_vitest/unit/ProjectCodeWorkspaceMount.spec.ts \
  ../src/plugins/training/training-core/tests/frontend_vitest/unit/TrainingPluginRuntimeCompile.spec.ts
```
