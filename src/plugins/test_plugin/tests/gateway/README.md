# 插件网关验收

在仓库根目录运行命令。使用独立的 Compose 项目名和测试环境变量文件，避免复用运行中的数据库、Redis、证书和节点身份。基础编排中的必填变量在选取服务前就会解析。

## 测试上游

```sh
docker compose -p tenon-gateway-test -f docker-compose.yml -f deploy/gateway/compose.acceptance.yml up -d --no-deps test_upstream
docker compose -p tenon-gateway-test -f docker-compose.yml -f deploy/gateway/compose.acceptance.yml exec -T test_upstream python /app/src/plugins/test_plugin/tests/gateway/check_upstream.py
```

默认检查容器内的上游服务。上传 16 MiB 后核对字节数与 SHA-256，按请求 ID 检查接收次数，读取两条 SSE 事件后断开，再检查 WebSocket 文本与二进制回显。上游仅保留最近插入的 4096 个请求 ID 的计数，重启后清空。

## 服务绑定

| 服务 | 入口 | 目标 | 访问条件 |
| --- | --- | --- | --- |
| docs | docs_path | docs_backend，指向 http://test-upstream:19080 | 已登录 |
| preview | apps_zone | owned_endpoint，绑定节点受管端点 | 资源 ID 为当前用户的 user-<用户编号> |

网关 A、B 的节点入口默认分别映射到本机 38441 和 38442 端口。用测试环境签发的身份将节点接入 B，在 A 发起写请求。断开 B 后从上游内网查询 `/count?id=<请求编号>`，已接收的写请求计数应保持为 1。匿名请求和跨用户访问被拒绝后，对应请求计数应为 0。

仅通过上游自检不能证明网关转发、身份校验或节点故障恢复正常。

## 专用 A/B 中继 mTLS 配置

保持现有 Panel 内部 RPC 的 :9443 不变，中继使用独立的 :9444 私网监听。单实例或未启用插件转发时，以下五个变量必须全部为空，中继不会启动；不允许明文回退。

- `GATEWAY_RELAY_ADDR=:9444`：只在可信内部网络监听，不发布到公网。
- `GATEWAY_RELAY_ADVERTISE_ADDR=gateway-a:9444`（B 使用 gateway-b:9444）：该实例必须可被对端解析。
- `GATEWAY_RELAY_CA_CERT_PATH=/run/tenon-relay/ca.crt`、`GATEWAY_RELAY_TLS_CERT_PATH=/run/tenon-relay/tls.crt`、`GATEWAY_RELAY_TLS_KEY_PATH=/run/tenon-relay/tls.key`。
- 专用中继 CA 与 Node CA 分离，实例独立私钥，证书同时具备 serverAuth/clientAuth、公告主机的 DNS SAN，以及唯一 URI SAN `spiffe://tenon/gateway/<GATEWAY_ID>`。不复制或共享实例私钥。
- 宿主只读挂载证书目录。基础编排通过 `GATEWAY_RELAY_TLS_HOST_PATH` 指定单实例目录；验收叠加文件必须提供不同目录 `TENON_GW_ACC_RELAY_A_TLS_HOST_PATH` 与 `TENON_GW_ACC_RELAY_B_TLS_HOST_PATH`。不将证书加入源码、镜像或测试报告。

双网关配置解析时先注入隔离数据和证书目录；`docker compose ... config` 成功并不能取代实际 TLS/节点流验证。部署前先核对各实例已有 mTLS 证书、信任目录及版本，保持旧入口与镜像回退能力；节点不具备新方法则返回不可用，不回落到 Django。

## 工作区真实浏览器验收

工作区插件保留原签名运行时会话交换，同时由注册式网关代理 IDE 和终端的数据面。测试专用入口：

```sh
cd web_develop
NODE_PATH="$PWD/node_modules" node_modules/.bin/playwright test --config ../src/plugins/training/training-workspace/tests/frontend_playwright/registered-gateway-live.config.ts --list
NODE_PATH="$PWD/node_modules" node_modules/.bin/playwright test --config ../src/plugins/training/training-workspace/tests/frontend_playwright/registered-gateway-live.config.ts
```

运行前注入 `TENON_REGISTERED_GATEWAY_TEST_ISOLATED=1`、仅本机隔离的 .test HTTPS URL（`TENON_REGISTERED_GATEWAY_TEST_URL`）、测试登录账号和密码（`TENON_REGISTERED_GATEWAY_TEST_USER`、`TENON_REGISTERED_GATEWAY_TEST_PASSWORD`）、由隔离 runtime fixture 签发的一次性 `TENON_REGISTERED_GATEWAY_TEST_TICKET`、当前工作区 code-server 路由 `TENON_REGISTERED_GATEWAY_TEST_ROUTE`、专属测试 code-server 容器名 `TENON_REGISTERED_GATEWAY_TEST_CODE_CONTAINER`。测试禁止生产 URL，验证匿名访问被拒绝、签名会话交换、真实 WebSocket 双向帧和终端内算术输出；计算结果文件只在该测试容器且验收后清理。它不是从新建项目到工作区分配的完整业务生命周期证明。

## 性能验收边界

测试上游 `/download?size=<bytes>` 使用 64 KiB 分块，最大 64 MiB；`check_upstream.py` 同时验证上传和下载的字节数与哈希。直连及实际跨副本节点测试记录 16/64 MiB 双向、4 并发、P50/P95、容器或进程内存及取消后的活动流归零。报告必须说明同机隔离、实际网关路径、账号、样本数及负载，不把 loopback 吞吐换算成生产 WAN 承诺。

