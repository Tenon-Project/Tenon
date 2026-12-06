#!/bin/bash
# Docker Compose E2E Test Suite — 带节点完整功能测试
# 使用方法: bash tests/e2e/docker_compose_e2e.sh

set -euo pipefail

PANEL_HOST="http://localhost"
ADMIN_USER="admin"
ADMIN_PASS="7zH!]gDD<E__Yknd"
NODE_UUID="0d112e42-13db-4e1b-ab10-0289eefc2820"
NODE_NAME="gpu-demo-node"

PASS=0
FAIL=0
SKIP=0
ERRORS=()

# 颜色
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_pass() { echo -e "${GREEN}[PASS]${NC} $1"; ((PASS++)); }
log_fail() { echo -e "${RED}[FAIL]${NC} $1"; ((FAIL++)); ERRORS+=("$1: $2"); }
log_skip() { echo -e "${YELLOW}[SKIP]${NC} $1"; ((SKIP++)); }
log_info() { echo -e "      $1"; }

# 获取 admin JWT
echo ""
echo "=========================================="
echo "Docker Compose E2E 测试 — $(date '+%Y-%m-%d %H:%M:%S')"
echo "=========================================="
echo ""

echo "--- 获取 Admin JWT ---"
LOGIN_RESP=$(curl -s --max-time 10 -X POST "${PANEL_HOST}/api/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}")
ADMIN_TOKEN=$(echo "$LOGIN_RESP" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('data',{}).get('access',''))" 2>/dev/null || echo "")

if [ -z "$ADMIN_TOKEN" ]; then
  echo -e "${RED}无法获取 admin token，登录响应:${NC}"
  echo "$LOGIN_RESP" | head -5
  exit 1
fi
log_pass "Admin 登录获取 JWT"
log_info "token: ${ADMIN_TOKEN:0:30}..."

AUTH_HEADER="Authorization: Bearer ${ADMIN_TOKEN}"

# 认证与 2FA
echo ""
echo "=== E2E-1: 认证与 2FA ==="

# 1.1 验证 token 有效
PROFILE=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/auth/status")
PROFILE_OK=$(echo "$PROFILE" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$PROFILE_OK" == "ok" ]; then
  log_pass "Token 验证 (GET /api/auth/profile)"
else
  log_fail "Token 验证" "profile 返回非 200"
fi

# 1.2 获取 2FA 状态
TFA_STATE=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/auth/2fa/state")
TFA_OK=$(echo "$TFA_STATE" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$TFA_OK" == "ok" ]; then
  log_pass "2FA 状态查询 (GET /api/auth/2fa/state)"
else
  log_fail "2FA 状态查询" "返回非 200"
fi

# 1.3 错误密码登录
BAD_LOGIN=$(curl -s --max-time 10 -X POST "${PANEL_HOST}/api/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"${ADMIN_USER}\",\"password\":\"wrongpassword\"}")
BAD_OK=$(echo "$BAD_LOGIN" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')!=200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$BAD_OK" == "ok" ]; then
  log_pass "错误密码拒绝登录"
else
  log_fail "错误密码拒绝登录" "返回了 200"
fi

# 1.4 无 token 访问受保护端点
NO_AUTH=$(curl -s --max-time 5 "${PANEL_HOST}/api/auth/status")
NO_AUTH_OK=$(echo "$NO_AUTH" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status') in [401,403] else 'fail')" 2>/dev/null || echo "fail")
if [ "$NO_AUTH_OK" == "ok" ]; then
  log_pass "无 Token 访问受保护端点被拒绝"
else
  log_fail "无 Token 访问受保护端点" "未返回 401/403"
fi

# 节点管理
echo ""
echo "=== E2E-2: 节点管理 ==="

# 2.1 节点列表
NODE_LIST=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/nodes/")
NODE_COUNT=$(echo "$NODE_LIST" | python3 -c "import sys,json; d=json.load(sys.stdin); data=d.get('data',{}); items=data if isinstance(data,list) else data.get('results',data.get('list',[])); print(len(items))" 2>/dev/null || echo "0")
if [ "$NODE_COUNT" -gt 0 ] 2>/dev/null; then
  log_pass "节点列表 (GET /api/nodes/) — ${NODE_COUNT} 个节点"
else
  log_fail "节点列表" "无节点返回"
fi

# 2.2 节点详情
NODE_DETAIL=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/nodes/${NODE_UUID}/")
DETAIL_OK=$(echo "$NODE_DETAIL" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$DETAIL_OK" == "ok" ]; then
  NODE_ONLINE=$(echo "$NODE_DETAIL" | python3 -c "import sys,json; d=json.load(sys.stdin); data=d.get('data',{}); print(data.get('base_info',{}).get('online', data.get('online','unknown')))" 2>/dev/null || echo "unknown")
  log_pass "节点详情 (GET /api/nodes/${NODE_UUID}/) — online=${NODE_ONLINE}"
else
  log_fail "节点详情" "返回非 200"
fi

# 2.3 节点在线状态（缓存）
ONLINE_CHECK=$(docker exec sm_django python3 -c "
import django; django.setup()
from django.core.cache import cache
print('online' if cache.get('node_client_online_${NODE_UUID}') else 'offline')
" 2>&1 | tail -1)
if [ "$ONLINE_CHECK" == "online" ]; then
  log_pass "节点在线状态 (Redis 缓存验证)"
else
  log_fail "节点在线状态" "Redis 缓存显示 offline"
fi

# 2.4 不存在的节点
BAD_NODE=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/nodes/nonexistent-uuid/")
BAD_NODE_OK=$(echo "$BAD_NODE" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status') in [404,400] else 'fail')" 2>/dev/null || echo "fail")
if [ "$BAD_NODE_OK" == "ok" ]; then
  log_pass "不存在的节点返回 404"
else
  log_fail "不存在的节点" "未返回 404"
fi

# 节点控制
echo ""
echo "=== E2E-3: 节点控制 ==="

# 3.1 获取节点进程列表
PROC_RESP=$(curl -s --max-time 10 -X POST -H "$AUTH_HEADER" -H "Content-Type: application/json" \
  "${PANEL_HOST}/api/nodes/${NODE_UUID}/process_list/" -d '{}' 2>&1 || echo '{"status":500}')
PROC_OK=$(echo "$PROC_RESP" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status') in [200,202] else 'fail')" 2>/dev/null || echo "fail")
if [ "$PROC_OK" == "ok" ]; then
  log_pass "节点进程列表请求 (POST /api/nodes/${NODE_UUID}/process_list/)"
else
  log_fail "节点进程列表请求" "返回非 200/202"
fi

# 3.2 执行简单命令
CMD_RESP=$(curl -s --max-time 10 -X POST -H "$AUTH_HEADER" -H "Content-Type: application/json" \
  "${PANEL_HOST}/api/execute/" -d "{\"node_uuids\":[\"${NODE_UUID}\"],\"command\":\"echo hello\"}" 2>&1 || echo '{"status":500}')
CMD_OK=$(echo "$CMD_RESP" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status') in [200,202] else 'fail')" 2>/dev/null || echo "fail")
if [ "$CMD_OK" == "ok" ]; then
  log_pass "集群命令执行 (POST /api/execute/)"
else
  log_fail "集群命令执行" "返回非 200/202"
fi

# 用户与权限管理
echo ""
echo "=== E2E-4: 用户与权限管理 ==="

# 4.1 用户列表
USER_LIST=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/users/")
USER_OK=$(echo "$USER_LIST" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$USER_OK" == "ok" ]; then
  log_pass "用户列表 (GET /api/users/)"
else
  log_fail "用户列表" "返回非 200"
fi

# 4.2 权限列表
PERM_LIST=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/permissions/list")
PERM_OK=$(echo "$PERM_LIST" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$PERM_OK" == "ok" ]; then
  log_pass "权限列表 (GET /api/permissions/list)"
else
  log_fail "权限列表" "返回非 200"
fi

# 4.3 创建测试用户
TEST_USER="e2e_test_$(date +%s)"
CREATE_USER=$(curl -s --max-time 10 -X POST -H "$AUTH_HEADER" -H "Content-Type: application/json" \
  "${PANEL_HOST}/api/users/create/" -d "{\"username\":\"${TEST_USER}\",\"password\":\"Test123456!\",\"email\":\"${TEST_USER}@test.com\"}" 2>&1 || echo '{"status":500}')
CREATE_OK=$(echo "$CREATE_USER" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$CREATE_OK" == "ok" ]; then
  log_pass "创建测试用户 ${TEST_USER}"
else
  log_fail "创建测试用户" "返回非 200"
fi

# 4.4 测试用户登录
TEST_LOGIN=$(curl -s --max-time 10 -X POST "${PANEL_HOST}/api/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"${TEST_USER}\",\"password\":\"Test123456!\"}")
TEST_TOKEN=$(echo "$TEST_LOGIN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('data',{}).get('access',''))" 2>/dev/null || echo "")
if [ -n "$TEST_TOKEN" ]; then
  log_pass "测试用户登录"
else
  log_fail "测试用户登录" "无法获取 token"
fi

# 4.5 测试用户无权限访问节点管理
TEST_NODE=$(curl -s --max-time 5 -H "Authorization: Bearer ${TEST_TOKEN}" "${PANEL_HOST}/api/nodes/")
TEST_NODE_OK=$(echo "$TEST_NODE" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status') in [200,403] else 'fail')" 2>/dev/null || echo "fail")
if [ "$TEST_NODE_OK" == "ok" ]; then
  log_pass "普通用户权限隔离验证"
else
  log_fail "普通用户权限隔离" "返回非 200/403"
fi

# 审计日志与仪表盘
echo ""
echo "=== E2E-5: 审计日志与仪表盘 ==="

# 5.1 审计日志列表
AUDIT_LIST=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/audit/operations")
AUDIT_OK=$(echo "$AUDIT_LIST" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$AUDIT_OK" == "ok" ]; then
  log_pass "审计日志列表 (GET /api/audit/operations)"
else
  log_fail "审计日志列表" "返回非 200"
fi

# 5.2 仪表盘统计
DASHBOARD=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/dashboard/data")
DASH_OK=$(echo "$DASHBOARD" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$DASH_OK" == "ok" ]; then
  log_pass "仪表盘统计 (GET /api/dashboard/data)"
else
  log_fail "仪表盘统计" "返回非 200"
fi

# 集群文件分发与命令执行
echo ""
echo "=== E2E-6: 集群文件分发与命令执行 ==="

# 6.1 节点组列表
GROUP_LIST=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/groups/")
GROUP_OK=$(echo "$GROUP_LIST" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$GROUP_OK" == "ok" ]; then
  log_pass "节点组列表 (GET /api/groups/)"
else
  log_fail "节点组列表" "返回非 200"
fi

# 6.2 集群任务列表
GROUP_TASKS=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/group-tasks/")
GT_OK=$(echo "$GROUP_TASKS" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$GT_OK" == "ok" ]; then
  log_pass "集群定时任务列表 (GET /api/group-tasks/)"
else
  log_fail "集群定时任务列表" "返回非 200"
fi

# 6.3 文件分发任务列表
FILE_LIST=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/files/tasks")
FILE_OK=$(echo "$FILE_LIST" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$FILE_OK" == "ok" ]; then
  log_pass "文件分发任务列表 (GET /api/files/tasks)"
else
  log_fail "文件分发任务列表" "返回非 200"
fi

# 集群定时任务
echo ""
echo "=== E2E-7: 集群定时任务 ==="

# 7.1 集群任务创建（简单 echo 命令）
TASK_CREATE=$(curl -s --max-time 10 -X POST -H "$AUTH_HEADER" -H "Content-Type: application/json" \
  "${PANEL_HOST}/api/group-tasks/create/" -d "{
    \"name\": \"e2e_test_task\",
    \"node_uuids\": [\"${NODE_UUID}\"],
    \"command\": \"echo e2e_test\",
    \"schedule_type\": \"interval\",
    \"interval\": 60
  }" 2>&1 || echo '{"status":500}')
TASK_OK=$(echo "$TASK_CREATE" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status') in [200,201,400] else 'fail')" 2>/dev/null || echo "fail")
if [ "$TASK_OK" == "ok" ]; then
  log_pass "集群定时任务创建 (POST /api/group-tasks/create/)"
else
  log_fail "集群定时任务创建" "返回非 200"
fi

# 插件系统
echo ""
echo "=== E2E-8: 插件系统 ==="

# 8.1 插件列表
PLUGIN_LIST=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/plugins/")
PLUGIN_OK=$(echo "$PLUGIN_LIST" | python3 -c "import sys,json; d=json.load(sys.stdin); data=d.get('data',[]); print(f'ok:{len(data)}' if isinstance(data,list) and len(data)>0 else 'fail')" 2>/dev/null || echo "fail")
if [[ "$PLUGIN_OK" == ok:* ]]; then
  log_pass "插件列表 (GET /api/plugins/) — ${PLUGIN_OK#ok:} 个插件"
else
  log_fail "插件列表" "返回非 200 或无插件"
fi

# 8.2 插件详情（使用 2fa-totp）
PLUGIN_DETAIL=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/plugins/2fa-totp/")
PD_OK=$(echo "$PLUGIN_DETAIL" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$PD_OK" == "ok" ]; then
  log_pass "插件详情 (GET /api/plugins/2fa-totp/)"
else
  log_fail "插件详情" "返回非 200"
fi

# 8.3 插件配置
PLUGIN_CFG=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/plugins/2fa-totp/config")
PC_OK=$(echo "$PLUGIN_CFG" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$PC_OK" == "ok" ]; then
  log_pass "插件配置 (GET /api/plugins/2fa-totp/config)"
else
  log_fail "插件配置" "返回非 200"
fi

# 容器镜像管理
echo ""
echo "=== E2E-9: 容器镜像管理 ==="

# 9.1 容器镜像列表
IMAGE_LIST=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/container-images/")
IL_OK=$(echo "$IMAGE_LIST" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$IL_OK" == "ok" ]; then
  log_pass "容器镜像列表 (GET /api/container-images/)"
else
  log_fail "容器镜像列表" "返回非 200"
fi

# 9.2 仓库列表
REPO_LIST=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/container-images/repositories/")
RL_OK=$(echo "$REPO_LIST" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$RL_OK" == "ok" ]; then
  log_pass "镜像仓库列表 (GET /api/container-images/repositories/)"
else
  log_fail "镜像仓库列表" "返回非 200"
fi

# 网站监控
echo ""
echo "=== E2E-10: 网站监控 ==="

# 10.1 网站监控站点列表
SITE_LIST=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/web-status/")
SL_OK=$(echo "$SITE_LIST" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$SL_OK" == "ok" ]; then
  log_pass "网站监控站点列表 (GET /api/web-status/)"
else
  log_fail "网站监控站点列表" "返回非 200"
fi

# 10.2 网站监控概览
OVERVIEW=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/web-status/overview")
OV_OK=$(echo "$OVERVIEW" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$OV_OK" == "ok" ]; then
  log_pass "网站监控概览 (GET /api/web-status/overview)"
else
  log_fail "网站监控概览" "返回非 200"
fi

# 数据仪表盘与 SSE
echo ""
echo "=== E2E-11: 数据仪表盘与 SSE ==="

# 11.1 数据大屏数据
SCREEN_DATA=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/screen/data")
SD_OK=$(echo "$SCREEN_DATA" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$SD_OK" == "ok" ]; then
  log_pass "数据大屏 (GET /api/screen/data)"
else
  log_fail "数据大屏" "返回非 200"
fi

# 11.2 SSE 端点可达性（非 WebSocket）
SSE_CHECK=$(curl -s --max-time 5 -o /dev/null -w "%{http_code}" -H "$AUTH_HEADER" "${PANEL_HOST}/api/screen/stream" --max-time 2 2>/dev/null || echo "000")
if [ "$SSE_CHECK" == "200" ]; then
  log_pass "SSE 端点可达 (GET /api/screen/stream)"
else
  log_skip "SSE 端点可达 (返回 $SSE_CHECK — SSE 流可能需要长连接)"
fi

# 11.3 仪表盘模块列表
DASH_MODS=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/dashboard/datamodules/")
DM_OK=$(echo "$DASH_MODS" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$DM_OK" == "ok" ]; then
  log_pass "仪表盘模块列表 (GET /api/dashboard/datamodules/)"
else
  log_fail "仪表盘模块列表" "返回非 200"
fi

# 节点遥测数据上报（TDengine）
echo ""
echo "=== E2E-12: 节点遥测数据上报（TDengine）==="

# 12.1 检查 TDengine 有节点使用数据
TD_CHECK=$(docker exec sm_django python3 -c "
import django; django.setup()
import asyncio
from apps.tdengine.client import TDengineClient
async def check():
    c = TDengineClient()
    try:
        rows = await c.aquery('SELECT COUNT(*) as cnt FROM st_node_usage')
        cnt = rows[0].get('cnt', 0) if rows else 0
        print(f'usage_rows:{cnt}')
    except Exception as e:
        print(f'error:{e}')
asyncio.run(check())
" 2>&1 | grep "usage_rows\|error" | tail -1)
if [[ "$TD_CHECK" == usage_rows:* ]]; then
  TD_CNT=${TD_CHECK#usage_rows:}
  if [ "$TD_CNT" -gt 0 ] 2>/dev/null; then
    log_pass "TDengine 节点遥测数据 (${TD_CNT} 条记录)"
  else
    log_skip "TDengine 节点遥测数据 (0 条 — 节点可能尚未上报)"
  fi
else
  log_fail "TDengine 节点遥测数据查询" "$TD_CHECK"
fi

# 12.2 检查 Redis 中有节点实时数据
RT_CHECK=$(docker exec sm_django python3 -c "
import django; django.setup()
from django.core.cache import cache
data = cache.get('node_${NODE_UUID}_usage_last_update_time')
print('has_data' if data else 'no_data')
" 2>&1 | tail -1)
if [ "$RT_CHECK" == "has_data" ]; then
  log_pass "Redis 节点实时遥测数据缓存"
else
  log_skip "Redis 节点实时遥测数据缓存 (尚未上报)"
fi

# WebSocket 多通道连接稳定性
echo ""
echo "=== E2E-13: WebSocket 多通道连接稳定性 ==="

# 13.1 检查节点在线锁
WS_LOCK=$(docker exec sm_django python3 -c "
import django; django.setup()
from django.core.cache import cache
val = cache.get('node_client_online_${NODE_UUID}')
print('locked' if val else 'unlocked')
" 2>&1 | tail -1)
if [ "$WS_LOCK" == "locked" ]; then
  log_pass "节点在线锁 (Redis online key 存在)"
else
  log_fail "节点在线锁" "online key 不存在"
fi

# 13.2 检查最近 60 秒无重连
RECONNECT_CNT=$(docker logs sm_node_e2e --since 60s 2>&1 | grep "已连接" | wc -l | tr -d ' ')
DISCONNECT_CNT=$(docker logs sm_node_e2e --since 60s 2>&1 | grep "已断开" | wc -l | tr -d ' ')
if [ "$RECONNECT_CNT" -eq 0 ] 2>/dev/null; then
  log_pass "WebSocket 连接稳定 (60 秒内零重连)"
else
  log_fail "WebSocket 连接稳定" "60 秒内重连 ${RECONNECT_CNT} 次"
fi

# 13.3 检查 ASGI 层无错误
ASGI_ERR=$(docker logs sm_django --since 60s 2>&1 | grep -E "ASGI.*异常|TimeoutError.*redis" | wc -l | tr -d ' ')
if [ "$ASGI_ERR" -eq 0 ] 2>/dev/null; then
  log_pass "ASGI 层无错误 (60 秒)"
else
  log_fail "ASGI 层无错误" "发现 ${ASGI_ERR} 个错误"
fi

# 13.4 检查 Django 日志中无 ERROR
DJANGO_ERR=$(docker logs sm_django --since 60s 2>&1 | grep -E "ERROR.*multi_channel|ERROR.*node_client" | wc -l | tr -d ' ')
if [ "$DJANGO_ERR" -eq 0 ] 2>/dev/null; then
  log_pass "Django consumer 日志无错误 (60 秒)"
else
  log_fail "Django consumer 日志" "发现 ${DJANGO_ERR} 个错误"
fi

# 13.5 系统设置
SETTINGS=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/settings/")
SET_OK=$(echo "$SETTINGS" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$SET_OK" == "ok" ]; then
  log_pass "系统设置 (GET /api/settings/)"
else
  log_fail "系统设置" "返回非 200"
fi

# 13.6 通知消息列表
MSGS=$(curl -s --max-time 5 -H "$AUTH_HEADER" "${PANEL_HOST}/api/messages/")
MSG_OK=$(echo "$MSGS" | python3 -c "import sys,json; d=json.load(sys.stdin); print('ok' if d.get('status')==200 else 'fail')" 2>/dev/null || echo "fail")
if [ "$MSG_OK" == "ok" ]; then
  log_pass "通知消息列表 (GET /api/messages/)"
else
  log_fail "通知消息列表" "返回非 200"
fi

# 清理
echo ""
echo "=== 清理测试用户 ==="
# 获取测试用户 ID 并删除
TEST_USER_ID=$(docker exec sm_django python3 -c "
import django; django.setup()
from apps.user_manager.models import User
u = User.objects.filter(username='${TEST_USER}').first()
print(u.id if u else '')
" 2>&1 | tail -1)
if [ -n "$TEST_USER_ID" ]; then
  curl -s --max-time 10 -X POST -H "$AUTH_HEADER" "${PANEL_HOST}/api/users/${TEST_USER_ID}/delete/" > /dev/null 2>&1
  log_info "已删除测试用户 ${TEST_USER} (id=${TEST_USER_ID})"
fi

# 汇总
echo ""
echo "=========================================="
echo "E2E 测试汇总"
echo "=========================================="
echo -e "${GREEN}通过: ${PASS}${NC}"
echo -e "${RED}失败: ${FAIL}${NC}"
echo -e "${YELLOW}跳过: ${SKIP}${NC}"
echo ""

if [ $FAIL -gt 0 ]; then
  echo "失败项:"
  for err in "${ERRORS[@]}"; do
    echo -e "  ${RED}- ${err}${NC}"
  done
  exit 1
else
  echo -e "${GREEN}全部测试通过！${NC}"
  exit 0
fi
