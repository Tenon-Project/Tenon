# 仪表盘自定义组件开发指南

## 概述

仪表盘系统支持两种类型的模块：

1. **通用组件** - 使用系统内置的卡片、表格、列表等样式
2. **自定义组件** - 使用 Vue 组件实现完全自定义的显示效果

## 通用组件 vs 自定义组件

| 特性 | 通用组件 | 自定义组件 |
|-----|---------|-----------|
| 开发难度 | 低 | 中 |
| 显示效果 | 标准化 | 完全自定义 |
| 适用场景 | 数据列表、简单统计 | 复杂图表、特殊布局 |
| 维护成本 | 低 | 中 |

## 现有模块分析

### 系统内置模块

| 模块 | 数据源 | 当前样式 | 建议改进 | 优先级 |
|-----|-------|---------|---------|-------|
| `builtin.node_overview` | `dashboard.node_overview` | 指标组/卡片 | 环形图+状态卡片 | 高 |
| `builtin.quick_stats` | `dashboard.quick_stats` | 指标组/列表 | 带图标的关注项面板 | 高 |
| `builtin.node_list` | `dashboard.node_list` | 表格/列表 | 节点状态卡片网格 | 中 |
| `builtin.statistics` | `dashboard.statistics` | 折线图/详细 | 保持现状 | - |
| `builtin.messages` | `dashboard.messages` | 表格/列表 | 消息预览卡片 | 低 |
| `builtin.recent_events` | `dashboard.recent_events` | 表格/列表 | 事件时间线 | 中 |
| `builtin.audit_heatmap` | `dashboard.audit_heatmap` | 热力图/详细 | 更美观的热力图 | 中 |
| `builtin.cluster_distribution` | `dashboard.cluster_distribution` | 分布图/列表 | 交互式饼图 | 中 |
| `builtin.arch_distribution` | `dashboard.arch_distribution` | 分布图/列表 | 交互式饼图 | 中 |

### 网站监控模块 (已实现自定义组件)

| 模块 | 数据源 | 组件路径 | 状态 |
|-----|-------|---------|-----|
| `builtin.web_status` | `web_status.overview` | `web_status/WebStatusOverview.vue` | ✅ 已完成 |
| `builtin.web_incidents` | `web_status.incidents` | 通用组件 | - |
| `builtin.web_uptime_rank` | `web_status.uptime_rank` | 通用组件 | - |
| `builtin.web_endpoint_status` | `web_status.endpoint_status` | 通用组件 | - |

### 潜在可添加的模块

| 模块 | App | 数据源建议 | 说明 |
|-----|-----|-----------|------|
| 节点性能概览 | `node_manager` | `node_manager.performance` | CPU/内存/网络实时图表 |
| 告警趋势 | `node_manager` | `node_manager.alarm_trend` | 告警统计折线图 |
| 集群任务状态 | `group.group_task` | `group_task.status` | 任务执行状态面板 |
| 用户活跃度 | `user_manager` | `user_manager.activity` | 用户登录/操作统计 |
| 审计日志流 | `audit` | `audit.log_stream` | 实时日志滚动面板 |
| 消息通知 | `message` | `message.notifications` | 通知中心面板 |

## 通用组件注册

适用于简单的数据展示场景，系统会根据字段定义自动渲染。

```python
# apps/my_app/dashboard.py
from apps.dashboard.hooks import register_dashboard_components

def my_data_provider(request, config, source):
    """数据提供函数"""
    return {
        "summary": {"total": 100, "active": 80},
        "items": [...]
    }

def register_dashboard():
    register_dashboard_components(
        source_key="my_app.stats",
        title="我的统计",
        icon="mdi-chart-line",
        color="primary",
        fields=[
            {"key": "total", "label": "总数", "valueType": "number"},
            {"key": "active", "label": "活跃", "valueType": "number"},
        ],
        provider=my_data_provider,
        category="my_app",
    )
```

### 支持的显示模式

| 模式 | 说明 | 适用场景 |
|-----|------|---------|
| `card` | 卡片 | 简单数据展示 |
| `metric` | 指标组 | 多个数值统计 |
| `list` | 列表 | 项目列表 |
| `table` | 表格 | 详细数据表 |
| `chart` | 折线图 | 趋势数据 |
| `compact` | 简略 | 紧凑显示 |
| `detail` | 详细 | 完整信息 |
| `custom` | 自定义 | 自定义组件 |

## 自定义组件注册

适用于需要特殊显示效果的场景。

### 步骤 1: 创建 Vue 组件

在 `web_develop/src/components/dashboard/modules/` 目录下创建组件：

```
src/components/dashboard/modules/
├── web_status/
│   └── WebStatusOverview.vue    # 网站监控概览
├── node_manager/
│   └── PerformanceOverview.vue  # 节点性能概览
├── my_app/
│   └── CustomChart.vue          # 自定义图表
└── ...
```

**组件模板：**

```vue
<!-- src/components/dashboard/modules/my_app/CustomChart.vue -->
<script>
import { defineComponent } from 'vue'

export default defineComponent({
  name: 'CustomChart',
  props: {
    // 仪表盘布局信息
    dashboardLayout: {
      type: Object,
      required: true,
    },
    // 模块定义
    dashboardModule: {
      type: Object,
      required: true,
    },
    // 数据源返回的数据
    dashboardData: {
      type: Object,
      default: () => ({}),
    },
    // 当前显示模式
    dashboardDisplayMode: {
      type: String,
      default: 'custom',
    },
  },
  computed: {
    // 获取数据
    summary() {
      return this.dashboardData?.summary || {}
    },
    items() {
      return this.dashboardData?.items || []
    },
  },
  methods: {
    // 自定义方法
  },
})
</script>

<template>
  <div class="custom-chart">
    <!-- 自定义内容 -->
    <div class="stat-value">{{ summary.total }}</div>
  </div>
</template>

<style scoped>
.custom-chart {
  height: 100%;
  display: flex;
  flex-direction: column;
}
</style>
```

### 步骤 2: 注册自定义组件

在模块的 `dashboard.py` 中使用 `register_custom_dashboard_module`：

```python
# apps/my_app/dashboard.py
from apps.dashboard.hooks import register_custom_dashboard_module

def my_data_provider(request, config, source):
    return {
        "summary": {"total": 100},
        "items": [...]
    }

def register_dashboard():
    register_custom_dashboard_module(
        module_type="my_app.custom_chart",
        title="自定义图表",
        icon="mdi-chart-line",
        color="primary",
        category="my_app",
        component_path="my_app/CustomChart",  # Vue 组件路径
        provider=my_data_provider,            # 数据提供函数
        source_key="my_app.stats",            # 数据源 key
        fields=[                              # 数据源字段定义
            {"key": "total", "label": "总数", "valueType": "number"},
        ],
        permission="viewMyApp",
        layout_constraints={
            "minW": 4, "minH": 3,
            "maxW": 12, "maxH": 10,
            "defaultW": 6, "defaultH": 4,
        },
    )
```

### 步骤 3: 在 apps.py 中调用注册

```python
# apps/my_app/apps.py
from django.apps import AppConfig

class MyAppConfig(AppConfig):
    name = 'apps.my_app'

    def ready(self):
        self._register_dashboard()

    def _register_dashboard(self):
        try:
            from apps.my_app.dashboard import register_dashboard
            register_dashboard()
        except Exception as e:
            from util.logger import Log
            Log.warning(f"MyApp: 注册仪表盘组件失败: {e}")
```

## 插件开发

插件也可以注册自定义仪表盘组件。以下示例以外置插件 `plugins/my_plugin/` 为例；内置插件的对应路径位于 `src/plugins/<组>/<插件 id>/`（或平铺 `src/plugins/<插件 id>/`）。

### 方式 1: 使用 register_dashboard_module

```python
# plugins/my_plugin/backend/__init__.py
from apps.plugin.base import BasePlugin

class MyPlugin(BasePlugin):
    plugin_id = 'my_plugin'

    def on_load(self):
        # 注册自定义仪表盘模块
        self.register_dashboard_module(
            module_type='my_plugin.custom_widget',
            component_name='CustomWidget',        # 组件名称
            entry_file='dashboard/CustomWidget.vue',  # 入口文件
            title='自定义组件',
            icon='mdi-chart-line',
            color='primary',
            category='my_plugin',
        )
```

### 方式 2: 使用 register_frontend_component

```python
def on_load(self):
    self.register_frontend_component(
        component_name='MyDashboard',
        component_type='dashboard',           # 类型为 dashboard
        entry_file='dashboard/MyDashboard.vue',
        title='我的仪表盘',
        icon='mdi-view-dashboard',
        dashboard={
            'module_type': 'my_plugin.dashboard',
            'category': 'my_plugin',
        },
    )
```

### 插件组件路径

插件的 Vue 组件放在插件目录的 `frontend/` 下：

```
plugins/my_plugin/
├── backend/
│   └── __init__.py
├── frontend/
│   └── dashboard/
│       └── CustomWidget.vue    # 仪表盘组件
└── manifest.json
```

## API 参考

### register_dashboard_components

注册使用通用显示组件的模块。

```python
register_dashboard_components(
    source_key: str,           # 数据源唯一标识
    title: str,                # 显示标题
    icon: str,                 # MDI 图标
    color: str,                # 主题颜色
    fields: list,              # 字段定义列表
    provider: Callable,        # 数据提供函数
    module_type: str = None,   # 模块类型
    category: str = "custom",  # 分类
    display_modes: list = None,# 显示模式列表
    layout_constraints: dict = None,  # 布局约束
    permission: str = "",      # 所需权限
    default_limit: int = 6,    # 默认数据限制
)
```

### register_custom_dashboard_module

注册使用自定义 Vue 组件的模块。

```python
register_custom_dashboard_module(
    module_type: str,          # 模块类型唯一标识
    title: str,                # 显示标题
    icon: str,                 # MDI 图标
    color: str,                # 主题颜色
    category: str,             # 分类
    component_path: str,       # Vue 组件路径
    provider: Callable = None, # 数据提供函数
    source_key: str = None,    # 数据源 key
    fields: list = None,       # 字段定义列表
    permission: str = "",      # 所需权限
    layout_constraints: dict = None,  # 布局约束
    props: dict = None,        # 传递给组件的额外属性
)
```

### 字段定义

```python
{
    "key": "field_name",       # 字段标识
    "label": "显示名称",        # 显示标签
    "icon": "mdi-icon-name",   # MDI 图标
    "color": "primary",        # 主题颜色
    "valueType": "number",     # 值类型: text, number, boolean, status, datetime, series
    "unit": "ms",              # 单位
    "sortable": True,          # 是否可排序
    "width": "auto",           # 列宽: auto, narrow, normal, wide
}
```

### 布局约束

```python
{
    "minW": 4,    # 最小宽度 (1-12)
    "minH": 3,    # 最小高度 (1-96)
    "maxW": 12,   # 最大宽度
    "maxH": 10,   # 最大高度
    "defaultW": 6, # 默认宽度
    "defaultH": 4, # 默认高度
}
```

### 数据提供函数

```python
def my_provider(request, config, source):
    """
    Args:
        request: Django HttpRequest
        config: 模块配置 (包含 fields, filters, sortBy, limit 等)
        source: 数据源定义
    
    Returns:
        dict: {
            "summary": {...},  # 摘要数据
            "items": [...]     # 列表数据
        }
    """
    return {
        "summary": {"total": 100},
        "items": [...]
    }
```

## 组件 Props

自定义组件会收到以下 props：

| Prop | 类型 | 说明 |
|-----|------|------|
| `dashboardLayout` | Object | 仪表盘布局信息 (x, y, w, h 等) |
| `dashboardModule` | Object | 模块定义 (moduleType, presentation 等) |
| `dashboardData` | Object | 数据源返回的数据 |
| `dashboardDisplayMode` | String | 当前显示模式 |

## 最佳实践

1. **选择合适的类型**
   - 简单数据展示 → 使用通用组件
   - 复杂图表/特殊布局 → 使用自定义组件

2. **组件设计原则**
   - 保持响应式设计
   - 处理空数据状态
   - 使用项目主题色

3. **性能优化**
   - 避免在组件中进行复杂计算
   - 使用 computed 缓存数据
   - 大数据列表使用虚拟滚动

4. **错误处理**
   - 组件应处理数据加载失败的情况
   - 显示友好的错误提示

## 快速开始示例

### 示例 1: 节点性能概览 (自定义组件)

```python
# apps/node_manager/dashboard.py
from apps.dashboard.hooks import register_custom_dashboard_module
from django.core.cache import cache

def node_performance_provider(request, config, source):
    from apps.node_manager.models import Node, Node_BaseInfo
    
    nodes = Node.objects.filter(nodebaseinfo__online=True)[:10]
    items = []
    for node in nodes:
        usage = cache.get(f'NodeUsageData_{node.uuid}', {})
        items.append({
            'name': node.name,
            'uuid': str(node.uuid),
            'cpu': usage.get('cpu_usage', 0),
            'memory': usage.get('memory_used', 0),
        })
    
    return {
        'summary': {'online_count': len(items)},
        'items': items,
    }

def register_dashboard():
    register_custom_dashboard_module(
        module_type='node_manager.performance',
        title='节点性能概览',
        icon='mdi-chart-areaspline',
        color='primary',
        category='node',
        component_path='node_manager/PerformanceOverview',
        provider=node_performance_provider,
        source_key='node_manager.performance',
        fields=[
            {'key': 'name', 'label': '节点', 'valueType': 'text'},
            {'key': 'cpu', 'label': 'CPU', 'valueType': 'number'},
            {'key': 'memory', 'label': '内存', 'valueType': 'number'},
        ],
        permission='viewAllNode',
    )
```

```vue
<!-- src/components/dashboard/modules/node_manager/PerformanceOverview.vue -->
<template>
  <div class="performance-overview">
    <div class="summary">
      <span>在线节点: {{ summary.online_count }}</span>
    </div>
    <div class="node-list">
      <div v-for="node in items" :key="node.uuid" class="node-item">
        <span class="name">{{ node.name }}</span>
        <div class="bars">
          <div class="bar">
            <span>CPU</span>
            <v-progress-linear :model-value="node.cpu" color="primary" />
          </div>
          <div class="bar">
            <span>内存</span>
            <v-progress-linear :model-value="node.memory" color="success" />
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script>
export default {
  name: 'PerformanceOverview',
  props: {
    dashboardData: Object,
  },
  computed: {
    summary() { return this.dashboardData?.summary || {} },
    items() { return this.dashboardData?.items || [] },
  },
}
</script>
```
