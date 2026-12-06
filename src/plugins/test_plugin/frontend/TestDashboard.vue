<template>
  <div class="test-plugin-dashboard">
    <div class="test-plugin-dashboard__toolbar">
      <h2>{{ title }}</h2>
    </div>
    <div class="test-sections">
      <section class="test-section">
        <h3>生命周期测试</h3>
        <div class="test-section__actions">
          <v-btn size="small" variant="tonal" color="primary" @click="testLifecycle">运行生命周期测试</v-btn>
        </div>
        <pre v-if="lifecycleResult">{{ lifecycleResult }}</pre>
      </section>
      <section class="test-section">
        <h3>事件测试</h3>
        <div class="test-section__actions">
          <v-btn size="small" variant="tonal" color="primary" @click="testEvent('success')">成功事件</v-btn>
          <v-btn size="small" variant="tonal" color="error" @click="testEvent('error')">错误事件</v-btn>
          <v-btn size="small" variant="tonal" color="warning" @click="testEvent('slow')">慢事件</v-btn>
          <v-btn size="small" variant="tonal" @click="testEvent('data')">数据事件</v-btn>
          <v-btn size="small" variant="outlined" @click="getEventLog">获取事件日志</v-btn>
        </div>
        <pre v-if="eventResult">{{ eventResult }}</pre>
      </section>
      <section class="test-section">
        <h3>沙箱测试</h3>
        <div class="test-section__actions">
          <v-btn size="small" variant="tonal" @click="testSandbox('file_write')">文件写入</v-btn>
          <v-btn size="small" variant="tonal" @click="testSandbox('file_read_outside')">目录外文件读取</v-btn>
          <v-btn size="small" variant="tonal" @click="testSandbox('cache_test')">缓存测试</v-btn>
          <v-btn size="small" variant="tonal" @click="testSandbox('db_read')">数据库读取</v-btn>
          <v-btn size="small" variant="tonal" @click="testSandbox('import_blocked')">导入限制</v-btn>
        </div>
        <pre v-if="sandboxResult">{{ sandboxResult }}</pre>
      </section>
      <section class="test-section">
        <h3>Data 测试</h3>
        <div class="test-section__actions">
          <v-btn size="small" variant="tonal" color="primary" @click="testDataSet">设置结果</v-btn>
          <v-btn size="small" variant="tonal" @click="testDataGet">获取结果</v-btn>
          <v-btn size="small" variant="tonal" @click="testDataGetAll">获取全部</v-btn>
          <v-btn size="small" variant="outlined" color="error" @click="testDataReset">重置</v-btn>
        </div>
        <pre v-if="dataResult">{{ dataResult }}</pre>
      </section>
      <section class="test-section">
        <h3>权限测试</h3>
        <div class="test-section__actions">
          <v-btn size="small" variant="tonal" color="primary" @click="testPermissions">检查权限</v-btn>
        </div>
        <pre v-if="permissionResult">{{ permissionResult }}</pre>
      </section>
      <section class="test-section">
        <h3>插件状态</h3>
        <div class="test-section__actions">
          <v-btn size="small" variant="tonal" color="primary" @click="getStatus">获取状态</v-btn>
        </div>
        <pre v-if="statusResult">{{ statusResult }}</pre>
      </section>
    </div>
  </div>
</template>

<script>
export default {
  name: 'TestDashboard',
  inject: ['httpClient'],
  props: {
    title: {
      type: String,
      default: '插件系统测试面板'
    }
  },
  data() {
    return {
      lifecycleResult: '',
      eventResult: '',
      sandboxResult: '',
      dataResult: '',
      permissionResult: '',
      statusResult: ''
    }
  },
  methods: {
    pluginHttp() {
      if (!this.httpClient || typeof this.httpClient.get !== 'function' || typeof this.httpClient.post !== 'function') {
        throw new Error('插件 HTTP 客户端不可用')
      }
      return this.httpClient
    },
    async testLifecycle() {
      try {
        const res = await this.pluginHttp().get('/test/lifecycle')
        this.lifecycleResult = JSON.stringify(res.data, null, 2)
      } catch (e) {
        this.lifecycleResult = `错误: ${e.message}`
      }
    },
    async testEvent(type) {
      try {
        const res = await this.pluginHttp().post('/test/events', { test: `publish_${type}` })
        this.eventResult = JSON.stringify(res.data, null, 2)
      } catch (e) {
        this.eventResult = `错误: ${e.message}`
      }
    },
    async getEventLog() {
      try {
        const res = await this.pluginHttp().post('/test/events', { test: 'get_log' })
        this.eventResult = JSON.stringify(res.data, null, 2)
      } catch (e) {
        this.eventResult = `错误: ${e.message}`
      }
    },
    async testSandbox(type) {
      try {
        const res = await this.pluginHttp().post('/test/sandbox', { test: type })
        this.sandboxResult = JSON.stringify(res.data, null, 2)
      } catch (e) {
        this.sandboxResult = `错误: ${e.message}`
      }
    },
    async testDataSet() {
      try {
        const key = `test-${Date.now()}`
        const res = await this.pluginHttp().post('/test/data', {
          action: 'set_result',
          key,
          value: { timestamp: Date.now(), source: 'frontend' }
        })
        this.dataResult = JSON.stringify(res.data, null, 2)
      } catch (e) {
        this.dataResult = `错误: ${e.message}`
      }
    },
    async testDataGet() {
      try {
        const key = prompt('输入要查询的 key：', 'test-key')
        if (!key) return
        const res = await this.pluginHttp().post('/test/data', {
          action: 'get_result',
          key
        })
        this.dataResult = JSON.stringify(res.data, null, 2)
      } catch (e) {
        this.dataResult = `错误: ${e.message}`
      }
    },
    async testDataGetAll() {
      try {
        const res = await this.pluginHttp().post('/test/data', { action: 'get_all' })
        this.dataResult = JSON.stringify(res.data, null, 2)
      } catch (e) {
        this.dataResult = `错误: ${e.message}`
      }
    },
    async testDataReset() {
      try {
        const res = await this.pluginHttp().post('/test/data', { action: 'reset' })
        this.dataResult = JSON.stringify(res.data, null, 2)
      } catch (e) {
        this.dataResult = `错误: ${e.message}`
      }
    },
    async testPermissions() {
      try {
        const res = await this.pluginHttp().get('/test/permissions')
        this.permissionResult = JSON.stringify(res.data, null, 2)
      } catch (e) {
        this.permissionResult = `错误: ${e.message}`
      }
    },
    async getStatus() {
      try {
        const res = await this.pluginHttp().get('/test/status')
        this.statusResult = JSON.stringify(res.data, null, 2)
      } catch (e) {
        this.statusResult = `错误: ${e.message}`
      }
    }
  }
}
</script>

<style scoped>
.test-plugin-dashboard {
  display: grid;
  gap: 16px;
}

.test-plugin-dashboard__toolbar {
  padding: 12px 16px;
  border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface));
  box-shadow: var(--sm-shadow);
}

.test-plugin-dashboard__toolbar h2 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
}

.test-sections {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 16px;
}

.test-section {
  display: grid;
  align-content: start;
  gap: 12px;
  padding: 16px;
  border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface));
  box-shadow: var(--sm-shadow);
}

.test-section h3 {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
}

.test-section__actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.test-section pre {
  margin: 0;
  padding: 12px;
  border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface-variant));
  color: rgb(var(--v-theme-on-surface));
  font-size: 12px;
  line-height: 1.5;
  overflow-x: auto;
  max-height: 300px;
}
</style>
