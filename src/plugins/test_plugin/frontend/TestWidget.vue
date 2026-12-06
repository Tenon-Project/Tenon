<template>
  <div class="test-widget" :class="{ compact: compact }">
    <h3>插件测试小组件</h3>
    <div class="widget-stats">
      <div class="stat">
        <span class="label">加载次数</span>
        <span class="value">{{ stats.loadCount }}</span>
      </div>
      <div class="stat">
        <span class="label">事件数</span>
        <span class="value">{{ stats.eventCount }}</span>
      </div>
      <div class="stat">
        <span class="label">状态</span>
        <span class="value" :class="stats.status">{{ stats.status }}</span>
      </div>
    </div>
  </div>
</template>

<script>
export default {
  name: 'TestWidget',
  inject: ['httpClient'],
  props: {
    compact: {
      type: Boolean,
      default: false
    }
  },
  data() {
    return {
      stats: {
        loadCount: 0,
        eventCount: 0,
        status: 'unknown'
      }
    }
  },
  mounted() {
    this.fetchStats()
  },
  methods: {
    pluginHttp() {
      if (!this.httpClient || typeof this.httpClient.get !== 'function') {
        throw new Error('插件 HTTP 客户端不可用')
      }
      return this.httpClient
    },
    async fetchStats() {
      try {
        const res = await this.pluginHttp().get('/test/status')
        const payload = res?.data || {}
        if (payload.status === 1) {
          const data = payload.data || {}
          this.stats = {
            loadCount: data.load_count,
            eventCount: data.event_count,
            status: 'running'
          }
        }
      } catch (e) {
        this.stats.status = 'error'
      }
    }
  }
}
</script>

<style scoped>
.test-widget {
  border: 1px solid #e0e0e0;
  border-radius: 8px;
  padding: 16px;
  background: #fff;
}
.test-widget.compact {
  padding: 8px;
}
.test-widget.compact h3 {
  font-size: 14px;
  margin: 0 0 8px 0;
}
.widget-stats {
  display: flex;
  gap: 16px;
}
.stat {
  display: flex;
  flex-direction: column;
}
.stat .label {
  font-size: 12px;
  color: #666;
}
.stat .value {
  font-size: 18px;
  font-weight: bold;
}
.stat .value.running {
  color: #4caf50;
}
.stat .value.error {
  color: #f44336;
}
</style>
