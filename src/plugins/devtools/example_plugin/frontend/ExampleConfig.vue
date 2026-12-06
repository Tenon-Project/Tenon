<template>
  <section class="example-config">
    <header>
      <h2>{{ title }}</h2>
      <p>配置会保存到插件自己的设置命名空间。</p>
    </header>

    <label class="setting-row">
      <span>启用示例计数</span>
      <input v-model="form.enabled" type="checkbox" />
    </label>

    <button :disabled="saving" @click="save">
      {{ saving ? '保存中...' : '保存' }}
    </button>
  </section>
</template>

<script setup>
import { inject, onMounted, reactive, ref } from 'vue'

const props = defineProps({
  pluginId: {
    type: String,
    default: 'example_plugin'
  },
  title: {
    type: String,
    default: '示例插件配置'
  }
})

const form = reactive({
  enabled: true
})
const saving = ref(false)
const httpClient = inject('httpClient', null)

function pluginHttp() {
  if (!httpClient || typeof httpClient.get !== 'function' || typeof httpClient.put !== 'function') {
    throw new Error('插件 HTTP 客户端不可用')
  }
  return httpClient
}

async function loadConfig() {
  const resp = await pluginHttp().get('/config')
  const payload = resp?.data || {}
  if (payload.status === 1 && payload.data?.values) {
    Object.assign(form, payload.data.values)
  }
}

async function save() {
  saving.value = true
  try {
    await pluginHttp().put('/config', { values: { ...form } })
  } finally {
    saving.value = false
  }
}

onMounted(loadConfig)
</script>

<style scoped>
.example-config {
  display: grid;
  gap: 16px;
  max-width: 520px;
}

.example-config h2 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
}

.example-config p {
  margin: 6px 0 0;
  color: rgba(var(--v-theme-on-surface), 0.66);
  font-size: 13px;
}

.setting-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 12px 14px;
  border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface-variant));
}

.example-config button {
  width: fit-content;
  min-width: 88px;
  padding: 8px 16px;
  border: 0;
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-primary));
  color: rgb(var(--v-theme-on-primary));
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.example-config button:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}
</style>
