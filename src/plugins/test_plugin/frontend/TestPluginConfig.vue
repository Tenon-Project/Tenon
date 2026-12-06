<template>
  <section class="test-plugin-config">
    <h3>{{ title }}</h3>
    <v-switch v-model="form.enabled" color="primary" density="compact" hide-details label="启用测试插件" />
  </section>
</template>

<script setup>
import { reactive } from 'vue'

defineProps({
  title: {
    type: String,
    default: '插件测试配置'
  }
})

const form = reactive({
  enabled: true
})
</script>

<style scoped>
.test-plugin-config {
  display: grid;
  gap: 12px;
  max-width: 520px;
}

.test-plugin-config h3 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
}
</style>
