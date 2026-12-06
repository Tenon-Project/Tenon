<template>
  <section class="example-plugin-page">
    <header class="example-plugin-page__header">
      <div>
        <h2>{{ title }}</h2>
      </div>
      <div class="example-plugin-page__actions">
        <span class="example-plugin-page__counter">当前计数: {{ counter }}</span>
        <v-btn color="primary" variant="flat" prepend-icon="mdi-plus" @click="increment">+1</v-btn>
      </div>
    </header>
  </section>
</template>

<script>
export default {
  name: 'ExamplePage',
  props: {
    title: {
      type: String,
      default: '示例插件页面'
    }
  },
  data() {
    return {
      counter: 0
    }
  },
  methods: {
    increment() {
      this.counter++
    }
  }
}
</script>

<style scoped>
.example-plugin-page {
  padding: 20px;
  border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface));
  color: rgb(var(--v-theme-on-surface));
  box-shadow: var(--sm-shadow);
}

.example-plugin-page__header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.example-plugin-page__header h2 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
}

.example-plugin-page__subtitle {
  margin: 4px 0 0;
  color: rgba(var(--v-theme-on-surface), 0.66);
  font-size: 13px;
}

.example-plugin-page__actions {
  display: flex;
  align-items: center;
  gap: 12px;
}

.example-plugin-page__counter {
  padding: 6px 12px;
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface-variant));
  font-size: 13px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
</style>
