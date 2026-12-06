<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { giteaEndpoints } from './composables/giteaEndpoints.ts'
import { giteaErrorMessage, useGiteaApi } from './composables/useGiteaApi.ts'
import { useGiteaI18n } from './composables/useGiteaI18n.ts'
import { parseBootstrapOperation, parseBootstrapStatus, type BootstrapStatus } from './composables/providerBootstrap.ts'

const { get, post } = useGiteaApi()
const { t } = useGiteaI18n()
const status = ref<BootstrapStatus | null>(null)
const password = ref('')
const confirmed = ref(false)
const busy = ref(false)
const requestError = ref<unknown>(null)
const error = computed(() => requestError.value === null ? '' : giteaErrorMessage(requestError.value, t))
const idempotencyKey = `bootstrap:${crypto.randomUUID()}`
let request: AbortController | null = null
let disposed = false
const canInitialize = computed(() => requestError.value === null && status.value !== null && status.value.operation === null && !status.value.ready)
const canSubmit = computed(() => canInitialize.value && confirmed.value && password.value.length >= 16 && password.value.length <= 255 && !/[\u0000-\u001f\u007f]/.test(password.value) && !busy.value)
const state = computed(() => status.value?.ready ? 'completed' : status.value?.operation?.state ?? 'uninitialized')
const stateColor = computed(() => state.value === 'completed' ? 'success' : state.value === 'failed' || state.value === 'cleanup_pending' ? 'warning' : 'info')

async function refresh(): Promise<void> {
  if (busy.value || disposed) return
  const current = new AbortController()
  request = current
  busy.value = true
  requestError.value = null
  try {
    const result = parseBootstrapStatus(await get<unknown>(giteaEndpoints.providerBootstrap(), current.signal))
    if (!disposed && request === current && !current.signal.aborted) status.value = result
  } catch (failure) {
    if (!disposed && request === current && !current.signal.aborted) requestError.value = failure ?? new Error('requestFailed')
  } finally {
    if (request === current) { request = null; busy.value = false }
  }
}

async function initialize(): Promise<void> {
  if (!canSubmit.value || disposed) return
  const current = new AbortController()
  request = current
  busy.value = true
  requestError.value = null
  try {
    const result = parseBootstrapOperation(await post<unknown>(giteaEndpoints.providerBootstrap(), {
      confirm: 'BOOTSTRAP', password: password.value, idempotency_key: idempotencyKey,
    }, current.signal))
    if (!disposed && request === current && !current.signal.aborted) status.value = { ready: result.ready, operation: result }
  } catch (failure) {
    if (!disposed && request === current && !current.signal.aborted) {
      status.value = null
      requestError.value = failure ?? new Error('requestFailed')
    }
  } finally {
    password.value = ''
    confirmed.value = false
    if (request === current) { request = null; busy.value = false }
  }
}

onMounted(refresh)
onBeforeUnmount(() => { disposed = true; request?.abort(); request = null; password.value = '' })
</script>

<template>
  <v-container fluid class="gitea-provider pa-0">
    <div class="gitea-provider__content">
        <header class="gitea-provider__header">
          <h2 class="gitea-provider__title">{{ t('scm_gitea.provider.title') }}</h2>
          <v-btn variant="text" prepend-icon="mdi-refresh" :loading="busy" :disabled="busy" @click="refresh">{{ t('scm_gitea.provider.refresh') }}</v-btn>
        </header>
        <v-progress-linear v-if="busy" indeterminate color="primary" :aria-label="t('scm_gitea.provider.loading')" />
        <v-alert v-if="error" type="error" variant="tonal" role="alert">{{ error }}</v-alert>
        <div v-if="status" class="gitea-provider__status">
          <div class="gitea-provider__facts">
            <span>{{ t('scm_gitea.provider.status') }}</span>
            <v-chip :color="stateColor" size="small" variant="tonal">{{ t(`scm_gitea.provider.states.${state}`) }}</v-chip>
            <template v-if="status.operation">
              <span>{{ t('scm_gitea.provider.attempts') }}</span><span>{{ status.operation.attempts }}</span>
            </template>
          </div>
        </div>
        <v-alert v-if="status?.operation?.error_code" type="warning" variant="tonal" role="alert">{{ t(`scm_gitea.provider.errors.${status.operation.error_code}`) }}</v-alert>
        <v-form v-if="canInitialize" class="gitea-provider__form" @submit.prevent="initialize">
          <v-text-field v-model="password" type="password" autocomplete="new-password" :disabled="busy" :label="t('scm_gitea.provider.password')" :hint="t('scm_gitea.provider.passwordHint')" variant="outlined" density="comfortable" required persistent-hint maxlength="255" />
          <v-checkbox v-model="confirmed" :disabled="busy" :label="t('scm_gitea.provider.confirm')" hide-details />
        <v-btn type="submit" color="primary" :loading="busy" :disabled="!canSubmit">{{ t('scm_gitea.provider.initialize') }}</v-btn>
      </v-form>
    </div>
  </v-container>
</template>

<style scoped>
.gitea-provider { max-width: 800px; }
.gitea-provider__content { display: grid; gap: 16px; }
.gitea-provider__header { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.gitea-provider__title { margin: 0; font-size: 16px; font-weight: 700; line-height: 1.4; }
.gitea-provider__status { padding: 12px 16px; border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12)); border-radius: var(--sm-radius, 8px); background: rgb(var(--v-theme-surface-variant)); }
.gitea-provider__facts { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 12px; font-size: 13px; }
.gitea-provider__form { display: grid; gap: 12px; }
.gitea-provider__form > .v-btn { justify-self: start; }
@media (max-width: 600px) { .gitea-provider__form > .v-btn { justify-self: stretch; } }
</style>
