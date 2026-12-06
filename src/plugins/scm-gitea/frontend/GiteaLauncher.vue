<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { giteaEndpoints } from './composables/giteaEndpoints.ts'
import { GiteaRequestError, giteaErrorMessage, useGiteaApi } from './composables/useGiteaApi.ts'
import { submitSsoTicket, validateSsoTicket } from './composables/giteaSso.ts'
import { useGiteaI18n } from './composables/useGiteaI18n.ts'

interface LauncherRequest {
  next_path: string
  project_id?: string
}

const { post } = useGiteaApi()
const { t } = useGiteaI18n()
const error = ref<unknown>(null)
const errorMessage = computed(() => error.value !== null ? giteaErrorMessage(error.value, t) : '')
const busy = ref(false)
const cancelled = ref(false)
const submitted = ref(false)
const statusMessage = computed(() => {
  if (busy.value) return t('scm_gitea.launcher.connecting', '正在连接当前账户')
  if (cancelled.value) return t('scm_gitea.launcher.cancelled', '连接已取消')
  if (submitted.value) return t('scm_gitea.launcher.submitted', '正在打开 Gitea')
  return t('scm_gitea.launcher.ready', '使用当前账户访问代码仓库')
})
let activeRequest: AbortController | null = null
let disposed = false

function parseLauncherQuery(url: URL): LauncherRequest {
  for (const key of url.searchParams.keys()) {
    if (!['project_id', 'next'].includes(key) || url.searchParams.getAll(key).length !== 1) {
      throw new GiteaRequestError('invalidQuery')
    }
  }
  const projectId = url.searchParams.get('project_id')
  if (projectId !== null && (projectId.length !== 36 || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(projectId))) {
    throw new GiteaRequestError('invalidQuery')
  }
  if (url.hash && url.searchParams.has('next')) throw new GiteaRequestError('invalidQuery')
  const nextPath = url.hash ? url.hash.slice(1) : (url.searchParams.get('next') ?? '/')
  let decoded = nextPath
  let firstDecode = true
  for (;;) {
    if (!decoded.startsWith('/') || decoded.startsWith('//') || /[\\\u0000-\u001f\u007f-\u009f]/.test(decoded) || decoded.length > 500) {
      throw new GiteaRequestError('invalidQuery')
    }
    let next: string
    try {
      next = firstDecode ? decodeURIComponent(decoded) : decoded.replace(/(?:%[0-9a-f]{2})+/gi, value => decodeURIComponent(value))
    } catch {
      throw new GiteaRequestError('invalidQuery')
    }
    if (next === decoded) break
    firstDecode = false
    decoded = next
  }
  return { next_path: nextPath, ...(projectId !== null ? { project_id: projectId } : {}) }
}

function cancelOpening(): void {
  const request = activeRequest
  activeRequest = null
  request?.abort()
  busy.value = false
  cancelled.value = true
}

async function openGitea(): Promise<void> {
  if (disposed || busy.value || submitted.value) return
  error.value = null
  cancelled.value = false
  const request = new AbortController()
  activeRequest = request
  busy.value = true
  try {
    const url = new URL(window.location.href)
    const payload = parseLauncherQuery(url)
    const response = await post<unknown>(giteaEndpoints.ssoTicket(), payload, request.signal)
    if (disposed || request.signal.aborted || activeRequest !== request) return
    if (window.location.href !== url.href) {
      cancelOpening()
      return
    }
    let ticket: ReturnType<typeof validateSsoTicket>
    try {
      ticket = validateSsoTicket(response)
    } catch {
      throw new GiteaRequestError('invalidResponse')
    }
    submitSsoTicket(ticket)
    submitted.value = true
  } catch (failure) {
    if (!disposed && !request.signal.aborted && activeRequest === request) {
      error.value = failure ?? new GiteaRequestError('requestFailed')
    }
  } finally {
    if (activeRequest === request) {
      activeRequest = null
      busy.value = false
    }
  }
}

onMounted(openGitea)
onBeforeUnmount(() => {
  disposed = true
  cancelOpening()
})
</script>

<template>
  <v-container fluid class="gitea-launcher pa-0">
    <section class="gitea-launcher__surface">
      <header class="gitea-launcher__header">
        <div>
          <h1 class="gitea-launcher__title">{{ t('scm_gitea.launcher.title', 'Gitea 代码仓库') }}</h1>
          <p class="text-body-2 text-medium-emphasis mb-0" role="status" aria-live="polite">
            {{ statusMessage }}
          </p>
        </div>
        <div class="gitea-launcher__actions">
          <v-btn v-if="busy" variant="text" @click="cancelOpening">
            {{ t('scm_gitea.launcher.cancel', '取消') }}
          </v-btn>
          <v-btn
            color="primary"
            prepend-icon="mdi-open-in-new"
            :loading="busy"
            :disabled="busy || submitted"
            @click="openGitea"
          >
            {{ t('scm_gitea.launcher.open', '打开 Gitea') }}
          </v-btn>
        </div>
      </header>

      <v-progress-linear v-if="busy" indeterminate color="primary" :aria-label="t('scm_gitea.launcher.progress', '正在连接 Gitea')" />
      <v-alert v-if="errorMessage" type="error" variant="tonal" class="mt-4" role="alert">
        {{ errorMessage }}
      </v-alert>
    </section>
  </v-container>
</template>

<style scoped>
.gitea-launcher {
  max-width: 840px;
}

.gitea-launcher__surface {
  padding: 20px;
  border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface));
  color: rgb(var(--v-theme-on-surface));
  box-shadow: var(--sm-shadow, none);
}

.gitea-launcher__title {
  margin: 0 0 4px;
  font-size: 18px;
  font-weight: 700;
  line-height: 1.35;
}

.gitea-launcher__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.gitea-launcher__header + .v-progress-linear {
  margin-top: 16px;
}

.gitea-launcher__header > div {
  min-width: 0;
  overflow-wrap: anywhere;
}

.gitea-launcher__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

@media (max-width: 600px) {
  .gitea-launcher__header {
    align-items: stretch;
    flex-direction: column;
  }
}
</style>
