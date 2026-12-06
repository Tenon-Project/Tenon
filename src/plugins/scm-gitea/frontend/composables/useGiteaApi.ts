import { inject, ref } from 'vue'
import type { GiteaI18n } from './useGiteaI18n.ts'

interface GiteaHttpClient {
  get(url: string, config?: { signal?: AbortSignal }): Promise<unknown>
  post(url: string, data?: unknown, config?: { signal?: AbortSignal }): Promise<unknown>
}

type GiteaErrorCode = 'invalidQuery' | 'invalidResponse' | 'clientUnavailable' | 'requestFailed'

export class GiteaRequestError extends Error {
  constructor(readonly code: GiteaErrorCode) {
    super(code)
    this.name = 'GiteaRequestError'
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function unwrap<T>(value: unknown): T {
  if (isRecord(value) && Object.prototype.hasOwnProperty.call(value, 'status')) {
    if (value.status !== 1 || !Object.prototype.hasOwnProperty.call(value, 'data')) {
      throw new GiteaRequestError('invalidResponse')
    }
    return value.data as T
  }
  return value as T
}

export function giteaErrorMessage(error: unknown, t: GiteaI18n['t']): string {
  if (error instanceof GiteaRequestError) {
    switch (error.code) {
      case 'invalidQuery': return t('scm_gitea.errors.invalidQuery', 'Gitea 入口参数无效，请从代码仓库入口重试')
      case 'invalidResponse': return t('scm_gitea.errors.invalidResponse', 'Gitea 登录响应无效，请重试')
      case 'clientUnavailable': return t('scm_gitea.errors.clientUnavailable', '连接尚未就绪，请刷新页面后重试')
    }
  }
  if (isRecord(error) && isRecord(error.response)) {
    switch (error.response.status) {
      case 401: return t('scm_gitea.errors.authenticationRequired', '登录已过期，请重新登录')
      case 403: return t('scm_gitea.errors.permissionDenied', '没有访问此代码仓库的权限')
      case 404: return t('scm_gitea.errors.notFound', '代码仓库入口不存在或已不可用')
      case 409: return t('scm_gitea.errors.conflict', '账户状态已变更，请重试')
      case 429: return t('scm_gitea.errors.rateLimited', '请求过于频繁，请稍后重试')
    }
  }
  return t('scm_gitea.errors.requestFailed', 'Gitea 暂时不可用，请稍后重试')
}

export function useGiteaApi() {
  const client = inject<GiteaHttpClient | null>('httpClient', null)
  const loading = ref(0)

  async function get<T>(url: string, signal?: AbortSignal): Promise<T> {
    if (!client) throw new GiteaRequestError('clientUnavailable')
    signal?.throwIfAborted()
    loading.value += 1
    try {
      const response = await client.get(url, { signal })
      signal?.throwIfAborted()
      return unwrap<T>(response)
    } finally {
      loading.value = Math.max(0, loading.value - 1)
    }
  }

  async function post<T>(url: string, data: unknown, signal?: AbortSignal): Promise<T> {
    if (!client) throw new GiteaRequestError('clientUnavailable')
    signal?.throwIfAborted()
    loading.value += 1
    try {
      const response = await client.post(url, data, { signal })
      signal?.throwIfAborted()
      return unwrap<T>(response)
    } finally {
      loading.value = Math.max(0, loading.value - 1)
    }
  }

  return { loading, get, post }
}
