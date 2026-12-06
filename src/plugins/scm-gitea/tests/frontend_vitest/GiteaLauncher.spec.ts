import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { nextTick } from 'vue'
import { createI18n } from 'vue-i18n'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import { createPluginHttpClient } from '@/shared/plugin-sdk/pluginHttpClient'
import GiteaLauncher from '../../frontend/GiteaLauncher.vue'
import zhCN from '../../frontend/i18n/zh-CN.json'
import en from '../../frontend/i18n/en.json'
import enUS from '../../frontend/i18n/en-US.json'

vi.mock('@/shared/api/http', () => ({ default: {} }))

const projectId = 'a0b1c2d3-4567-4890-abcd-0123456789ab'
const ticket = { ticket: 'c2lnbmVk.cGF5bG9hZA', post_url: 'https://git.example.test/_panel_sso', expires_in: 60 }
const locales = ['zh-CN', 'en', 'en-US'] as const
type Locale = typeof locales[number]
type Post = (url: string, data?: unknown, config?: { signal?: AbortSignal }) => Promise<unknown>
const messages = { 'zh-CN': zhCN, en, 'en-US': enUS }
const wrappers: VueWrapper[] = []

function deferred() {
  let resolve!: (value: unknown) => void
  let reject!: (reason: unknown) => void
  const promise = new Promise<unknown>((yes, no) => { resolve = yes; reject = no })
  return { promise, resolve, reject }
}

function mountLauncher(options: { query?: string; locale?: Locale; post?: Post; client?: { post: Post } | null; sdk?: object } = {}) {
  window.history.replaceState({}, '', `/plugins/scm-gitea${options.query ?? ''}`)
  const post = vi.fn<Post>(options.post ?? (async () => ticket))
  const notify = vi.fn()
  const i18n = createI18n({ legacy: false, locale: options.locale ?? 'zh-CN', fallbackLocale: 'zh-CN', messages })
  const wrapper = mount(GiteaLauncher, {
    attachTo: document.body,
    global: {
      plugins: [createVuetify({ components })],
      provide: {
        httpClient: options.client === undefined ? { post } : options.client,
        pluginFrontendHost: { notify },
        pluginSDK: options.sdk ?? { i18n: (key: string) => i18n.global.t(key) },
      },
    },
  })
  wrappers.push(wrapper)
  return { wrapper, post, notify, i18n }
}

function button(wrapper: VueWrapper, text: string) {
  const result = wrapper.findAll('button').find(item => item.text().trim() === text)
  if (!result) throw new Error(`Button missing: ${text}`)
  return result
}

beforeEach(() => {
  vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(() => {})
})

afterEach(() => {
  wrappers.splice(0).forEach(wrapper => wrapper.unmount())
  document.querySelectorAll('form').forEach(form => form.remove())
  vi.restoreAllMocks()
})

describe('GiteaLauncher SSO integration', () => {
  it.each([
    ['', { next_path: '/' }],
    [`?project_id=${projectId}`, { project_id: projectId, next_path: '/' }],
    [`?next=${encodeURIComponent('/org/repo?tab=code&branch=main#readme')}&project_id=${projectId}`, { project_id: projectId, next_path: '/org/repo?tab=code&branch=main#readme' }],
    [`?next=${encodeURIComponent('/组织/仓库')}`, { next_path: '/组织/仓库' }],
    ['#/gitea/org/repo/issues?q=hello&state=open', { next_path: '/gitea/org/repo/issues?q=hello&state=open' }],
    ['#/gitea/org/repo/src/main/a%26next=b.py', { next_path: '/gitea/org/repo/src/main/a%26next=b.py' }],
    ['#/gitea/org/repo/src/main/%E4%B8%AD%E6%96%87.py', { next_path: '/gitea/org/repo/src/main/%E4%B8%AD%E6%96%87.py' }],
    ['#/gitea/org/repo/src/main/100%2525.py', { next_path: '/gitea/org/repo/src/main/100%2525.py' }],
    [`?next=${encodeURIComponent('/' + 'a'.repeat(499))}`, { next_path: '/' + 'a'.repeat(499) }],
  ])('posts only the validated payload for %s', async (query, payload) => {
    const { wrapper, post } = mountLauncher({ query })
    await flushPromises()
    expect(post).toHaveBeenCalledExactlyOnceWith('/api/plugins/scm-gitea/sso-ticket', payload, { signal: expect.any(AbortSignal) })
    expect(HTMLFormElement.prototype.submit).toHaveBeenCalledTimes(1)
    const form = document.querySelector('form')!
    expect(form.method.toLowerCase()).toBe('post')
    expect(form.action).toBe(ticket.post_url)
    expect(form.target).toBe('_self')
    expect(form.hidden).toBe(true)
    expect(form.querySelectorAll('input')).toHaveLength(1)
    expect(form.querySelector<HTMLInputElement>('input[name="ticket"]')?.value).toBe(ticket.ticket)
    expect(window.location.href).not.toContain(ticket.ticket)
    expect(wrapper.text()).not.toContain(ticket.ticket)
    expect(button(wrapper, '打开 Gitea').attributes('disabled')).toBeDefined()
  })

  it('retains the actual host-scoped HTTP adapter and forwards cancellation', async () => {
    const pending = deferred()
    const hostPost = vi.fn<Post>(() => pending.promise)
    const client = createPluginHttpClient({ pluginId: 'scm-gitea', client: { post: hostPost } })
    const { wrapper } = mountLauncher({ client })
    await nextTick()
    const signal = hostPost.mock.calls[0][2]!.signal!
    expect(hostPost).toHaveBeenCalledWith('/api/plugins/scm-gitea/sso-ticket', { next_path: '/' }, { signal })
    await button(wrapper, '取消').trigger('click')
    expect(signal.aborted).toBe(true)
    pending.resolve({ status: 1, data: ticket })
    await flushPromises()
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
  })

  it('accepts the real API success envelope without persisting the ticket', async () => {
    const persist = vi.spyOn(Storage.prototype, 'setItem')
    mountLauncher({ post: async () => ({ status: 1, data: ticket }) })
    await flushPromises()
    expect(HTMLFormElement.prototype.submit).toHaveBeenCalledTimes(1)
    expect(persist).not.toHaveBeenCalled()
  })

  it.each([
    '?unknown=x', '?ticket=secret', '?next=/&next=/', '?next=/&%6eext=/', '?next=/#/other', '#https://evil.test', '#//evil.test', '#/%2Fevil.test',
    `?project_id=${projectId}&project_id=${projectId}`, '?project_id=',
    `?project_id=${projectId.toUpperCase()}`, `?project_id=${projectId.replaceAll('-', '')}`,
    `?project_id=${encodeURIComponent(`{${projectId}}`)}`, `?project_id=urn:uuid:${projectId}`,
    `?project_id=%20${projectId}`, `?project_id=${projectId}%20`, '?project_id=not-a-uuid',
    `?project_id=${projectId}%0A`, `?project_id=${projectId}%0D`, `?project_id=${projectId}%00`,
    ...['', 'https://evil.test/', '//evil.test/', 'javascript:alert(1)', 'repo', '/\\evil.test/', '/repo\\file',
      '/repo\nsecret', '/repo\rsecret', '/repo\tsecret', '/repo\0secret', '/repo\u007fsecret', '/repo\u0085secret',
      '/%2fevil.test/', '/%5cevil.test/', '/%255cevil.test/', '/repo%0asecret', '/repo%250dsecret',
      '/repo%00secret', '/repo%C2%85secret', '/%252fevil.test/', '/bad%escape', '/' + 'x'.repeat(500),
    ].map(path => `?next=${encodeURIComponent(path)}`),
  ])('rejects unsafe or ambiguous query %s before calling the API', async query => {
    const { wrapper, post } = mountLauncher({ query })
    await flushPromises()
    expect(post).not.toHaveBeenCalled()
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
    expect(wrapper.get('[role="alert"]').text()).toBe(messages['zh-CN'].scm_gitea.errors.invalidQuery)
    expect(wrapper.find('[role="progressbar"]').exists()).toBe(false)
  })

  it.each([
    null, [], {}, { ...ticket, ticket: 'bad ticket' }, { ...ticket, ticket: 'x'.repeat(2049) },
    { ...ticket, expires_in: 61 }, { ...ticket, extra: 'secret' },
    { ...ticket, post_url: 'http://evil.test/_panel_sso' },
    { ...ticket, post_url: 'https://git.example.test/_panel_sso?ticket=secret' },
    { ...ticket, post_url: 'https://git.example.test/not-sso' },
    { status: 0, data: ticket, message: 'secret' }, { status: 1 },
  ])('rejects malformed SSO response %j', async response => {
    const { wrapper, notify } = mountLauncher({ post: async () => response })
    await flushPromises()
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
    expect(wrapper.get('[role="alert"]').text()).toBe(messages['zh-CN'].scm_gitea.errors.invalidResponse)
    expect(notify).not.toHaveBeenCalled()
  })
})

describe('GiteaLauncher request lifecycle', () => {
  it('prevents duplicate requests and permits a new attempt after cancellation', async () => {
    const first = deferred()
    const second = deferred()
    const post = vi.fn<Post>().mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise)
    const { wrapper, notify } = mountLauncher({ post })
    await nextTick()
    await button(wrapper, '打开 Gitea').trigger('click')
    expect(post).toHaveBeenCalledTimes(1)
    expect(wrapper.get('.v-progress-linear[role="progressbar"]').attributes('aria-label')).toBe('正在连接 Gitea')
    await button(wrapper, '取消').trigger('click')
    expect(post.mock.calls[0][2]?.signal?.aborted).toBe(true)
    expect(wrapper.text()).toContain('连接已取消')
    await button(wrapper, '打开 Gitea').trigger('click')
    expect(post).toHaveBeenCalledTimes(2)
    first.resolve(ticket)
    await flushPromises()
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
    expect(wrapper.find('[role="progressbar"]').exists()).toBe(true)
    second.resolve({ ...ticket, ticket: 'bmV3.dGlja2V0' })
    await flushPromises()
    expect(HTMLFormElement.prototype.submit).toHaveBeenCalledTimes(1)
    expect(document.querySelector<HTMLInputElement>('input[name="ticket"]')?.value).toBe('bmV3.dGlja2V0')
    expect(notify).not.toHaveBeenCalled()
  })

  it.each(['resolve', 'reject'] as const)('ignores late %s after unmount', async outcome => {
    const pending = deferred()
    const { wrapper, post, notify } = mountLauncher({ post: () => pending.promise })
    wrapper.unmount()
    expect(post.mock.calls[0][2]?.signal?.aborted).toBe(true)
    if (outcome === 'resolve') pending.resolve(ticket)
    else pending.reject(new Error('secret stale error'))
    await flushPromises()
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
    expect(document.querySelector('form')).toBeNull()
    expect(notify).not.toHaveBeenCalled()
  })

  it('ignores a cancelled rejection without changing the replacement request', async () => {
    const first = deferred()
    const second = deferred()
    const post = vi.fn<Post>().mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise)
    const { wrapper } = mountLauncher({ post })
    await nextTick()
    await button(wrapper, '取消').trigger('click')
    await button(wrapper, '打开 Gitea').trigger('click')
    first.reject(new Error('stale token=secret'))
    await flushPromises()
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    expect(wrapper.find('[role="progressbar"]').exists()).toBe(true)
    second.resolve(ticket)
    await flushPromises()
    expect(HTMLFormElement.prototype.submit).toHaveBeenCalledTimes(1)
  })

  it('does not submit when the URL context has changed during the request', async () => {
    const pending = deferred()
    const { wrapper } = mountLauncher({ post: () => pending.promise })
    window.history.replaceState({}, '', `/plugins/scm-gitea?project_id=${projectId}`)
    pending.resolve(ticket)
    await flushPromises()
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('连接已取消')
  })

  it('clears the error on retry and submits only once', async () => {
    const post = vi.fn<Post>().mockRejectedValueOnce(new Error('secret')).mockResolvedValue(ticket)
    const { wrapper } = mountLauncher({ post })
    await flushPromises()
    expect(wrapper.find('[role="alert"]').exists()).toBe(true)
    await button(wrapper, '打开 Gitea').trigger('click')
    await flushPromises()
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)
    await button(wrapper, '打开 Gitea').trigger('click')
    expect(post).toHaveBeenCalledTimes(2)
    expect(HTMLFormElement.prototype.submit).toHaveBeenCalledTimes(1)
  })
})

describe('GiteaLauncher safe localized errors', () => {
  it.each([
    [401, 'authenticationRequired'], [403, 'permissionDenied'], [404, 'notFound'],
    [409, 'conflict'], [429, 'rateLimited'], [500, 'requestFailed'], [400, 'requestFailed'],
  ])('maps HTTP %s without displaying response details', async (status, key) => {
    const { wrapper, notify } = mountLauncher({ post: async () => {
      throw { response: { status, data: { message: 'ticket=SECRET /srv/internal <script>secret</script>', detail: 'Bearer SECRET' } } }
    } })
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toBe(messages['zh-CN'].scm_gitea.errors[key as keyof typeof zhCN.scm_gitea.errors])
    expect(wrapper.text()).not.toMatch(/SECRET|Bearer|\/srv|<script>/)
    expect(notify).not.toHaveBeenCalled()
  })

  it.each([new Error('token=SECRET'), 'Bearer SECRET', { message: 'SECRET' }, undefined, null, false])('uses a safe fallback for arbitrary rejection %j', async failure => {
    const { wrapper } = mountLauncher({ post: async () => { throw failure } })
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toBe(messages['zh-CN'].scm_gitea.errors.requestFailed)
  })

  it('reports a missing host client safely', async () => {
    const { wrapper } = mountLauncher({ client: null })
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toBe(messages['zh-CN'].scm_gitea.errors.clientUnavailable)
    expect(HTMLFormElement.prototype.submit).not.toHaveBeenCalled()
  })

  it.each(locales)('renders title, actions, progress, cancellation and errors in %s', async locale => {
    const pending = deferred()
    const { wrapper } = mountLauncher({ locale, post: () => pending.promise })
    await nextTick()
    const copy = messages[locale].scm_gitea
    expect(wrapper.get('h1').text()).toBe(copy.launcher.title)
    expect(wrapper.get('[role="status"]').text()).toBe(copy.launcher.connecting)
    expect(wrapper.get('.v-progress-linear[role="progressbar"]').attributes('aria-label')).toBe(copy.launcher.progress)
    await button(wrapper, copy.launcher.cancel).trigger('click')
    expect(wrapper.get('[role="status"]').text()).toBe(copy.launcher.cancelled)
    pending.resolve(ticket)
    await flushPromises()
    const failed = mountLauncher({ locale, query: '?unknown=SECRET' }).wrapper
    await flushPromises()
    expect(failed.get('[role="alert"]').text()).toBe(copy.errors.invalidQuery)
  })

  it('updates an existing error when the host locale changes', async () => {
    const { wrapper, i18n } = mountLauncher({ query: '?unknown=x' })
    await flushPromises()
    i18n.global.locale.value = 'en'
    await nextTick()
    expect(wrapper.get('h1').text()).toBe(messages.en.scm_gitea.launcher.title)
    expect(wrapper.get('[role="alert"]').text()).toBe(messages.en.scm_gitea.errors.invalidQuery)
  })

  it.each([{}, { i18n: (key: string) => key }, { i18n: () => { throw new Error('unavailable') } }])('falls back to registered copy when the SDK cannot translate', async sdk => {
    const { wrapper } = mountLauncher({ sdk, query: '?unknown=x' })
    await flushPromises()
    expect(wrapper.get('h1').text()).toBe(messages['zh-CN'].scm_gitea.launcher.title)
    expect(wrapper.get('[role="alert"]').text()).toBe(messages['zh-CN'].scm_gitea.errors.invalidQuery)
  })
})
