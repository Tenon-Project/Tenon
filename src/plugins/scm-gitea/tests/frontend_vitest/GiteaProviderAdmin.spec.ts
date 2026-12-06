import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createI18n } from 'vue-i18n'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import GiteaProviderAdmin from '../../frontend/GiteaProviderAdmin.vue'
import { parseBootstrapOperation, parseBootstrapStatus } from '../../frontend/composables/providerBootstrap.ts'
import zhCN from '../../frontend/i18n/zh-CN.json'
import en from '../../frontend/i18n/en.json'
import enUS from '../../frontend/i18n/en-US.json'

const operation = { operation_id: '11111111-1111-4111-8111-111111111111', state: 'queued', ready: false, attempts: 0, error_code: '' }
const wrappers: VueWrapper[] = []
const messages = { 'zh-CN': zhCN, en, 'en-US': enUS }
type Get = (url: string, config?: { signal?: AbortSignal }) => Promise<unknown>
type Post = (url: string, data: unknown, config?: { signal?: AbortSignal }) => Promise<unknown>

function page(options: { get?: Get; post?: Post; locale?: 'zh-CN' | 'en' | 'en-US' } = {}) {
  const get = vi.fn<Get>(options.get ?? (async () => ({ ready: false, operation: null })))
  const post = vi.fn<Post>(options.post ?? (async () => operation))
  const i18n = createI18n({ legacy: false, locale: options.locale ?? 'zh-CN', messages })
  const wrapper = mount(GiteaProviderAdmin, { global: {
    plugins: [createVuetify({ components }), i18n],
    provide: { httpClient: { get, post }, pluginSDK: { i18n: (key: string) => i18n.global.t(key) } },
  } })
  wrappers.push(wrapper)
  return { wrapper, get, post, i18n }
}

async function confirmAndSubmit(wrapper: VueWrapper) {
  await wrapper.get('input[type="password"]').setValue('one-time-bootstrap-password-32')
  await wrapper.get('input[type="checkbox"]').setValue(true)
  await wrapper.get('form').trigger('submit')
  await flushPromises()
}

afterEach(() => { wrappers.splice(0).forEach(wrapper => wrapper.unmount()); vi.restoreAllMocks() })

describe('Provider bootstrap response boundary', () => {
  it.each(['queued', 'running', 'cleanup_pending', 'failed', 'completed'])('accepts the real %s state', state => {
    const row = { ...operation, state, ready: state === 'completed' }
    expect(parseBootstrapStatus({ ready: row.ready, operation: row })).toEqual({ ready: row.ready, operation: row })
  })

  it.each([
    null, [], {}, { ...operation, attempts: true }, { ...operation, attempts: -1 },
    { ...operation, attempts: 1.5 }, { ...operation, attempts: Number.MAX_SAFE_INTEGER + 1 },
    { ...operation, ready: true }, { ...operation, state: 'pending' },
    { ...operation, operation_id: 'not-a-uuid' }, { ...operation, operation_id: operation.operation_id.replaceAll('-', '') },
    { ...operation, error_code: 'upstream secret' }, { ...operation, token: 'secret' },
  ])('rejects malformed or sensitive operation %j', value => {
    expect(() => parseBootstrapOperation(value)).toThrow('invalidResponse')
  })

  it.each([null, [], {}, { ready: true, operation: null }, { ready: false, operation, token: 'secret' }, { ready: 'false', operation: null }])('rejects invalid status %j', value => {
    expect(() => parseBootstrapStatus(value)).toThrow('invalidResponse')
  })
})

describe('Provider administration', () => {
  it('requires a successful status read and explicit confirmation, then clears the password', async () => {
    const { wrapper, get, post } = page()
    expect(wrapper.find('form').exists()).toBe(false)
    await flushPromises()
    expect(get).toHaveBeenCalledWith('/api/plugins/scm-gitea/provider/bootstrap', { signal: expect.any(AbortSignal) })
    expect(wrapper.get('button[type="submit"]').attributes('disabled')).toBeDefined()
    await wrapper.get('form').trigger('submit')
    expect(post).not.toHaveBeenCalled()
    await confirmAndSubmit(wrapper)
    expect(post).toHaveBeenCalledExactlyOnceWith('/api/plugins/scm-gitea/provider/bootstrap', {
      confirm: 'BOOTSTRAP', password: 'one-time-bootstrap-password-32', idempotency_key: expect.stringMatching(/^bootstrap:[0-9a-f-]{36}$/),
    }, { signal: expect.any(AbortSignal) })
    expect(wrapper.find('input[type="password"]').exists()).toBe(false)
    expect(wrapper.text()).toContain(zhCN.scm_gitea.provider.states.queued)
    expect(wrapper.html()).not.toContain('one-time-bootstrap-password-32')
  })

  it('does not offer initialization after a failed read and permits a real status retry', async () => {
    let fail = true
    const { wrapper, get } = page({ get: async () => { if (fail) throw new Error('upstream secret'); return { ready: false, operation: null } } })
    await flushPromises()
    expect(wrapper.find('form').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('upstream secret')
    expect(wrapper.text()).toContain(zhCN.scm_gitea.errors.requestFailed)
    fail = false
    await wrapper.get('button').trigger('click')
    await flushPromises()
    expect(get).toHaveBeenCalledTimes(2)
    expect(wrapper.find('form').exists()).toBe(true)
  })

  it('requires a fresh status read after an uncertain submission outcome', async () => {
    const { wrapper, post } = page({ post: async () => { throw { response: { status: 503, data: { message: 'secret' } } } } })
    await flushPromises()
    await confirmAndSubmit(wrapper)
    expect(post).toHaveBeenCalledTimes(1)
    expect(wrapper.find('form').exists()).toBe(false)
    expect(wrapper.html()).not.toContain('one-time-bootstrap-password-32')
    expect(wrapper.text()).not.toContain('secret')
  })

  it('ignores late responses after unmount and aborts the scoped read', async () => {
    let resolve!: (value: unknown) => void
    const { wrapper, get } = page({ get: () => new Promise(yes => { resolve = yes }) })
    const signal = get.mock.calls[0]?.[1]?.signal
    wrapper.unmount()
    wrappers.splice(wrappers.indexOf(wrapper), 1)
    expect(signal?.aborted).toBe(true)
    resolve({ ready: false, operation: null })
    await flushPromises()
  })

  it.each(['zh-CN', 'en', 'en-US'] as const)('renders actual lifecycle states in %s', async locale => {
    const { wrapper } = page({ locale, get: async () => ({ ready: true, operation: { ...operation, state: 'completed', ready: true, attempts: 1 } }) })
    await flushPromises()
    expect(wrapper.text()).toContain(messages[locale].scm_gitea.provider.title)
    expect(wrapper.text()).toContain(messages[locale].scm_gitea.provider.states.completed)
    expect(wrapper.find('form').exists()).toBe(false)
  })
})

function leaves(value: unknown, prefix = ''): Record<string, string> {
  if (typeof value === 'string') return { [prefix]: value }
  return Object.fromEntries(Object.entries(value as Record<string, unknown>).flatMap(([key, item]) => Object.entries(leaves(item, prefix ? `${prefix}.${key}` : key))))
}

it('keeps all locale keys equal and values non-empty', () => {
  const expected = Object.keys(leaves(zhCN)).sort()
  for (const locale of Object.values(messages)) {
    const content = leaves(locale)
    expect(Object.keys(content).sort()).toEqual(expected)
    expect(Object.values(content).every(text => text.trim().length > 0)).toBe(true)
  }
})
