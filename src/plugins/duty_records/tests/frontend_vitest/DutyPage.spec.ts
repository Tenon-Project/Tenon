import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { flushPromises, mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
// @ts-ignore - plugin SFC lives outside the web_develop TypeScript root.
import DutyPage from '../../frontend/DutyPage.vue'

const mocks = vi.hoisted(() => ({
  showError: vi.fn(async () => undefined),
  showInfo: vi.fn(async () => undefined),
  showSuccess: vi.fn(async () => undefined),
  showWarning: vi.fn(async () => undefined),
  /** 页面实际向 vue-i18n 索取的 key，用于断言命名空间归属。 */
  requestedKeys: [] as string[],
}))

vi.mock('@/i18n', () => ({
  i18n: {
    global: {
      t: (key: string) => {
        mocks.requestedKeys.push(key)
        return key
      },
    },
  },
}))

vi.mock('@/scripts/utils/message', () => ({
  default: {
    showError: mocks.showError,
    showInfo: mocks.showInfo,
    showSuccess: mocks.showSuccess,
    showWarning: mocks.showWarning,
  },
}))

const stubs = {
  VAlert: { template: '<aside><slot /></aside>' },
  VAutocomplete: {
    props: ['label', 'placeholder'],
    template: '<div class="autocomplete"><span>{{ label }}</span><span>{{ placeholder }}</span></div>',
  },
  VBtn: {
    props: ['disabled', 'loading'],
    emits: ['click'],
    template: '<button v-bind="$attrs" type="button" :disabled="disabled || loading" @click="$emit(\'click\')"><slot /></button>',
  },
  VCard: { template: '<section><slot /></section>' },
  VCardActions: { template: '<footer><slot /></footer>' },
  VCardText: { template: '<main><slot /></main>' },
  VCardTitle: { template: '<h3><slot /></h3>' },
  VDialog: { template: '<div><slot /></div>' },
  VIcon: { template: '<span />', props: ['icon', 'size'] },
  VSelect: { template: '<select />' },
  VSpacer: { template: '<span />' },
  VTextField: { template: '<input />' },
}

function currentMonthDate(day: string): string {
  const now = new Date()
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${day}`
}

/** 展平语言包为 `a.b.c` 形式的 key 列表。 */
function flattenKeys(value: unknown, prefix = '', out: string[] = []): string[] {
  if (value && typeof value === 'object') {
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      flattenKeys(item, prefix ? `${prefix}.${key}` : key, out)
    }
    return out
  }
  out.push(prefix)
  return out
}

describe('duty_records DutyPage', () => {
  it('keeps its frontend components behind the scoped host HTTP adapter', () => {
    for (const relativePath of ['DutyDashboardWidget.vue', 'DutyPage.vue']) {
      const source = readFileSync(resolve(process.cwd(), `../src/plugins/duty_records/frontend/${relativePath}`), 'utf8')

      expect(source, relativePath).not.toMatch(/from\s+['"]axios['"]|import\s+axios/)
      expect(source, relativePath).not.toMatch(/\bfetch\s*\(/)
      expect(source, relativePath).not.toMatch(/new\s+WebSocket\s*\(/)
      expect(source, relativePath).toContain('inject: ["httpClient"]')
      expect(source, relativePath).not.toContain('data?.data')
      expect(source, relativePath).not.toContain('/api/tasks')
    }
  })

  it('reads every UI string from its own plugin i18n namespace', async () => {
    // 插件领域文案必须在插件语言包里（plugin.duty_records.*），
    // 不允许写进宿主语言包——宿主不为单个插件维护领域文案。
    // `common.*` 例外：那是宿主通用词（刷新/取消/确定…），插件共享而不复制。
    // 断言取「key 必须在对应语言包中存在」而不是只看前缀：
    // 前缀对但段名写错（如 plugin.duty_records.wrong.*）一样是断链。
    const get = vi.fn(async (url: string) => {
      if (url.endsWith('/users')) return { data: [] }
      if (url.endsWith('/duty')) return { data: [] }
      if (url.endsWith('/records')) return { data: { list: [], maxPage: 1, totalCount: 0, page: 1, pageSize: 20 } }
      return { data: {} }
    })
    const requestedKeys: string[] = []

    mount(DutyPage, {
      props: { apiBase: '/api/plugins/duty_records' },
      global: {
        provide: {
          httpClient: { get, post: vi.fn(async () => ({ data: {} })) },
          pluginSDK: {
            i18n: (key: string) => {
              requestedKeys.push(key)
              return key
            },
          },
        },
        stubs,
      },
    })
    await flushPromises()

    expect(requestedKeys.length).toBeGreaterThan(0)
    const pluginKeys = new Set(flattenKeys(JSON.parse(
      readFileSync(resolve(process.cwd(), '../src/plugins/duty_records/frontend/i18n/zh-CN.json'), 'utf8'),
    )))
    const foreignKeys = requestedKeys.filter(
      (key) => !key.startsWith('common.') && !pluginKeys.has(key),
    )
    expect(
      foreignKeys,
      `页面读取了插件语言包里不存在的 key：\n${foreignKeys.join('\n')}`,
    ).toEqual([])
  })

  it('only shares host common.* keys that actually exist there', async () => {
    // 借用宿主通用词时必须真实命中，否则会静默回落中文兜底（等于没翻译）。
    const source = readFileSync(
      resolve(process.cwd(), '../src/plugins/duty_records/frontend/DutyPage.vue'),
      'utf8',
    )
    const borrowed = [...source.matchAll(/tText\(\s*['"]common\.([a-zA-Z0-9_.]+)['"]/g)]
      .map((match) => `common.${match[1]}`)
    expect(borrowed).not.toEqual([])

    const hostMessages = (await import('@/i18n/locales/zh-CN')).default as unknown
    const hostKeys = new Set(flattenKeys(hostMessages))
    const unknown = [...new Set(borrowed)].filter((key) => !hostKeys.has(key))
    expect(unknown, `宿主语言包缺少这些 common key：\n${unknown.join('\n')}`).toEqual([])
  })

  it('ships the same key set in every declared plugin locale', () => {
    const locales = ['zh-CN', 'zh-TW', 'en', 'ja']
    const keySets = locales.map((locale) => ({
      locale,
      keys: flattenKeys(JSON.parse(readFileSync(
        resolve(process.cwd(), `../src/plugins/duty_records/frontend/i18n/${locale}.json`),
        'utf8',
      ))).sort(),
    }))

    for (const { locale, keys } of keySets.slice(1)) {
      expect(keys, `${locale} 相对 zh-CN 的 key 集合`).toEqual(keySets[0].keys)
    }
    expect(keySets[0].keys).toContain('plugin.duty_records.menu.title')
    expect(keySets[0].keys.filter((key) => key.startsWith('plugin.duty_records.dutyRecords.'))).not.toEqual([])
  })

  it('loads paginated duty records through the registered records API', async () => {
    const get = vi.fn(async (url: string, config?: Record<string, unknown>) => {
      if (url.endsWith('/users')) {
        return { data: [{ id: 2, realName: '运维', userName: 'ops', avatar: null }] }
      }
      if (url.endsWith('/duty')) {
        return {
          data: [{
            userId: 2,
            title: '运维',
            pic: null,
            start: `${currentMonthDate('03')} 00:00:00`,
            end: `${currentMonthDate('03')} 08:05:00`,
          }],
        }
      }
      if (url.endsWith('/records')) {
        expect(config).toEqual({ params: { page: 1, pageSize: 20 } })
        return {
          data: {
            list: [{
              id: 10,
              target_user_name: '运维',
              init_user_name: '管理员',
              init_user: 1,
              init_user_avatar: null,
              start_time: '2026-07-03 08:00:00',
              end_time: '2026-07-03 08:05:00',
              status: 1,
              target_user: 2,
              target_user_avatar: null,
              description: '签到',
            }],
            maxPage: 2,
            totalCount: 21,
            page: 1,
            pageSize: 20,
          },
        }
      }
      return { data: {} }
    })

    const wrapper = mount(DutyPage, {
      props: { apiBase: '/api/plugins/duty_records' },
      global: {
        provide: {
          httpClient: { get, post: vi.fn() },
        },
        stubs,
      },
    })

    await flushPromises()

    expect(get).toHaveBeenCalledWith('/api/plugins/duty_records/records', {
      params: { page: 1, pageSize: 20 },
    })
    expect(wrapper.text()).toContain('签到记录')
    expect(wrapper.text()).toContain('筛选用户')
    expect(wrapper.text()).toContain('补签用户')
    expect(wrapper.text()).not.toContain('筛选/补签用户')
    expect(wrapper.text()).toContain('运维')
    expect(wrapper.text()).toContain('管理员')
    expect(wrapper.text()).toContain('已签到')
    expect(wrapper.text()).toContain('共 21 条')
    expect(wrapper.find('.duty-calendar__avatar').exists()).toBe(true)
    const avatarStyle = (wrapper.vm as any).eventAvatarStyle({ userId: 2, title: '运维', pic: null })
    expect(avatarStyle.backgroundImage).toContain('data:image/svg+xml')
    expect(avatarStyle.backgroundColor).toBe('#fff')
    expect(wrapper.find('.duty-records__user').exists()).toBe(true)
  })

  it('uses the global message tool after check-in instead of rendering an inline success alert', async () => {
    const get = vi.fn(async (url: string) => {
      if (url.endsWith('/users')) return { data: [] }
      if (url.endsWith('/duty')) return { data: [] }
      if (url.endsWith('/records')) return { data: { list: [], maxPage: 1, totalCount: 0, page: 1, pageSize: 20 } }
      return { data: {} }
    })
    const post = vi.fn(async () => ({ data: { msg: '签到成功' } }))

    const notify = vi.fn()
    const wrapper = mount(DutyPage, {
      props: { apiBase: '/api/plugins/duty_records' },
      global: {
        provide: {
          httpClient: { get, post },
          pluginSDK: { notify },
        },
        stubs,
      },
    })

    await flushPromises()
    await wrapper.get('[data-test="duty-check-in-today"]').trigger('click')
    await flushPromises()

    expect(post).toHaveBeenCalledWith('/api/plugins/duty_records/checkin')
    expect(notify).toHaveBeenCalledWith('签到成功', 'success')
    expect(wrapper.find('aside').exists()).toBe(false)
  })
})
