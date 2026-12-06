import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { flushPromises, mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
// @ts-ignore - plugin SFC lives outside the web_develop TypeScript root.
import PatrolPage from '../../frontend/PatrolPage.vue'

const stubs = {
  VAlert: { template: '<aside><slot /></aside>' },
  VBtn: {
    props: ['disabled', 'loading'],
    emits: ['click'],
    template: '<button type="button" :disabled="disabled || loading" @click="$emit(\'click\')"><slot /></button>',
  },
  VCard: { template: '<section><slot /></section>' },
  VCardActions: { template: '<footer><slot /></footer>' },
  VCardText: { template: '<main><slot /></main>' },
  VCardTitle: { template: '<h3><slot /></h3>' },
  VDialog: { template: '<div><slot /></div>' },
  VIcon: { template: '<i />' },
  VProgressLinear: { template: '<progress />' },
  VSelect: { template: '<select />' },
  VSpacer: { template: '<span />' },
  VTextarea: { template: '<textarea />' },
  VTextField: { template: '<input />' },
}

describe('device_patrol PatrolPage image management', () => {
  it('keeps its frontend components behind the scoped host HTTP adapter', () => {
    for (const relativePath of ['PatrolDashboardWidget.vue', 'PatrolPage.vue']) {
      const source = readFileSync(resolve(process.cwd(), `../src/plugins/device_patrol/frontend/${relativePath}`), 'utf8')

      expect(source, relativePath).not.toMatch(/from\s+['"]axios['"]|import\s+axios/)
      expect(source, relativePath).not.toMatch(/\bfetch\s*\(/)
      expect(source, relativePath).not.toMatch(/new\s+WebSocket\s*\(/)
      expect(source, relativePath).toContain('inject: ["httpClient"]')
      expect(source, relativePath).not.toContain('data?.data')
      expect(source, relativePath).not.toContain('/api/patrol')
    }

    const page = readFileSync(resolve(process.cwd(), '../src/plugins/device_patrol/frontend/PatrolPage.vue'), 'utf8')
    expect(page).toContain('/upload/presign')
    expect(page).toContain('/upload/complete')
    expect(page).toContain('/images/reorder')
    expect(page).toContain('/images')
    expect(page).not.toContain('/upload/merge')
  })

  it('loads paginated record pages from the plugin records API', async () => {
    const get = vi.fn(async (url: string, config?: Record<string, any>) => {
      if (url.endsWith('/records')) {
        const page = Number(config?.params?.page || 1)
        return {
          data: {
            list: [{
              id: page,
              title: `第 ${page} 页记录`,
              content: '设备巡检记录内容完整。',
              status: '正常',
              images: [],
            }],
            currentPage: page,
            maxPage: 3,
            totalCount: 45,
          },
        }
      }
      return { data: {} }
    })

    const wrapper = mount(PatrolPage, {
      props: { apiBase: '/api/plugins/device_patrol' },
      global: {
        provide: {
          httpClient: { delete: vi.fn(), get, post: vi.fn(), put: vi.fn() },
        },
        stubs,
      },
    })

    await flushPromises()

    expect(get).toHaveBeenCalledWith('/api/plugins/device_patrol/records', {
      params: { page: 1, pageSize: 20 },
    })
    expect(wrapper.text()).toContain('第 1 / 3 页，共 45 条')

    const nextButton = wrapper.findAll('button').find((button) => button.text() === '下一页')
    expect(nextButton).toBeTruthy()
    await nextButton!.trigger('click')
    await flushPromises()

    expect(get).toHaveBeenLastCalledWith('/api/plugins/device_patrol/records', {
      params: { page: 2, pageSize: 20 },
    })
    expect(wrapper.text()).toContain('第 2 / 3 页，共 45 条')
    expect(wrapper.text()).toContain('第 2 页记录')
  })

  it('calls registered edit-image and reorder APIs from the edit dialog', async () => {
    const hashA = 'a'.repeat(64)
    const hashB = 'b'.repeat(64)
    const hashC = 'c'.repeat(64)
    const record = {
      id: 7,
      title: '机房巡检',
      content: '设备状态正常，已完成例行检查。',
      status: '正常',
      images: [{ hash: hashA }, { hash: hashB }],
    }
    const get = vi.fn(async (url: string, config?: Record<string, unknown>) => {
      if (url.endsWith('/records')) {
        expect(config).toEqual({ params: { page: 1, pageSize: 20 } })
        return { data: { list: [record] } }
      }
      return { data: {} }
    })
    const put = vi.fn(async () => ({ data: { status: 1 } }))
    const post = vi.fn(async () => ({ data: { status: 1 } }))

    const wrapper = mount(PatrolPage, {
      props: { apiBase: '/api/plugins/device_patrol' },
      global: {
        provide: {
          httpClient: { delete: vi.fn(), get, post, put },
        },
        stubs,
      },
    })

    await flushPromises()
    const vm = wrapper.vm as any

    vm.openEdit(record)
    expect(vm.imageHashes).toEqual([hashA, hashB])

    await vm.removeImage(hashA)
    expect(put).toHaveBeenCalledWith('/api/plugins/device_patrol/records/7/images', {
      add: [],
      remove: [hashA],
    })
    expect(vm.imageHashes).toEqual([hashB])

    vm.imageHashes = [hashB, hashA]
    await vm.moveImage(1, -1)
    expect(post).toHaveBeenCalledWith('/api/plugins/device_patrol/records/7/images/reorder', {
      order: [{ hash: hashA }, { hash: hashB }],
    })
    expect(vm.imageHashes).toEqual([hashA, hashB])

    vm.uploadOneImage = vi.fn(async () => hashC)
    await vm.uploadImages({ target: { files: [{ name: 'photo.png' }], value: 'photo.png' } })
    expect(put).toHaveBeenLastCalledWith('/api/plugins/device_patrol/records/7/images', {
      add: [hashC],
      remove: [],
    })
    expect(vm.imageHashes).toEqual([hashA, hashB, hashC])
  })

  it('loads record detail before resolving detail images', async () => {
    const listHash = 'd'.repeat(64)
    const detailHash = 'e'.repeat(64)
    const listRecord = {
      id: 8,
      title: '列表摘要',
      content: '列表摘要内容',
      status: '正常',
      images: [{ hash: listHash }],
    }
    const detailRecord = {
      id: 8,
      title: '详情标题',
      content: '详情接口返回的完整巡检内容。',
      status: '待观察',
      images: [{ hash: detailHash }],
    }
    const get = vi.fn(async (url: string, config?: Record<string, unknown>) => {
      if (url.endsWith('/records')) {
        return { data: { list: [listRecord] } }
      }
      if (url.endsWith('/records/8')) {
        expect(config).toBeUndefined()
        return { data: { status: 1, data: detailRecord } }
      }
      if (url.endsWith(`/images/${detailHash}`)) {
        expect(config).toEqual({ responseType: 'blob' })
        return { data: { status: 1, data: { hash: detailHash, url: 'https://s3.test/detail.png' } } }
      }
      throw new Error(`unexpected GET ${url}`)
    })

    const wrapper = mount(PatrolPage, {
      props: { apiBase: '/api/plugins/device_patrol' },
      global: {
        provide: {
          httpClient: { delete: vi.fn(), get, post: vi.fn(), put: vi.fn() },
        },
        stubs,
      },
    })

    await flushPromises()
    const vm = wrapper.vm as any

    await vm.openDetail(listRecord)

    expect(get).toHaveBeenCalledWith('/api/plugins/device_patrol/records/8')
    expect(get).toHaveBeenCalledWith(`/api/plugins/device_patrol/images/${detailHash}`, { responseType: 'blob' })
    expect(get).not.toHaveBeenCalledWith(`/api/plugins/device_patrol/images/${listHash}`, { responseType: 'blob' })
    expect(vm.detailRecord.title).toBe('详情标题')
    expect(vm.detailImages).toEqual([{ hash: detailHash, url: 'https://s3.test/detail.png' }])
  })
})
