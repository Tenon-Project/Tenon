import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import zhCN from '../../frontend/i18n/zh-CN.json'
import en from '../../frontend/i18n/en.json'
import enUS from '../../frontend/i18n/en-US.json'
import { bootstrapStates } from '../../frontend/composables/providerBootstrap.ts'

type Dictionary = { [key: string]: string | Dictionary }

function flatten(value: Dictionary, prefix = ''): Record<string, string> {
  return Object.fromEntries(Object.entries(value).flatMap(([key, entry]) => {
    const path = prefix ? `${prefix}.${key}` : key
    return typeof entry === 'string' ? [[path, entry]] : Object.entries(flatten(entry, path))
  }))
}

describe('Gitea locale parity', () => {
  const dictionaries = { 'zh-CN': flatten(zhCN), en: flatten(en), 'en-US': flatten(enUS) }

  it('keeps identical nonempty keys and interpolation tokens across supported locales', () => {
    const reference = dictionaries['zh-CN']
    for (const [locale, entries] of Object.entries(dictionaries)) {
      expect(Object.keys(entries).sort(), locale).toEqual(Object.keys(reference).sort())
      for (const [key, value] of Object.entries(entries)) {
        expect(value.trim(), `${locale}:${key}`).not.toBe('')
        expect(value.match(/\{[^{}]+\}/g) ?? [], `${locale}:${key}`).toEqual(reference[key].match(/\{[^{}]+\}/g) ?? [])
        if (locale !== 'zh-CN') expect(value, key).not.toMatch(/[\u3400-\u9fff]/)
      }
    }
    expect(dictionaries.en).toEqual(dictionaries['en-US'])
  })

  it('registers every runtime key and keeps fallback copy aligned with the Chinese dictionary', () => {
    const files = ['GiteaLauncher.vue', 'GiteaProviderAdmin.vue', 'composables/useGiteaApi.ts']
    const used = new Set<string>()
    for (const file of files) {
      const directory = dirname(fileURLToPath(import.meta.url).replace(/^\/@fs\//, '/'))
      const source = readFileSync(resolve(directory, '../../frontend', file), 'utf8')
      for (const match of source.matchAll(/t\('(scm_gitea\.[^']+)'(?:, '([^']+)')?\)/g)) {
        used.add(match[1])
        expect(dictionaries['zh-CN'][match[1]], match[1]).toBeTruthy()
        if (match[2] !== undefined) expect(dictionaries['zh-CN'][match[1]], match[1]).toBe(match[2])
      }
    }
    for (const state of [...bootstrapStates, 'uninitialized']) used.add(`scm_gitea.provider.states.${state}`)
    for (const code of ['bootstrap_provision_failed', 'bootstrap_cleanup_failed']) used.add(`scm_gitea.provider.errors.${code}`)
    expect([...used].sort()).toEqual(Object.keys(dictionaries['zh-CN']).sort())
  })
})
