import { inject } from 'vue'

export type GiteaI18nParams = Record<string, string | number>

interface GiteaPluginSdkI18n {
  i18n?: (key: string, params?: GiteaI18nParams) => string
}

export interface GiteaI18n {
  t: (key: string, fallback?: string, params?: GiteaI18nParams) => string
}

export function useGiteaI18n(): GiteaI18n {
  const pluginSDK = inject<GiteaPluginSdkI18n | null>('pluginSDK', null)

  function t(key: string, fallback = key, params?: GiteaI18nParams): string {
    let translated: string | undefined
    try {
      translated = pluginSDK?.i18n?.(key, params)
    } catch {
      translated = undefined
    }
    if (translated && translated !== key) return translated
    return fallback.replace(/\{([A-Za-z0-9_]+)\}/g, (match, name: string) => (
      params && Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match
    ))
  }

  return { t }
}
