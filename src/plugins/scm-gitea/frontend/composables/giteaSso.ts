interface GiteaSsoTicket {
  ticket: string
  post_url: string
  expires_in: number
}

function isLoopbackHost(hostname: string): boolean {
  const value = hostname.replace(/^\[|\]$/g, '').toLowerCase()
  if (value === 'localhost' || value === 'localhost.localdomain' || value === '::1') return true
  const octets = value.split('.')
  return octets.length === 4 && octets[0] === '127' && octets.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)
}

function validPostUrl(value: string): boolean {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return false
  }
  const secureOrigin = url.protocol === 'https:' || (
    url.protocol === 'http:' && isLoopbackHost(url.hostname)
  )
  const validPath = url.pathname === '/_panel_sso' ||
    /^\/(?:[A-Za-z0-9._~-]+\/)+_panel_sso$/.test(url.pathname)
  return secureOrigin && Boolean(url.hostname) && !url.username && !url.password &&
    validPath && !url.search && !url.hash
}

export function validateSsoTicket(value: unknown): GiteaSsoTicket {
  if (typeof value !== 'object' || value === null) throw new Error('Gitea SSO 响应无效')
  const data = value as Record<string, unknown>
  if (
    Object.keys(data).sort().join('\0') !== ['expires_in', 'post_url', 'ticket'].join('\0') ||
    typeof data.ticket !== 'string' ||
    data.ticket.length > 2048 ||
    !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(data.ticket) ||
    typeof data.post_url !== 'string' ||
    !validPostUrl(data.post_url) ||
    data.expires_in !== 60
  ) {
    throw new Error('Gitea SSO 响应无效')
  }
  return data as unknown as GiteaSsoTicket
}

export function submitSsoTicket(value: GiteaSsoTicket): void {
  const form = document.createElement('form')
  form.method = 'POST'
  form.action = value.post_url
  form.target = '_self'
  form.hidden = true
  const input = document.createElement('input')
  input.type = 'hidden'
  input.name = 'ticket'
  input.value = value.ticket
  form.append(input)
  document.body.append(form)
  form.submit()
}
