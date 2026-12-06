const GITEA_PLUGIN_PREFIX = '/api/plugins/scm-gitea'

export const giteaEndpoints = {
  ssoTicket: (): string => `${GITEA_PLUGIN_PREFIX}/sso-ticket`,
  providerBootstrap: (): string => `${GITEA_PLUGIN_PREFIX}/provider/bootstrap`,
}
