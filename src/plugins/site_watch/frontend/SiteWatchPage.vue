<template>
  <div class="site-watch-page">
    <header class="site-watch-page__header">
      <div class="site-watch-page__heading">
        <h2>{{ $t("plugin.site_watch.title") }}</h2>
      </div>
      <div class="site-watch-page__actions">
        <v-btn variant="text" prepend-icon="mdi-refresh" :loading="loading" @click="reload">
          {{ $t("plugin.site_watch.action.refresh") }}
        </v-btn>
        <v-btn color="primary" prepend-icon="mdi-plus" @click="openSiteDialog()">
          {{ $t("plugin.site_watch.action.createSite") }}
        </v-btn>
      </div>
    </header>

    <v-alert v-if="errorMessage" type="error" variant="tonal" class="mb-4" closable @click:close="errorMessage = ''">
      {{ errorMessage }}
      <template #append>
        <v-btn variant="text" size="small" @click="reload">{{ $t("plugin.site_watch.action.refresh") }}</v-btn>
      </template>
    </v-alert>

    <v-skeleton-loader v-if="loading && !sites.length" type="table-row@4" />

    <v-card v-else-if="!sites.length" variant="outlined" class="site-watch-page__empty">
      <v-card-text class="text-center">
        <StateIllustration name="no-sites" />
        <p class="text-h6 mb-4">{{ $t("plugin.site_watch.empty.sites") }}</p>
        <v-btn color="primary" prepend-icon="mdi-plus" @click="openSiteDialog()">
          {{ $t("plugin.site_watch.action.createSite") }}
        </v-btn>
      </v-card-text>
    </v-card>

    <div v-else class="site-watch-page__list">
      <v-card v-for="site in sites" :key="site.id" variant="outlined" class="site-watch-card">
        <v-card-item>
          <template #prepend>
            <v-icon :color="statusColor(site.status)" :icon="statusIcon(site.status)" />
          </template>
          <v-card-title class="site-watch-card__title">
            {{ site.name }}
            <v-chip size="x-small" :color="statusColor(site.status)" variant="flat" class="ml-2">
              {{ statusText(site.status) }}
            </v-chip>
          </v-card-title>
          <v-card-subtitle class="site-watch-card__domain">{{ site.domain }}</v-card-subtitle>
          <template #append>
            <v-menu>
              <template #activator="{ props: menuProps }">
                <v-btn
                  variant="text"
                  size="small"
                  icon="mdi-dots-vertical"
                  v-bind="menuProps"
                  :aria-label="$t('plugin.site_watch.action.edit')"
                />
              </template>
              <v-list density="compact">
                <v-list-item prepend-icon="mdi-pencil" :title="$t('plugin.site_watch.action.edit')" @click="openSiteDialog(site)" />
                <v-list-item
                  prepend-icon="mdi-plus"
                  :title="$t('plugin.site_watch.action.createEndpoint')"
                  @click="openEndpointDialog(site)"
                />
                <v-divider />
                <v-list-item
                  prepend-icon="mdi-delete"
                  base-color="error"
                  :title="$t('plugin.site_watch.action.delete')"
                  @click="confirmDeleteSite(site)"
                />
              </v-list>
            </v-menu>
          </template>
        </v-card-item>

        <v-divider />

        <v-card-text>
          <div v-if="!site.endpoints.length" class="site-watch-card__empty">
            <span>{{ $t("plugin.site_watch.empty.endpoints") }}</span>
            <v-btn variant="text" size="small" color="primary" @click="openEndpointDialog(site)">
              {{ $t("plugin.site_watch.action.createEndpoint") }}
            </v-btn>
          </div>
          <v-table v-else density="compact" class="site-watch-card__table">
            <thead>
              <tr>
                <th>{{ $t("plugin.site_watch.field.name") }}</th>
                <th>{{ $t("plugin.site_watch.field.probeKind") }}</th>
                <th class="site-watch-col-latency">{{ $t("plugin.site_watch.field.latency") }}</th>
                <th class="site-watch-col-checked">{{ $t("plugin.site_watch.field.lastCheckedAt") }}</th>
                <th class="text-right" />
              </tr>
            </thead>
            <tbody>
              <tr v-for="endpoint in site.endpoints" :key="endpoint.id">
                <td>
                  <div class="site-watch-card__endpoint">
                    <v-icon size="14" :color="statusColor(endpoint.status)" :icon="statusIcon(endpoint.status)" />
                    <span>{{ endpoint.name }}</span>
                    <span class="text-medium-emphasis">{{ endpoint.path }}</span>
                  </div>
                </td>
                <td>{{ kindText(endpoint.probeKind) }}</td>
                <td class="site-watch-col-latency">{{ latencyText(endpoint) }}</td>
                <td class="site-watch-col-checked">{{ displayDateTime(endpoint.lastCheckedAt) }}</td>
                <td class="text-right">
                  <v-btn
                    variant="text"
                    size="x-small"
                    icon="mdi-pencil"
                    :aria-label="$t('plugin.site_watch.action.edit')"
                    @click="openEndpointDialog(site, endpoint)"
                  />
                  <v-btn
                    variant="text"
                    size="x-small"
                    icon="mdi-delete"
                    color="error"
                    :title="$t('plugin.site_watch.action.delete')"
                    :aria-label="$t('plugin.site_watch.action.delete')"
                    @click="confirmDeleteEndpoint(site, endpoint)"
                  />
                </td>
              </tr>
            </tbody>
          </v-table>
        </v-card-text>
      </v-card>
    </div>

    <v-dialog v-model="siteDialog.open" max-width="560">
      <v-card>
        <v-card-title>
          {{ siteDialog.site ? $t("plugin.site_watch.action.edit") : $t("plugin.site_watch.action.createSite") }}
        </v-card-title>
        <v-card-text>
          <v-form ref="siteForm" @submit.prevent="submitSite">
            <v-text-field
              v-model="siteDialog.name"
              :label="$t('plugin.site_watch.field.name')"
              :rules="[requiredRule]"
              variant="outlined"
              density="comfortable"
              hide-details="auto"
              required
              class="mb-2"
            />
            <v-text-field
              v-model="siteDialog.domain"
              :label="$t('plugin.site_watch.field.domain')"
              :rules="[requiredRule, domainRule]"
              variant="outlined"
              density="comfortable"
              hide-details="auto"
              required
              placeholder="https://example.com"
              class="mb-2"
            />
            <v-textarea
              v-model="siteDialog.description"
              :label="$t('plugin.site_watch.field.description')"
              variant="outlined"
              density="comfortable"
              hide-details="auto"
              rows="2"
            />
          </v-form>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="siteDialog.open = false">取消</v-btn>
          <v-btn color="primary" :loading="siteDialog.saving" @click="submitSite">保存</v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <v-dialog v-model="endpointDialog.open" max-width="640" scrollable>
      <v-card>
        <v-card-title>
          {{ endpointDialog.endpoint ? $t("plugin.site_watch.action.edit") : $t("plugin.site_watch.action.createEndpoint") }}
        </v-card-title>
        <v-card-text>
          <v-form ref="endpointForm" @submit.prevent="submitEndpoint">
            <v-text-field
              v-model="endpointDialog.name"
              :label="$t('plugin.site_watch.field.name')"
              :rules="[requiredRule]"
              variant="outlined"
              density="comfortable"
              hide-details="auto"
              required
              class="mb-2"
            />
            <v-select
              v-model="endpointDialog.probeKind"
              :label="$t('plugin.site_watch.field.probeKind')"
              :items="probeKindItems"
              item-title="title"
              item-value="value"
              variant="outlined"
              density="comfortable"
              hide-details="auto"
              required
              class="mb-2"
            />
            <v-text-field
              v-if="endpointDialog.probeKind === 'http'"
              v-model="endpointDialog.path"
              :label="$t('plugin.site_watch.field.path')"
              variant="outlined"
              density="comfortable"
              hide-details="auto"
              class="mb-2"
            />
            <v-text-field
              v-if="endpointDialog.probeKind === 'tcp'"
              v-model.number="endpointDialog.tcpPort"
              :label="$t('plugin.site_watch.field.tcpPort')"
              type="number"
              variant="outlined"
              density="comfortable"
              hide-details="auto"
              required
              class="mb-2"
            />
            <v-text-field
              v-if="endpointDialog.probeKind === 'http'"
              v-model="endpointDialog.expectedStatus"
              :label="$t('plugin.site_watch.field.expectedStatus')"
              variant="outlined"
              density="comfortable"
              hide-details="auto"
              placeholder="200,301"
              class="mb-2"
            />
            <v-text-field
              v-if="endpointDialog.probeKind === 'http'"
              v-model="endpointDialog.keyword"
              :label="$t('plugin.site_watch.field.keyword')"
              variant="outlined"
              density="comfortable"
              hide-details="auto"
              class="mb-2"
            />
            <v-row dense>
              <v-col cols="6">
                <v-text-field
                  v-model.number="endpointDialog.heartbeatInterval"
                  :label="$t('plugin.site_watch.field.heartbeatInterval')"
                  type="number"
                  variant="outlined"
                  density="comfortable"
                  hide-details="auto"
                />
              </v-col>
              <v-col cols="6">
                <v-text-field
                  v-model.number="endpointDialog.timeoutSeconds"
                  :label="$t('plugin.site_watch.field.timeoutSeconds')"
                  type="number"
                  variant="outlined"
                  density="comfortable"
                  hide-details="auto"
                />
              </v-col>
            </v-row>
            <v-row dense>
              <v-col cols="6">
                <v-text-field
                  v-model.number="endpointDialog.failureThreshold"
                  :label="$t('plugin.site_watch.field.failureThreshold')"
                  type="number"
                  variant="outlined"
                  density="comfortable"
                  hide-details="auto"
                />
              </v-col>
              <v-col cols="6">
                <v-text-field
                  v-model.number="endpointDialog.certExpiryDays"
                  :label="$t('plugin.site_watch.field.certExpiryDays')"
                  type="number"
                  variant="outlined"
                  density="comfortable"
                  hide-details="auto"
                />
              </v-col>
            </v-row>
          </v-form>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="endpointDialog.open = false">取消</v-btn>
          <v-btn color="primary" :loading="endpointDialog.saving" @click="submitEndpoint">保存</v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <v-dialog v-model="deleteDialog.open" max-width="480">
      <v-card>
        <v-card-title>{{ $t("plugin.site_watch.action.delete") }}</v-card-title>
        <v-card-text>{{ deleteDialog.message }}</v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="deleteDialog.open = false">取消</v-btn>
          <v-btn color="error" :loading="deleteDialog.saving" @click="performDelete">删除</v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <v-snackbar v-model="snackbar.open" :color="snackbar.color" timeout="3000">
      {{ snackbar.message }}
    </v-snackbar>
  </div>
</template>

<script>
import { StateIllustration } from '@tenon/plugin-ui'
const STATUS_COLORS = {
  up: "success",
  down: "error",
  pending: "grey",
  maintenance: "warning",
};

const STATUS_ICONS = {
  up: "mdi-check-circle",
  down: "mdi-alert-circle",
  pending: "mdi-clock-outline",
  maintenance: "mdi-wrench-clock",
};

/**
 * 站点观测页面：站点与端点的列表、创建、编辑与删除。
 *
 * 全部数据来自插件后端 `/api/plugins/site_watch`，不保留任何本地假数据。
 */
export default {
  components: { StateIllustration },
  name: "SiteWatchPage",
  inject: {
    httpClient: { default: null },
  },
  props: {
    apiBase: {
      type: String,
      default: "/api/plugins/site_watch",
    },
  },
  data() {
    return {
      sites: [],
      loading: false,
      errorMessage: "",
      eventSource: null,
      streamReconnects: 0,
      streamTimer: null,
      siteDialog: {
        open: false,
        saving: false,
        site: null,
        name: "",
        domain: "",
        description: "",
      },
      endpointDialog: {
        open: false,
        saving: false,
        site: null,
        endpoint: null,
        name: "",
        probeKind: "http",
        path: "/",
        tcpPort: null,
        expectedStatus: "200",
        keyword: "",
        heartbeatInterval: 60,
        timeoutSeconds: 10,
        failureThreshold: 3,
        certExpiryDays: 14,
      },
      deleteDialog: {
        open: false,
        saving: false,
        message: "",
        target: null,
        kind: "",
      },
      snackbar: {
        open: false,
        message: "",
        color: "success",
      },
    };
  },
  computed: {
    probeKindItems() {
      return ["http", "tcp", "ping", "dns", "tls"].map((value) => ({
        value,
        title: this.kindText(value),
      }));
    },
  },
  watch: {
    "siteDialog.open"(open) {
      if (!open) {
        this.$nextTick(() => this.$refs.siteForm?.resetValidation?.());
      }
    },
    "endpointDialog.open"(open) {
      if (!open) {
        this.$nextTick(() => this.$refs.endpointForm?.resetValidation?.());
      }
    },
  },
  mounted() {
    this.reload();
    this.connectStatusStream();
  },
  beforeUnmount() {
    this.closeStatusStream();
  },
  methods: {
    requiredRule(value) {
      return (value !== null && value !== undefined && String(value).trim() !== "") || "必填";
    },
    domainRule(value) {
      const text = String(value || "").trim();
      if (!text) return "必填";
      const host = text.replace(/^https?:\/\//i, "").split(/[/:?#]/, 1)[0].trim();
      // WHATWG URL 对大量非法串宽容（如 "!!" 可解析出 hostname），
      // 这里按域名语法直接校验：段以字母/数字起止，或为合法 IP 字面量。
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
      if (host === "localhost") return true;
      const labels = host.toLowerCase().split(".");
      const valid =
        host.length <= 253 &&
        labels.length >= 2 &&
        labels.every((label) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
      return valid || "域名格式不正确";
    },
    statusText(status) {
      const key = `plugin.site_watch.status.${status}`;
      return this.$te(key) ? this.$t(key) : status;
    },
    kindText(kind) {
      const key = `plugin.site_watch.kind.${kind}`;
      return this.$te(key) ? this.$t(key) : kind;
    },
    statusColor(status) {
      return STATUS_COLORS[status] || "grey";
    },
    statusIcon(status) {
      return STATUS_ICONS[status] || "mdi-help-circle-outline";
    },
    displayDateTime(value) {
      if (!value) return "—";
      // 插件前端运行时编译不解析宿主 "@/ " 别名，时间格式化必须自包含。
      const parsed = new Date(value);
      if (Number.isNaN(parsed.getTime())) return String(value);
      return parsed.toLocaleString("zh-CN", { hour12: false });
    },
    latencyText(endpoint) {
      const latency = endpoint.lastLatencyMs;
      if (typeof latency === "number") {
        return `${Math.round(latency)} ms`;
      }
      return endpoint.status === "down" ? "—" : "—";
    },
    requireClient() {
      if (!this.httpClient || typeof this.httpClient.get !== "function") {
        throw new Error("插件 HTTP 客户端未注入");
      }
      return this.httpClient;
    },
    payloadOf(response) {
      return response?.data ?? response;
    },
    notify(message, color = "success") {
      this.snackbar = { open: true, message, color };
    },
    async connectStatusStream() {
      try {
        const client = this.requireClient();
        const response = await client.get(`${this.apiBase}/streams/endpoint-status/ticket`);
        const payload = this.payloadOf(response) || {};
        const url = String(payload.url || "");
        if (!url) return;
        this.closeStatusStream();
        const source = new EventSource(url);
        this.eventSource = source;
        source.onmessage = (event) => this.handleStatusEvent(event);
        source.onopen = () => { this.streamReconnects = 0; };
        source.onerror = () => {
          this.closeStatusStream();
          this.scheduleStreamReconnect();
        };
      } catch (error) {
        this.scheduleStreamReconnect();
      }
    },
    handleStatusEvent(event) {
      let payload;
      try {
        payload = JSON.parse(String(event?.data || "{}"));
      } catch (error) {
        return;
      }
      // 宿主 SSE wire 格式为 snake_case 的 event_type；保留 eventType 兼容。
      const eventType = payload?.event_type ?? payload?.eventType;
      if (eventType !== "endpoint.status" || !payload?.data) return;
      const change = payload.data;
      for (const site of this.sites) {
        const endpoint = (site.endpoints || []).find((item) => item.id === change.endpointId);
        if (!endpoint) continue;
        endpoint.status = change.status;
        if (typeof change.latencyMs === "number") endpoint.lastLatencyMs = change.latencyMs;
        endpoint.lastCheckedAt = change.checkedAt || endpoint.lastCheckedAt;
      }
      this.recomputeSiteStatuses();
    },
    recomputeSiteStatuses() {
      const statusesOf = (site) => (site.endpoints || [])
        .filter((item) => item.active !== false)
        .map((item) => item.status);
      for (const site of this.sites) {
        const statuses = statusesOf(site);
        if (!statuses.length) { site.status = "pending"; continue; }
        if (statuses.includes("down")) site.status = "down";
        else if (statuses.includes("pending")) site.status = "pending";
        else if (statuses.includes("maintenance")) site.status = "maintenance";
        else site.status = "up";
        site.downCount = statuses.filter((item) => item === "down").length;
      }
    },
    scheduleStreamReconnect() {
      if (this.streamReconnects >= 5 || this.streamTimer) return;
      const delay = 1000 * 2 ** this.streamReconnects++;
      this.streamTimer = setTimeout(() => {
        this.streamTimer = null;
        this.connectStatusStream();
      }, delay);
    },
    closeStatusStream() {
      if (this.streamTimer) {
        clearTimeout(this.streamTimer);
        this.streamTimer = null;
      }
      if (this.eventSource) {
        this.eventSource.close();
        this.eventSource = null;
      }
    },
    async reload() {
      this.loading = true;
      this.errorMessage = "";
      try {
        const response = await this.requireClient().get(`${this.apiBase}/sites`, {
          params: { page: 1, pageSize: 100 },
        });
        const payload = this.payloadOf(response);
        this.sites = (payload?.list || []).map((site) => ({
          ...site,
          endpoints: site.endpoints || [],
        }));
        this.streamReconnects = 0;
      } catch (error) {
        this.errorMessage = error?.message || "加载站点失败";
        this.sites = [];
      } finally {
        this.loading = false;
      }
    },
    openSiteDialog(site = null) {
      this.siteDialog = {
        open: true,
        saving: false,
        site,
        name: site?.name || "",
        domain: site?.domain || "",
        description: site?.description || "",
      };
    },
    async submitSite() {
      const form = this.$refs.siteForm;
      if (form && typeof form.validate === "function") {
        const result = await form.validate();
        if (!result?.valid) return;
      }
      const dialog = this.siteDialog;
      dialog.saving = true;
      try {
        const body = {
          name: dialog.name.trim(),
          domain: dialog.domain.trim(),
          description: dialog.description || "",
        };
        if (dialog.site) {
          await this.requireClient().put(`${this.apiBase}/sites/${dialog.site.id}`, body);
        } else {
          await this.requireClient().post(`${this.apiBase}/sites`, body);
        }
        dialog.open = false;
        this.notify("已保存");
        await this.reload();
      } catch (error) {
        this.notify(error?.message || "保存失败", "error");
      } finally {
        dialog.saving = false;
      }
    },
    openEndpointDialog(site, endpoint = null) {
      this.endpointDialog = {
        open: true,
        saving: false,
        site,
        endpoint,
        name: endpoint?.name || "",
        probeKind: endpoint?.probeKind || "http",
        path: endpoint?.path || "/",
        tcpPort: endpoint?.tcpPort ?? null,
        expectedStatus: endpoint?.expectedStatus || "200",
        keyword: endpoint?.keyword || "",
        heartbeatInterval: endpoint?.heartbeatInterval ?? 60,
        timeoutSeconds: endpoint?.timeoutSeconds ?? 10,
        failureThreshold: endpoint?.failureThreshold ?? 3,
        certExpiryDays: endpoint?.certExpiryDays ?? 14,
      };
    },
    async submitEndpoint() {
      const form = this.$refs.endpointForm;
      if (form && typeof form.validate === "function") {
        const result = await form.validate();
        if (!result?.valid) return;
      }
      const dialog = this.endpointDialog;
      dialog.saving = true;
      try {
        const body = {
          siteId: dialog.site.id,
          name: dialog.name.trim(),
          probeKind: dialog.probeKind,
          path: dialog.path || "/",
          tcpPort: dialog.probeKind === "tcp" ? dialog.tcpPort : null,
          expectedStatus: dialog.expectedStatus || "200",
          keyword: dialog.keyword || "",
          heartbeatInterval: Number(dialog.heartbeatInterval) || 60,
          timeoutSeconds: Number(dialog.timeoutSeconds) || 10,
          failureThreshold: Number(dialog.failureThreshold) || 3,
          certExpiryDays:
            dialog.certExpiryDays === null || dialog.certExpiryDays === ""
              ? null
              : Number(dialog.certExpiryDays),
        };
        if (dialog.endpoint) {
          await this.requireClient().put(`${this.apiBase}/endpoints/${dialog.endpoint.id}`, body);
        } else {
          await this.requireClient().post(`${this.apiBase}/endpoints`, body);
        }
        dialog.open = false;
        this.notify("已保存");
        await this.reload();
      } catch (error) {
        this.notify(error?.message || "保存失败", "error");
      } finally {
        dialog.saving = false;
      }
    },
    confirmDeleteSite(site) {
      this.deleteDialog = {
        open: true,
        saving: false,
        kind: "site",
        target: site,
        message: this.$t("plugin.site_watch.confirm.deleteSite", { name: site.name }),
      };
    },
    confirmDeleteEndpoint(site, endpoint) {
      this.deleteDialog = {
        open: true,
        saving: false,
        kind: "endpoint",
        target: { site, endpoint },
        message: this.$t("plugin.site_watch.confirm.deleteEndpoint", { name: endpoint.name }),
      };
    },
    async performDelete() {
      const dialog = this.deleteDialog;
      dialog.saving = true;
      try {
        if (dialog.kind === "site") {
          await this.requireClient().delete(`${this.apiBase}/sites/${dialog.target.id}`);
        } else {
          await this.requireClient().delete(`${this.apiBase}/endpoints/${dialog.target.endpoint.id}`);
        }
        dialog.open = false;
        this.notify("已删除");
        await this.reload();
      } catch (error) {
        this.notify(error?.message || "删除失败", "error");
      } finally {
        dialog.saving = false;
      }
    },
  },
};
</script>

<style scoped>
.site-watch-page {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}

.site-watch-page__header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.site-watch-page__heading h2 {
  display: none;
}

.site-watch-page__heading p {
  margin: 0;
  color: rgba(var(--v-theme-on-surface), 0.65);
  font-size: 13px;
}

.site-watch-page__actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.site-watch-page__list {
  display: grid;
  gap: 14px;
  min-width: 0;
}

.site-watch-page__empty {
  padding: 12px;
}

.site-watch-card__title {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  font-size: 15px;
}

.site-watch-card__domain {
  overflow-wrap: anywhere;
}

.site-watch-card__empty {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  color: rgba(var(--v-theme-on-surface), 0.6);
  font-size: 13px;
}

.site-watch-card__table {
  min-width: 0;
}

.site-watch-card__endpoint {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.site-watch-card__endpoint span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@media (max-width: 600px) {
  .site-watch-page__header {
    align-items: stretch;
  }

  .site-watch-page__actions {
    width: 100%;
  }

  /* 小屏隐藏低频列，避免表头竖排断行与操作按钮截断。 */
  .site-watch-card__table .site-watch-col-checked,
  .site-watch-card__table .site-watch-col-latency {
    display: none;
  }

  .site-watch-card__table td:last-child {
    white-space: nowrap;
  }
}
</style>
