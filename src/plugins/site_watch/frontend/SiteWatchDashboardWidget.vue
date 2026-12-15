<template>
  <div class="site-watch-widget dashboard-module-body" :class="`site-watch-widget--${dashboardSize}`">
    <div class="dashboard-module-kpis site-watch-widget__kpis" style="--dashboard-kpi-columns: 3">
      <div class="dashboard-module-kpi dashboard-module-kpi--primary" @click="openPage">
        <span class="dashboard-module-kpi__label">站点总数</span>
        <strong class="dashboard-module-kpi__value">{{ sites.length }}</strong>
      </div>
      <div class="dashboard-module-kpi dashboard-module-kpi--success" @click="openPage">
        <span class="dashboard-module-kpi__label">正常站点</span>
        <strong class="dashboard-module-kpi__value">{{ upCount }}</strong>
      </div>
      <div
        class="dashboard-module-kpi site-watch-widget__metric"
        :class="[metricTone, downCount > 0 ? 'dashboard-module-kpi--error' : 'dashboard-module-kpi--success']"
        @click="openPage"
      >
        <span class="dashboard-module-kpi__label">{{ metricLabel }}</span>
        <strong class="dashboard-module-kpi__value">{{ downCount }}</strong>
      </div>
    </div>

    <div v-if="dashboardSize !== 'small'" class="site-watch-widget__list">
      <PluginStateView
        :state="loading && !sites.length ? 'loading' : failed && !sites.length ? 'error' : !visibleSites.length ? 'empty' : 'ready'"
        :skeleton-rows="3"
        :title="failed ? '加载站点状态失败' : $t('plugin.site_watch.empty.sites')"
        @retry="fetchSummary"
      >
        <div
          v-for="item in visibleSites"
          :key="item.id"
          class="site-watch-widget__item"
          @click="openPage"
        >
          <span class="site-watch-widget__dot" :class="`site-watch-widget__dot--${item.status}`" />
          <div class="site-watch-widget__text">
            <strong>{{ item.name }}</strong>
            <p>{{ statusText(item.status) }} · {{ item.endpointCount }} {{ endpointUnit }}</p>
          </div>
          <span
            class="dashboard-module-status"
            :class="`dashboard-module-status--${statusTone(item.status)}`"
          >
            <i class="dashboard-module-status__dot" />
            {{ statusText(item.status) }}
          </span>
        </div>
      </PluginStateView>
    </div>
  </div>
</template>

<script>
import { PluginStateView } from "@tenon/plugin-ui";

export default {
  name: "SiteWatchDashboardWidget",
  components: { PluginStateView },
  inject: {
    httpClient: { default: null },
  },
  props: {
    dashboardSize: {
      type: String,
      default: "medium",
    },
    apiBase: {
      type: String,
      default: "/api/plugins/site_watch",
    },
  },
  data() {
    return {
      sites: [],
      loading: false,
      failed: false,
    };
  },
  computed: {
    upCount() {
      return this.sites.filter((item) => item.status === "up").length;
    },
    downCount() {
      return this.sites.filter((item) => item.status === "down").length;
    },
    metricLabel() {
      return this.failed ? "—" : this.downCount > 0 ? "故障站点" : "全部正常";
    },
    metricTone() {
      if (this.failed) return "site-watch-widget__metric--muted";
      return this.downCount > 0
        ? "site-watch-widget__metric--danger"
        : "site-watch-widget__metric--ok";
    },
    visibleSites() {
      const limit = this.dashboardSize === "wide" ? 6 : 4;
      return this.sites.slice(0, limit);
    },
    endpointUnit() {
      return this.$t("plugin.site_watch.endpoints");
    },
  },
  mounted() {
    this.loadSites();
  },
  methods: {
    openPage() {
      this.$router?.push("/plugins/site_watch/page");
    },
    statusTone(status) {
      if (status === "up") return "success";
      if (status === "down") return "error";
      return "warning";
    },
    statusText(status) {
      const key = `plugin.site_watch.status.${status}`;
      return this.$te(key) ? this.$t(key) : status;
    },
    async loadSites() {
      if (!this.httpClient || typeof this.httpClient.get !== "function") {
        this.failed = true;
        return;
      }
      this.loading = true;
      try {
        const response = await this.httpClient.get(`${this.apiBase}/sites`, {
          params: { page: 1, pageSize: this.dashboardSize === "wide" ? 6 : 4 },
        });
        const payload = response?.data ?? response;
        this.sites = payload?.list || [];
        this.failed = false;
      } catch (error) {
        this.sites = [];
        this.failed = true;
      } finally {
        this.loading = false;
      }
    },
  },
};
</script>

<style scoped>
.site-watch-widget {
  gap: 10px;
}

.site-watch-widget .dashboard-module-kpi {
  cursor: pointer;
}

.site-watch-widget__list {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 0;
}

.site-watch-widget__item {
  display: grid;
  grid-template-columns: 10px minmax(0, 1fr) auto;
  align-items: center;
  min-width: 0;
  gap: 10px;
  padding: 8px 4px;
  border-bottom: 1px solid rgba(var(--v-border-color), 0.08);
  cursor: pointer;
  transition: opacity var(--tenon-motion-duration-short, 150ms) var(--tenon-motion-ease-standard, cubic-bezier(0.25, 0.1, 0.25, 1));
}

.site-watch-widget__item:hover {
  background: rgba(var(--v-theme-on-surface), 0.025);
}

.site-watch-widget__item:last-child {
  border-bottom: 0;
}

.site-watch-widget__dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: rgba(var(--v-theme-on-surface), 0.35);
}

.site-watch-widget__dot--up {
  background: rgb(var(--v-theme-success));
}

.site-watch-widget__dot--down {
  background: rgb(var(--v-theme-error));
}

.site-watch-widget__dot--maintenance {
  background: rgb(var(--v-theme-warning));
}

.site-watch-widget__text {
  min-width: 0;
}

.site-watch-widget__text strong {
  display: block;
  overflow: hidden;
  font-size: 13px;
  font-weight: 600;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.site-watch-widget__text p {
  margin: 2px 0 0;
  overflow: hidden;
  color: rgba(var(--v-theme-on-surface), 0.62);
  font-size: 11px;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
