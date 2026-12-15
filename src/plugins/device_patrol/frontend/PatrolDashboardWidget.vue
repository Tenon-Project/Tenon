<template>
  <div class="patrol-widget dashboard-module-body" :class="`patrol-widget--${dashboardSize}`">
    <div class="dashboard-module-kpis patrol-widget__kpis" style="--dashboard-kpi-columns: 3">
      <div class="dashboard-module-kpi dashboard-module-kpi--primary patrol-widget__metric" @click="openPatrolPage">
        <span class="dashboard-module-kpi__label">{{ totalText }}</span>
        <strong class="dashboard-module-kpi__value">{{ totalCount || records.length }}</strong>
      </div>
      <div class="dashboard-module-kpi dashboard-module-kpi--success" @click="openPatrolPage">
        <span class="dashboard-module-kpi__label">正常通过</span>
        <strong class="dashboard-module-kpi__value">{{ passedCount }}</strong>
      </div>
      <div
        class="dashboard-module-kpi"
        :class="pendingCount > 0 ? 'dashboard-module-kpi--warning' : 'dashboard-module-kpi--info'"
        @click="openPatrolPage"
      >
        <span class="dashboard-module-kpi__label">待复核</span>
        <strong class="dashboard-module-kpi__value">{{ pendingCount }}</strong>
      </div>
    </div>

    <div v-if="dashboardSize !== 'small'" class="patrol-widget__list">
      <div
        v-for="item in records"
        :key="item.id"
        class="patrol-widget__item"
        @click="openPatrolPage"
      >
        <span class="patrol-widget__dot" :class="`patrol-widget__dot--${statusTone(item.status)}`" />
        <div class="patrol-widget__copy">
          <strong>{{ item.title || "无标题巡检" }}</strong>
          <p>{{ displayDateTime(item.time) }}</p>
        </div>
        <span
          class="dashboard-module-status"
          :class="`dashboard-module-status--${statusTone(item.status)}`"
        >
          <i class="dashboard-module-status__dot" />
          {{ statusLabel(item.status) }}
        </span>
      </div>
      <div v-if="!records.length" class="dashboard-module-empty patrol-widget__empty">
        <v-icon icon="mdi-clipboard-text-search-outline" size="22" />
        <span>暂无巡检记录</span>
      </div>
    </div>
  </div>
</template>

<script>
function displayBrowserDateTime(value, fallback = "-") {
  if (value === null || value === undefined || value === "") return fallback;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  try {
    const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    return new Intl.DateTimeFormat(undefined, {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      ...(timeZone ? { timeZone } : {}),
    }).format(date);
  } catch {
    return date.toLocaleString();
  }
}

export default {
  name: "PatrolDashboardWidget",
  inject: ["httpClient"],
  props: {
    dashboardSize: {
      type: String,
      default: "medium",
    },
    apiBase: {
      type: String,
      default: "/api/plugins/device_patrol",
    },
  },
  data() {
    return {
      records: [],
      totalCount: 0,
    };
  },
  computed: {
    totalText() {
      return this.dashboardSize === "small" ? "近期" : "近期巡检";
    },
    passedCount() {
      return this.records.filter((item) => {
        const s = String(item?.status || "").toLowerCase();
        return ["normal", "ok", "passed", "done", "正常", "通过", "已通过", "已完成"].includes(s) || item?.status === 1;
      }).length;
    },
    pendingCount() {
      return Math.max(0, this.records.length - this.passedCount);
    },
  },
  mounted() {
    this.loadRecords();
  },
  methods: {
    openPatrolPage() {
      this.$router?.push("/plugins/device_patrol/page");
    },
    statusTone(status) {
      const s = String(status || "").toLowerCase();
      if (["normal", "ok", "passed", "done", "正常", "通过", "已通过", "已完成"].includes(s) || status === 1) {
        return "success";
      }
      if (["warning", "pending", "alert", "告警", "待处理", "待复核", "待观察"].includes(s)) {
        return "warning";
      }
      if (["error", "failed", "abnormal", "异常", "故障", "未通过"].includes(s) || status === 2) {
        return "error";
      }
      return "warning";
    },
    statusLabel(status) {
      if (status === 1 || String(status).toLowerCase() === "passed") return "已通过";
      if (status === 2 || String(status).toLowerCase() === "failed") return "异常";
      if (status === 0 || !status) return "已记录";
      return String(status);
    },
    displayDateTime(value) {
      return displayBrowserDateTime(value);
    },
    requireHttpClient() {
      if (!this.httpClient || typeof this.httpClient.get !== "function") {
        throw new Error("插件 HTTP 客户端未注入");
      }
      return this.httpClient;
    },
    payloadOf(response) {
      return response?.data ?? response;
    },
    async loadRecords() {
      try {
        const res = await this.requireHttpClient().get(`${this.apiBase}/records`, {
          params: { page: 1, pageSize: this.dashboardSize === "wide" ? 6 : 4 },
        });
        const payload = this.payloadOf(res);
        this.records = payload?.list || [];
        this.totalCount = Number(payload?.totalCount ?? payload?.total ?? this.records.length);
      } catch (e) {
        this.records = [];
        this.totalCount = 0;
      }
    },
  },
};
</script>

<style scoped>
.patrol-widget {
  gap: 8px;
}

.patrol-widget .dashboard-module-kpi {
  cursor: pointer;
}

.patrol-widget__list {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 0;
}

.patrol-widget__item {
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

.patrol-widget__item:hover {
  background: rgba(var(--v-theme-on-surface), 0.025);
}

.patrol-widget__item:last-child {
  border-bottom: 0;
}

.patrol-widget__copy {
  min-width: 0;
}

.patrol-widget__dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  background: rgb(var(--v-theme-primary));
}

.patrol-widget__dot--success {
  background: rgb(var(--v-theme-success));
}

.patrol-widget__dot--warning {
  background: rgb(var(--v-theme-warning));
}

.patrol-widget__dot--error {
  background: rgb(var(--v-theme-error));
}

.patrol-widget__item strong,
.patrol-widget__item p {
  display: block;
  min-width: 0;
  margin: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.patrol-widget__item strong {
  font-size: 13px;
  font-weight: 500;
}

.patrol-widget__item p {
  margin-top: 2px;
  color: rgba(var(--v-theme-on-surface), 0.54);
  font-size: 11.5px;
}
</style>
