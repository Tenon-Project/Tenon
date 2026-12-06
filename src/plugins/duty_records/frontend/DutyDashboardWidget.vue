<template>
  <div class="duty-widget dashboard-module-body" :class="`duty-widget--${dashboardSize}`">
    <div class="duty-widget__banner" :class="`duty-widget__banner--${statusTone}`">
      <div class="duty-widget__state">
        <span class="duty-widget__status" :class="`duty-widget__status--${statusTone}`">
          <v-icon :icon="statusIcon" size="24" />
        </span>
        <div class="duty-widget__copy">
          <div class="duty-widget__headline">
            <strong>{{ statusText }}</strong>
            <span class="dashboard-module-status" :class="`dashboard-module-status--${badgeTone}`">
              <i class="dashboard-module-status__dot" />
              {{ badgeLabel }}
            </span>
          </div>
          <p>{{ recordText || statusHint }}</p>
        </div>
      </div>

      <div class="duty-widget__actions">
        <v-btn
          v-if="canCheckIn"
          color="primary"
          size="small"
          variant="flat"
          prepend-icon="mdi-fingerprint"
          :loading="loading"
          @click="checkIn"
        >
          立即签到
        </v-btn>
        <v-btn
          size="small"
          variant="tonal"
          color="secondary"
          prepend-icon="mdi-calendar-clock-outline"
          @click="openDutyPage"
        >
          执勤详情
        </v-btn>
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
  name: "DutyDashboardWidget",
  inject: ["httpClient"],
  props: {
    dashboardSize: {
      type: String,
      default: "small",
    },
    apiBase: {
      type: String,
      default: "/api/plugins/duty_records",
    },
  },
  data() {
    return {
      task: null,
      loading: false,
    };
  },
  computed: {
    canCheckIn() {
      return !this.loading && (!this.task || this.task.status === 0);
    },
    statusTone() {
      if (this.loading) return "loading";
      if (this.task?.status === 1) return "done";
      if (this.task?.status === 2) return "late";
      return "pending";
    },
    badgeTone() {
      if (this.statusTone === "done") return "success";
      if (this.statusTone === "late") return "error";
      return "warning";
    },
    badgeLabel() {
      if (this.statusTone === "done") return "已打卡";
      if (this.statusTone === "late") return "超时";
      return "待打卡";
    },
    statusIcon() {
      if (this.statusTone === "done") return "mdi-check-decagram-outline";
      if (this.statusTone === "late") return "mdi-timer-alert-outline";
      if (this.statusTone === "loading") return "mdi-loading";
      return "mdi-calendar-check-outline";
    },
    statusText() {
      if (this.loading) return "正在读取";
      if (this.task?.status === 1) return "今日已签到";
      if (this.task?.status === 2) return "签到超时";
      return "今日未签到";
    },
    statusHint() {
      if (this.task?.status === 1) return "今日值班考勤已完成记录";
      if (this.task?.status === 2) return "已超过计划值班签到时间窗口";
      return "请在值班时段内完成签到确认";
    },
    recordText() {
      if (this.task?.end_time) return `最近记录：${displayBrowserDateTime(this.task.end_time)}`;
      return "";
    },
  },
  mounted() {
    this.loadState();
  },
  methods: {
    openDutyPage() {
      this.$router?.push("/plugins/duty_records/page");
    },
    requireHttpClient() {
      if (!this.httpClient || typeof this.httpClient.get !== "function" || typeof this.httpClient.post !== "function") {
        throw new Error("插件 HTTP 客户端未注入");
      }
      return this.httpClient;
    },
    payloadOf(response) {
      return response?.data ?? response;
    },
    async loadState() {
      this.loading = true;
      try {
        const res = await this.requireHttpClient().get(`${this.apiBase}/checkin`);
        this.task = this.payloadOf(res) || null;
      } catch (e) {
        this.task = null;
      } finally {
        this.loading = false;
      }
    },
    async checkIn() {
      this.loading = true;
      try {
        const res = await this.requireHttpClient().post(`${this.apiBase}/checkin`);
        this.task = this.payloadOf(res) || this.task;
      } finally {
        this.loading = false;
        this.loadState();
      }
    },
  },
};
</script>

<style scoped>
.duty-widget {
  justify-content: center;
}

.duty-widget__banner {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 12px;
  height: 100%;
  padding: 6px 2px;
  border: 0;
  background: transparent;
}

.duty-widget__state {
  display: flex;
  align-items: center;
  min-width: 0;
  gap: 12px;
}

.duty-widget__copy {
  min-width: 0;
  flex: 1 1 auto;
}

.duty-widget__headline {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.duty-widget__status {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 44px;
  height: 44px;
  flex-shrink: 0;
  border-radius: 10px;
  color: rgb(var(--v-theme-primary));
  background: rgba(var(--v-theme-primary), 0.13);
}

.duty-widget__status--done {
  color: rgb(var(--v-theme-success));
  background: rgba(var(--v-theme-success), 0.14);
}

.duty-widget__status--late {
  color: rgb(var(--v-theme-error));
  background: rgba(var(--v-theme-error), 0.14);
}

.duty-widget__status--loading :deep(.v-icon) {
  animation: duty-spin 0.9s linear infinite;
}

.duty-widget strong {
  display: block;
  font-size: 15px;
  font-weight: 700;
  line-height: 1.3;
}

.duty-widget p {
  margin: 4px 0 0;
  color: rgba(var(--v-theme-on-surface), 0.62);
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.duty-widget__actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

@keyframes duty-spin {
  to {
    transform: rotate(360deg);
  }
}
</style>
