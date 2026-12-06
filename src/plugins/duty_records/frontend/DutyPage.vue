<template>
  <section class="duty-page">
    <header class="duty-page__header">
      <div>
        <h2>{{ monthTitle }}</h2>
      </div>
      <div class="duty-page__actions">
        <v-autocomplete
          v-model="filterUserIds"
          :items="userOptions"
          class="duty-page__users"
          chips
          clearable
          closable-chips
          density="compact"
          hide-details
          item-title="title"
          item-value="value"
          :label="tText('page.filters.user', '筛选用户')"
          multiple
          :placeholder="tText('page.filters.userPlaceholder', '按用户查看值班')"
          variant="outlined"
        />
        <v-btn icon="mdi-chevron-left" variant="text" @click="addMonth(-1)" />
        <v-btn prepend-icon="mdi-calendar-today" variant="tonal" @click="setToday">
          {{ tText('page.actions.today', '今天') }}
        </v-btn>
        <v-btn icon="mdi-chevron-right" variant="text" @click="addMonth(1)" />
        <v-btn prepend-icon="mdi-account-clock-outline" variant="tonal" @click="openReSignDialog()">
          {{ tText('page.actions.reSign', '补签') }}
        </v-btn>
        <v-btn color="primary" data-test="duty-check-in-today" prepend-icon="mdi-fingerprint" @click="checkInToday">
          {{ tText('page.actions.checkInToday', '今日签到') }}
        </v-btn>
      </div>
    </header>

    <section class="duty-calendar">
      <div v-for="day in weekDays" :key="day" class="duty-calendar__weekday">{{ day }}</div>
      <button
        v-for="(day, index) in calendarDays"
        :key="index"
        type="button"
        class="duty-calendar__cell"
        :class="{ 'duty-calendar__cell--muted': day.monthOffset !== 0, 'duty-calendar__cell--today': day.isToday }"
        :disabled="day.monthOffset !== 0"
        @click="openReSignDialog(day.fullDate)"
      >
        <span class="duty-calendar__date">{{ day.date }}</span>
        <span class="duty-calendar__events">
          <span
            v-for="event in eventsForDay(day)"
            :key="`${event.userId}-${event.end}`"
            class="duty-calendar__avatar"
            :aria-label="eventDisplayName(event)"
            :style="eventAvatarStyle(event)"
            :title="`${eventDisplayName(event)} ${formatDateTime(event.end)}`"
          />
        </span>
      </button>
    </section>

    <section class="duty-records">
      <header class="duty-records__header">
        <div>
          <h2>{{ tText('records.title', '签到记录') }}</h2>
        </div>
        <v-btn
          :loading="recordsLoading"
          prepend-icon="mdi-refresh"
          size="small"
          variant="text"
          @click="loadRecords(recordsPage)"
        >
          {{ tText('common.actions.refresh', '刷新') }}
        </v-btn>
      </header>
      <div class="duty-records__surface">
        <table class="duty-records__table">
          <thead>
            <tr>
              <th>{{ tText('records.fields.targetUser', '签到用户') }}</th>
              <th>{{ tText('records.fields.operator', '操作人') }}</th>
              <th>{{ tText('records.fields.startTime', '开始时间') }}</th>
              <th>{{ tText('records.fields.endTime', '结束时间') }}</th>
              <th>{{ tText('common.fields.status', '状态') }}</th>
              <th>{{ tText('common.fields.description', '说明') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="record in records" :key="record.id">
              <td>
                <span class="duty-records__user">
                  <span class="duty-records__avatar" :style="recordAvatarStyle(record, 'target')" />
                  <span>{{ recordUserName(record, 'target') }}</span>
                </span>
              </td>
              <td>
                <span class="duty-records__user duty-records__user--muted">
                  <span class="duty-records__avatar" :style="recordAvatarStyle(record, 'init')" />
                  <span>{{ recordUserName(record, 'init') }}</span>
                </span>
              </td>
              <td class="duty-records__time">{{ displayDateTime(record.start_time) }}</td>
              <td class="duty-records__time">{{ displayDateTime(record.end_time) }}</td>
              <td>
                <span class="duty-records__status" :class="{ 'duty-records__status--success': Number(record.status) === 1 }">
                  {{ statusText(record.status) }}
                </span>
              </td>
              <td class="duty-records__description">{{ record.description || record.result || "-" }}</td>
            </tr>
          </tbody>
        </table>
        <div v-if="!recordsLoading && !records.length" class="duty-records__empty">
          <v-icon icon="mdi-calendar-remove-outline" size="24" />
          <span>{{ tText('records.empty', '暂无值班记录') }}</span>
        </div>
      </div>
      <footer class="duty-records__footer">
        <span>{{ tText('records.total', '共 {total} 条', { total: recordsTotal }) }}</span>
        <div v-if="recordsMaxPage > 1" class="duty-records__pager">
          <v-btn
            :disabled="recordsPage <= 1 || recordsLoading"
            icon="mdi-chevron-left"
            size="small"
            variant="text"
            @click="loadRecords(recordsPage - 1)"
          />
          <span>{{ recordsPage }} / {{ recordsMaxPage }}</span>
          <v-btn
            :disabled="recordsPage >= recordsMaxPage || recordsLoading"
            icon="mdi-chevron-right"
            size="small"
            variant="text"
            @click="loadRecords(recordsPage + 1)"
          />
        </div>
      </footer>
    </section>

    <v-dialog v-model="reSignDialog" max-width="420">
      <v-card>
        <v-card-title>{{ tText('reSign.title', '补签值班') }}</v-card-title>
        <v-card-text>
          <v-autocomplete
            v-model="reSignUserId"
            :items="userOptions"
            clearable
            density="comfortable"
            item-title="title"
            item-value="value"
            :label="tText('reSign.user', '补签用户')"
            :placeholder="tText('reSign.userPlaceholder', '搜索并选择用户')"
            variant="outlined"
            hide-details="auto"
            required
            class="mb-3"
          />
          <v-text-field
            v-model="reSignDateText"
            density="comfortable"
            :label="tText('reSign.date', '补签日期')"
            type="date"
            variant="outlined"
            hide-details="auto"
            required
          />
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="reSignDialog = false">{{ tText('common.actions.cancel', '取消') }}</v-btn>
          <v-btn color="primary" :disabled="!reSignUserId || signing" @click="submitReSign">
            {{ tText('common.actions.confirm', '确定') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </section>
</template>

<script>
import { inject } from "vue";

const AVATAR_COLORS = [
  "#2563eb",
  "#059669",
  "#dc2626",
  "#7c3aed",
  "#0891b2",
  "#d97706",
  "#4f46e5",
  "#be185d",
];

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

function hashAvatarSeed(seed) {
  const source = String(seed ?? "tenon-user");
  let hash = 2166136261;
  for (let index = 0; index < source.length; index += 1) {
    hash ^= source.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function normalizeAvatarImage(source) {
  const value = String(source ?? "").trim();
  if (!value) return "";
  if (
    value.startsWith("http://")
    || value.startsWith("https://")
    || value.startsWith("data:image/")
    || value.startsWith("blob:")
    || value.startsWith("/")
  ) {
    return value;
  }
  return "";
}

function generatedAvatarDataUrl(seed, size = 420) {
  const hash = hashAvatarSeed(seed);
  const foreground = AVATAR_COLORS[hash % AVATAR_COLORS.length];
  const viewBoxSize = 420;
  const cell = 70;
  const padding = 35;
  const activeCells = [];

  for (let row = 0; row < 5; row += 1) {
    for (let col = 0; col < 3; col += 1) {
      const bitIndex = row * 3 + col;
      const bit = (hash >>> bitIndex) & 1;
      if (!bit) continue;
      const mirroredCol = 4 - col;
      const x = padding + col * cell;
      const y = padding + row * cell;
      activeCells.push(`<rect x="${x}" y="${y}" width="${cell}" height="${cell}"/>`);
      if (mirroredCol !== col) {
        activeCells.push(`<rect x="${padding + mirroredCol * cell}" y="${y}" width="${cell}" height="${cell}"/>`);
      }
    }
  }

  if (activeCells.length === 0) {
    activeCells.push(`<rect x="${padding + 2 * cell}" y="${padding + 2 * cell}" width="${cell}" height="${cell}"/>`);
  }

  const svg = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 ${viewBoxSize} ${viewBoxSize}">`,
    `<rect width="${viewBoxSize}" height="${viewBoxSize}" fill="#fff"/>`,
    `<g fill="${foreground}">${activeCells.join("")}</g>`,
    "</svg>",
  ].join("");
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
}

function generatedAvatarStyle(seed, source) {
  const image = normalizeAvatarImage(source) || generatedAvatarDataUrl(seed);
  return {
    backgroundImage: `url("${image}")`,
    backgroundColor: "#fff",
  };
}

/**
 * 插件文案命名空间：插件领域文案必须留在插件自己的语言包里，
 * 不允许写进宿主语言包（宿主不得为单个插件维护领域文案）。
 */
const I18N_NAMESPACE = "plugin.duty_records.dutyRecords";

export default {
  name: "DutyRecordsPage",
  inject: ["httpClient"],
  setup() {
    return {
      pluginSDK: inject("pluginSDK", null),
    };
  },
  props: {
    apiBase: {
      type: String,
      default: "/api/plugins/duty_records",
    },
  },
  data() {
    return {
      currentDate: new Date(),
      events: [],
      loadedMonths: [],
      records: [],
      recordsPage: 1,
      recordsPageSize: 20,
      recordsMaxPage: 1,
      recordsTotal: 0,
      recordsLoading: false,
      users: [],
      filterUserIds: [],
      reSignDialog: false,
      reSignDateText: "",
      reSignUserId: null,
      signing: false,
    };
  },
  computed: {
    currentYear() {
      return this.currentDate.getFullYear();
    },
    currentMonth() {
      return this.currentDate.getMonth() + 1;
    },
    monthKey() {
      return `${this.currentYear}-${this.currentMonth}`;
    },
    monthTitle() {
      return this.tText("page.monthTitle", "{year} 年 {month} 月", {
        year: this.currentYear,
        month: this.currentMonth,
      });
    },
    weekDays() {
      return [
        this.tText("weekdays.mon", "一"),
        this.tText("weekdays.tue", "二"),
        this.tText("weekdays.wed", "三"),
        this.tText("weekdays.thu", "四"),
        this.tText("weekdays.fri", "五"),
        this.tText("weekdays.sat", "六"),
        this.tText("weekdays.sun", "日"),
      ];
    },
    userOptions() {
      return this.users.map((user) => ({
        title: user.realName || user.userName || this.tText("records.userFallback", "用户 {id}", { id: user.id }),
        value: user.id,
      }));
    },
    calendarDays() {
      const year = this.currentDate.getFullYear();
      const month = this.currentDate.getMonth();
      const firstDay = new Date(year, month, 1);
      const daysInMonth = new Date(year, month + 1, 0).getDate();
      const padStart = firstDay.getDay() === 0 ? 6 : firstDay.getDay() - 1;
      const days = [];
      const previousMonthDays = new Date(year, month, 0).getDate();
      for (let i = padStart - 1; i >= 0; i -= 1) {
        days.push({
          date: previousMonthDays - i,
          monthOffset: -1,
          fullDate: new Date(year, month - 1, previousMonthDays - i),
          isToday: false,
        });
      }
      const today = new Date();
      for (let day = 1; day <= daysInMonth; day += 1) {
        const fullDate = new Date(year, month, day);
        days.push({
          date: day,
          monthOffset: 0,
          fullDate,
          isToday: this.sameDay(fullDate, today),
        });
      }
      const padEnd = Math.ceil(days.length / 7) * 7 - days.length;
      for (let day = 1; day <= padEnd; day += 1) {
        days.push({
          date: day,
          monthOffset: 1,
          fullDate: new Date(year, month + 1, day),
          isToday: false,
        });
      }
      return days;
    },
  },
  mounted() {
    this.loadUsers();
    this.loadDuty();
    this.loadRecords(1);
  },
  methods: {
    tText(key, fallback, params = {}) {
      // `common.*` 是宿主通用词（刷新/取消/确定…），不随插件走；
      // 其余 key 一律落在插件自己的语言包里。
      const namespacedKey = key.startsWith("common.")
        ? key
        : `${I18N_NAMESPACE}.${key}`;
      const sdkTranslated = typeof this.pluginSDK?.i18n === "function"
        ? this.pluginSDK.i18n(namespacedKey, params)
        : "";
      const globalProps = this.$?.appContext?.config?.globalProperties;
      const vueTranslated = !sdkTranslated && typeof globalProps?.$te === "function" && globalProps.$te(namespacedKey)
        ? globalProps.$t(namespacedKey, params)
        : "";
      const translated = sdkTranslated || vueTranslated;
      if (translated && translated !== namespacedKey) return translated;
      return Object.entries(params).reduce((text, [name, value]) => (
        text.replace(new RegExp(`\\{${name}\\}`, "g"), String(value))
      ), fallback);
    },
    requireHttpClient() {
      if (!this.httpClient || typeof this.httpClient.get !== "function" || typeof this.httpClient.post !== "function") {
        throw new Error(this.tText("messages.httpClientMissing", "插件 HTTP 客户端未注入"));
      }
      return this.httpClient;
    },
    payloadOf(response) {
      return response?.data ?? response;
    },
    apiDataOf(response) {
      const payload = this.payloadOf(response);
      if (payload && typeof payload === "object" && Object.prototype.hasOwnProperty.call(payload, "data")) {
        return payload.data;
      }
      return payload;
    },
    showFeedback(text, type = "info") {
      const content = text || this.tText("common.feedback.operationFailed", "操作失败");
      if (typeof this.pluginSDK?.notify === "function") {
        this.pluginSDK.notify(content, type);
      }
    },
    errorMessage(error, fallback) {
      return error?.message || fallback;
    },
    async loadUsers() {
      try {
        const res = await this.requireHttpClient().get(`${this.apiBase}/users`);
        const payload = this.payloadOf(res);
        this.users = Array.isArray(payload) ? payload : [];
      } catch (e) {
        this.users = [];
      }
    },
    async loadDuty(force = false) {
      if (!force && this.loadedMonths.includes(this.monthKey)) return;
      const res = await this.requireHttpClient().get(`${this.apiBase}/duty`, {
        params: { year_and_month: this.monthKey },
      });
      const payload = this.payloadOf(res);
      const rows = (Array.isArray(payload) ? payload : []).map((item) => ({
        userId: item.userId,
        title: item.title,
        pic: item.pic,
        start: this.parseDate(item.start),
        end: this.parseDate(item.end),
      }));
      if (force) {
        this.events = this.events.filter((item) => !this.isSameMonth(item.end, this.currentDate));
      }
      this.events = [...this.events, ...rows];
      if (!this.loadedMonths.includes(this.monthKey)) this.loadedMonths.push(this.monthKey);
    },
    async loadRecords(page = this.recordsPage) {
      const nextPage = Math.max(Number(page) || 1, 1);
      this.recordsLoading = true;
      try {
        const res = await this.requireHttpClient().get(`${this.apiBase}/records`, {
          params: { page: nextPage, pageSize: this.recordsPageSize },
        });
        const payload = this.apiDataOf(res) || {};
        const rows = Array.isArray(payload.list) ? payload.list : [];
        this.records = rows;
        this.recordsPage = Number(payload.page || nextPage) || nextPage;
        this.recordsPageSize = Number(payload.pageSize || this.recordsPageSize) || this.recordsPageSize;
        this.recordsMaxPage = Math.max(Number(payload.maxPage || 1) || 1, 1);
        this.recordsTotal = Math.max(Number(payload.totalCount || rows.length) || 0, 0);
      } catch (e) {
        this.records = [];
        this.recordsMaxPage = 1;
        this.recordsTotal = 0;
        this.showFeedback(this.errorMessage(e, this.tText("messages.recordsLoadFailed", "值班明细加载失败")), "error");
      } finally {
        this.recordsLoading = false;
      }
    },
    async checkInToday() {
      try {
        const res = await this.requireHttpClient().post(`${this.apiBase}/checkin`);
        this.showFeedback(res?.msg || res?.data?.msg || this.tText("messages.checkInSuccess", "签到成功"), "success");
        await Promise.all([this.loadDuty(true), this.loadRecords(1)]);
      } catch (e) {
        this.showFeedback(this.errorMessage(e, this.tText("messages.checkInFailed", "签到失败")), "error");
      }
    },
    openReSignDialog(date = new Date()) {
      this.reSignDateText = this.formatDateInput(date);
      if (!this.reSignUserId && this.filterUserIds.length === 1) {
        this.reSignUserId = this.filterUserIds[0];
      }
      this.reSignDialog = true;
    },
    async submitReSign() {
      if (!this.reSignUserId || !this.reSignDateText) return;
      this.signing = true;
      try {
        await this.requireHttpClient().post(`${this.apiBase}/checkin`, {
          userId: this.reSignUserId,
          timestamp: `${this.reSignDateText} 08:00:00`,
        });
        this.showFeedback(this.tText("messages.reSignSuccess", "补签成功"), "success");
        this.reSignDialog = false;
        await Promise.all([this.loadDuty(true), this.loadRecords(1)]);
      } catch (e) {
        this.showFeedback(this.errorMessage(e, this.tText("messages.reSignFailed", "补签失败")), "error");
      } finally {
        this.signing = false;
      }
    },
    addMonth(offset) {
      this.currentDate = new Date(this.currentYear, this.currentDate.getMonth() + offset, 1);
      this.loadDuty();
    },
    setToday() {
      this.currentDate = new Date();
      this.loadDuty();
    },
    eventsForDay(day) {
      return this.events.filter((event) => (
        this.sameDay(event.end, day.fullDate)
        && (!this.filterUserIds.length || this.filterUserIds.includes(event.userId))
      ));
    },
    parseDate(value) {
      if (!value) return new Date();
      const parsed = new Date(value);
      return Number.isNaN(parsed.getTime()) ? new Date() : parsed;
    },
    sameDay(left, right) {
      return left.getFullYear() === right.getFullYear()
        && left.getMonth() === right.getMonth()
        && left.getDate() === right.getDate();
    },
    isSameMonth(left, right) {
      return left.getFullYear() === right.getFullYear() && left.getMonth() === right.getMonth();
    },
    formatDateInput(value) {
      const month = String(value.getMonth() + 1).padStart(2, "0");
      const day = String(value.getDate()).padStart(2, "0");
      return `${value.getFullYear()}-${month}-${day}`;
    },
    formatDateTime(value) {
      return displayBrowserDateTime(value, "");
    },
    displayDateTime(value) {
      return displayBrowserDateTime(value);
    },
    statusText(status) {
      return Number(status) === 1
        ? this.tText("records.status.checkedIn", "已签到")
        : this.tText("records.status.incomplete", "未完成");
    },
    userById(userId) {
      return this.users.find((user) => String(user.id) === String(userId)) || null;
    },
    displayNameFromUser(user, fallbackId) {
      if (user) return user.realName || user.userName || this.tText("records.userFallback", "用户 {id}", { id: user.id });
      return this.tText("records.userFallback", "用户 {id}", { id: fallbackId ?? "-" });
    },
    eventDisplayName(event) {
      const user = this.userById(event.userId);
      return event.title || this.displayNameFromUser(user, event.userId);
    },
    eventAvatarStyle(event) {
      return generatedAvatarStyle(`${event.userId}:${this.eventDisplayName(event)}`, event.pic);
    },
    recordUserName(record, role) {
      if (role === "target") {
        return record.target_user_name || this.displayNameFromUser(this.userById(record.target_user), record.target_user);
      }
      return record.init_user_name || this.displayNameFromUser(this.userById(record.init_user), record.init_user);
    },
    recordAvatarStyle(record, role) {
      const userId = role === "target" ? record.target_user : record.init_user;
      const avatar = role === "target" ? record.target_user_avatar : record.init_user_avatar;
      return generatedAvatarStyle(`${role}:${userId}:${this.recordUserName(record, role)}`, avatar);
    },
  },
};
</script>

<style scoped>
.duty-page {
  display: grid;
  gap: 16px;
}

.duty-page__header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.duty-page__header p,
.duty-page__header h2 {
  margin: 0;
}

.duty-page__header p {
  color: rgba(var(--v-theme-on-surface), 0.62);
  font-size: 13px;
}

.duty-page__header h2 {
  font-size: 18px;
  font-weight: 700;
}

.duty-page__actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 8px;
}

.duty-page__users {
  width: min(360px, 100%);
}

.duty-calendar {
  display: grid;
  grid-template-columns: repeat(7, minmax(0, 1fr));
  overflow: hidden;
  border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface));
  box-shadow: var(--sm-shadow);
}

.duty-calendar__weekday {
  padding: 10px 8px;
  border-bottom: 1px solid rgba(var(--v-border-color), 0.14);
  border-right: 1px solid rgba(var(--v-border-color), 0.14);
  background: color-mix(in srgb, rgb(var(--v-theme-surface-variant)) 62%, rgb(var(--v-theme-surface)));
  color: rgba(var(--v-theme-on-surface), 0.72);
  font-size: 12px;
  font-weight: 700;
  text-align: center;
}

.duty-calendar__weekday:nth-child(7n) {
  border-right: 0;
}

.duty-calendar__cell {
  display: flex;
  flex-direction: column;
  min-height: 118px;
  padding: 8px;
  border: 0;
  border-right: 1px solid rgba(var(--v-border-color), 0.14);
  border-bottom: 1px solid rgba(var(--v-border-color), 0.14);
  background: rgb(var(--v-theme-surface));
  color: inherit;
  cursor: pointer;
  text-align: left;
}

.duty-calendar__cell:nth-child(7n) {
  border-right: 0;
}

.duty-calendar__cell:hover:not(:disabled) {
  background: rgba(var(--v-theme-primary), 0.05);
}

.duty-calendar__cell--muted {
  color: rgba(var(--v-theme-on-surface), 0.3);
  cursor: default;
}

.duty-calendar__cell--today .duty-calendar__date {
  background: rgb(var(--v-theme-primary));
  color: rgb(var(--v-theme-on-primary));
}

.duty-calendar__date {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  margin-left: auto;
  border-radius: 999px;
  font-size: 13px;
  font-weight: 700;
}

.duty-calendar__events {
  display: flex;
  flex: 1;
  align-content: flex-start;
  flex-wrap: wrap;
  gap: 5px;
  padding-top: 8px;
}

.duty-calendar__avatar {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border-radius: 8px;
  border: 1px solid rgba(var(--v-theme-on-surface), 0.08);
  background-color: #fff;
  background-position: center;
  background-size: cover;
  color: #fff;
  font-size: 11px;
  font-weight: 760;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.12);
}

.duty-records {
  display: grid;
  gap: 10px;
  padding-top: 4px;
}

.duty-records__header,
.duty-records__footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.duty-records__header p,
.duty-records__header h2 {
  margin: 0;
}

.duty-records__header p,
.duty-records__footer {
  color: rgba(var(--v-theme-on-surface), 0.62);
  font-size: 13px;
}

.duty-records__pager {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.duty-records__header h2 {
  font-size: 16px;
  font-weight: 700;
}

.duty-records__surface {
  overflow-x: auto;
  overflow-y: hidden;
  border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface));
  box-shadow: var(--sm-shadow);
}

.duty-records__table {
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
}

.duty-records__table th,
.duty-records__table td {
  padding: 12px 16px;
  border-bottom: 1px solid rgba(var(--v-border-color), 0.12);
  text-align: left;
  vertical-align: middle;
}

.duty-records__table th {
  height: 44px;
  background: color-mix(in srgb, rgb(var(--v-theme-surface-variant)) 62%, rgb(var(--v-theme-surface)));
  color: rgba(var(--v-theme-on-surface), 0.72);
  font-size: 12px;
  font-weight: 760;
}

.duty-records__table td {
  color: rgba(var(--v-theme-on-surface), 0.88);
  font-size: 13px;
}

.duty-records__table tbody tr:last-child td {
  border-bottom: 0;
}

.duty-records__table tbody tr:hover {
  background: rgba(var(--v-theme-primary), 0.035);
}

.duty-records__user {
  display: inline-flex;
  align-items: center;
  min-width: 0;
  gap: 8px;
  font-weight: 650;
}

.duty-records__user--muted {
  color: rgba(var(--v-theme-on-surface), 0.68);
  font-weight: 560;
}

.duty-records__avatar {
  display: inline-flex;
  width: 26px;
  height: 26px;
  flex: 0 0 auto;
  border: 1px solid rgba(var(--v-theme-on-surface), 0.08);
  border-radius: 8px;
  background-color: #fff;
  background-position: center;
  background-size: cover;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.10);
}

.duty-records__time {
  color: rgba(var(--v-theme-on-surface), 0.72);
  font-variant-numeric: tabular-nums;
}

.duty-records__description {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.duty-records__status {
  display: inline-flex;
  align-items: center;
  min-height: 24px;
  padding: 0 8px;
  border-radius: 6px;
  background: rgba(var(--v-theme-on-surface), 0.08);
  color: rgba(var(--v-theme-on-surface), 0.72);
  font-size: 12px;
  font-weight: 700;
}

.duty-records__status--success {
  background: rgba(var(--v-theme-success), 0.12);
  color: rgb(var(--v-theme-success));
}

.duty-records__empty {
  display: flex;
  align-items: center;
  justify-content: center;
  min-height: 96px;
  gap: 8px;
  border-top: 1px solid rgba(var(--v-border-color), 0.10);
  color: rgba(var(--v-theme-on-surface), 0.56);
  font-size: 13px;
}

@media (max-width: 760px) {
  .duty-page__header {
    align-items: stretch;
    flex-direction: column;
  }

  .duty-page__actions {
    justify-content: flex-start;
  }

  .duty-calendar__cell {
    min-height: 82px;
    padding: 5px;
  }

  .duty-calendar__avatar {
    width: 22px;
    height: 22px;
    font-size: 10px;
  }

  .duty-records__header,
  .duty-records__footer {
    align-items: stretch;
    flex-direction: column;
  }
}
</style>
