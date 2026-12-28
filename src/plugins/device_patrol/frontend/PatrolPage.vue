<template>
  <section class="patrol-page">
    <header class="patrol-page__header">
      <div>
        <h2>巡检记录</h2>
      </div>
      <div class="patrol-page__actions">
        <v-btn prepend-icon="mdi-refresh" variant="tonal" @click="loadRecords(recordsPage)">刷新</v-btn>
        <v-btn color="primary" prepend-icon="mdi-plus" @click="openAdd">新增巡检</v-btn>
      </div>
    </header>

    <v-alert v-if="notice" class="mb-3" :type="noticeType" density="compact" variant="tonal">
      {{ notice }}
    </v-alert>

    <section v-if="records.length" class="patrol-page__panel sm-list-table--page-frame">
      <div class="patrol-page__table-wrap sm-page-table__body">
        <table class="patrol-record-table">
          <thead>
            <tr>
              <th>标题</th>
              <th>创建人</th>
              <th>时间</th>
              <th>状态</th>
              <th class="text-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in records" :key="item.id">
              <td>{{ item.title || "无标题" }}</td>
              <td>{{ item.user || "-" }}</td>
              <td>{{ displayDateTime(item.time) }}</td>
              <td><span class="patrol-status" :class="statusClass(item.status)">{{ item.status }}</span></td>
              <td class="text-right">
                <v-btn size="small" variant="text" @click="openDetail(item)">查看</v-btn>
                <v-btn size="small" variant="text" @click="openEdit(item)">编辑</v-btn>
                <v-btn color="error" size="small" variant="text" @click="openDelete(item)">删除</v-btn>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="patrol-pagination">
        <span>第 {{ recordsPage }} / {{ recordsMaxPage }} 页，共 {{ recordsTotal }} 条</span>
        <div class="patrol-pagination__actions">
          <v-btn
            :disabled="loading || recordsPage <= 1"
            size="small"
            variant="tonal"
            @click="loadRecords(recordsPage - 1)"
          >
            上一页
          </v-btn>
          <v-btn
            :disabled="loading || recordsPage >= recordsMaxPage"
            size="small"
            variant="tonal"
            @click="loadRecords(recordsPage + 1)"
          >
            下一页
          </v-btn>
        </div>
      </div>
    </section>

    <div v-else class="patrol-page__empty">
      <StateIllustration name="no-inspections" />
      <span>{{ loading ? "正在读取巡检记录" : "暂无巡检记录" }}</span>
    </div>

    <v-dialog v-model="formDialog" max-width="760" scrollable>
      <v-card class="patrol-dialog">
        <v-card-title class="patrol-dialog__title">
          <span class="patrol-dialog__icon">
            <v-icon :icon="editingId ? 'mdi-pencil-outline' : 'mdi-plus-circle-outline'" size="22" />
          </span>
          <span>{{ editingId ? "编辑巡检" : "新增巡检" }}</span>
        </v-card-title>
        <v-card-text class="patrol-dialog__body">
          <div class="patrol-form-grid">
            <v-text-field
              v-model="form.title"
              density="comfortable"
              label="标题"
              placeholder="例如：机房 A 区交换机例行巡检"
              variant="outlined"
              hide-details="auto"
              required
            />
            <v-select
              v-model="form.status"
              :items="statusItems"
              density="comfortable"
              item-title="title"
              item-value="value"
              label="状态"
              variant="outlined"
              hide-details="auto"
              required
            >
              <template #selection="{ item }">
                <span class="patrol-status" :class="statusClass(item.value)">
                  {{ item.title }}
                </span>
              </template>
            </v-select>
          </div>
          <v-textarea
            v-model="form.content"
            auto-grow
            class="patrol-content-input"
            counter
            label="巡检内容"
            placeholder="记录设备状态、异常现象、处理动作和后续观察事项。至少 10 个字。"
            rows="5"
            variant="outlined"
            hide-details="auto"
            required
          />
          <section class="patrol-upload-panel">
            <div class="patrol-upload-panel__copy">
              <v-icon icon="mdi-image-multiple-outline" size="22" />
              <div>
                <strong>现场图片</strong>
              </div>
            </div>
            <label class="patrol-upload__button">
              <v-icon icon="mdi-image-plus-outline" size="18" />
              <span>选择图片</span>
              <input :disabled="uploading || imageUpdating" accept="image/*" multiple type="file" @change="uploadImages" />
            </label>
            <div v-if="imageHashes.length" class="patrol-image-list">
              <div v-for="(hash, index) in imageHashes" :key="hash" class="patrol-image-list__item">
                <span class="patrol-image-list__hash">{{ hash }}</span>
                <div class="patrol-image-list__actions">
                  <v-btn
                    :disabled="index === 0 || uploading || imageUpdating"
                    icon="mdi-arrow-left"
                    size="x-small"
                    variant="text"
                    @click="moveImage(index, -1)"
                  />
                  <v-btn
                    :disabled="index === imageHashes.length - 1 || uploading || imageUpdating"
                    icon="mdi-arrow-right"
                    size="x-small"
                    variant="text"
                    @click="moveImage(index, 1)"
                  />
                  <v-btn
                    color="error"
                    :disabled="uploading || imageUpdating"
                    icon="mdi-delete-outline"
                    size="x-small"
                    variant="text"
                    @click="removeImage(hash)"
                  />
                </div>
              </div>
            </div>
            <div v-if="uploading || imageHashes.length" class="patrol-upload-progress">
              <v-progress-linear
                :model-value="uploadPercent"
                color="primary"
                height="6"
                rounded
                :indeterminate="uploading && uploadTotal === 0"
              />
              <span>{{ uploading ? `上传中 ${uploadProgress}` : `已关联 ${imageHashes.length} 张` }}</span>
            </div>
          </section>
        </v-card-text>
        <v-card-actions class="patrol-dialog__actions">
          <v-btn variant="text" @click="formDialog = false">取消</v-btn>
          <v-btn
            color="primary"
            prepend-icon="mdi-content-save-outline"
            :disabled="!canSubmit || saving || uploading || imageUpdating"
            :loading="saving"
            @click="submitForm"
          >
            保存
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <v-dialog v-model="detailDialog" max-width="920" scrollable>
      <v-card class="patrol-dialog patrol-detail-dialog">
        <v-card-title class="patrol-dialog__title patrol-detail-dialog__title">
          <div>
            <h2>{{ detailRecord.title || "无标题巡检" }}</h2>
          </div>
          <span class="patrol-status" :class="statusClass(detailRecord.status)">
            {{ detailRecord.status }}
          </span>
        </v-card-title>
        <v-card-text class="patrol-dialog__body patrol-detail">
          <div class="patrol-detail__meta">
            <span><v-icon icon="mdi-account-outline" size="16" /> {{ detailRecord.user || "-" }}</span>
            <span><v-icon icon="mdi-clock-outline" size="16" /> {{ displayDateTime(detailRecord.time) }}</span>
            <span><v-icon icon="mdi-image-outline" size="16" /> {{ detailImages.length }} 张图片</span>
          </div>
          <section class="patrol-detail__section">
            <h3>巡检内容</h3>
            <p class="patrol-detail__content">{{ detailRecord.content || "未填写巡检内容" }}</p>
          </section>
          <section v-if="detailImages.length" class="patrol-detail__section">
            <h3>现场图片</h3>
            <div class="patrol-detail__images">
              <button
                v-for="(image, index) in detailImages"
                :key="image.hash"
                type="button"
                class="patrol-detail__image"
                @click="openImagePreview(index)"
              >
                <img :src="image.url" :alt="image.hash" />
                <span><v-icon icon="mdi-magnify-plus-outline" size="17" /> 查看大图</span>
              </button>
            </div>
          </section>
          <section v-else class="patrol-detail__empty-images">
            <v-icon icon="mdi-image-off-outline" size="28" />
            <span>这条巡检没有上传图片</span>
          </section>
        </v-card-text>
        <v-card-actions class="patrol-dialog__actions">
          <v-btn color="primary" variant="text" @click="closeDetail">关闭</v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <v-dialog v-model="imagePreviewDialog" max-width="1100">
      <v-card class="patrol-image-preview">
        <v-card-title class="patrol-image-preview__bar">
          <span>{{ activeImageIndex + 1 }} / {{ detailImages.length }}</span>
          <v-btn icon="mdi-close" variant="text" @click="imagePreviewDialog = false" />
        </v-card-title>
        <v-card-text class="patrol-image-preview__body">
          <v-btn
            icon="mdi-chevron-left"
            variant="tonal"
            :disabled="detailImages.length <= 1"
            @click="showPreviousImage"
          />
          <img v-if="activeImage" :src="activeImage.url" :alt="activeImage.hash" />
          <v-btn
            icon="mdi-chevron-right"
            variant="tonal"
            :disabled="detailImages.length <= 1"
            @click="showNextImage"
          />
        </v-card-text>
      </v-card>
    </v-dialog>

    <v-dialog v-model="deleteDialog" max-width="420">
      <v-card>
        <v-card-title>删除巡检记录</v-card-title>
        <v-card-text>确定删除“{{ deleteTarget.title || deleteTarget.id }}”吗？</v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="deleteDialog = false">取消</v-btn>
          <v-btn color="error" @click="confirmDelete">删除</v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </section>
</template>

<script>
import { StateIllustration } from '@tenon/plugin-ui'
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
  components: { StateIllustration },
  name: "DevicePatrolPage",
  inject: ["httpClient"],
  props: {
    apiBase: {
      type: String,
      default: "/api/plugins/device_patrol",
    },
  },
  data() {
    return {
      records: [],
      recordsPage: 1,
      recordsPageSize: 20,
      recordsMaxPage: 1,
      recordsTotal: 0,
      loading: false,
      formDialog: false,
      detailDialog: false,
      deleteDialog: false,
      editingId: null,
      form: { title: "", content: "", status: "正常" },
      imageHashes: [],
      uploading: false,
      imageUpdating: false,
      uploadProgress: "",
      uploadTotal: 0,
      uploadDone: 0,
      saving: false,
      notice: "",
      noticeType: "info",
      detailRecord: {},
      detailImages: [],
      imagePreviewDialog: false,
      activeImageIndex: 0,
      deleteTarget: {},
      statusItems: [
        { title: "正常", value: "正常" },
        { title: "待观察", value: "待观察" },
        { title: "异常", value: "异常" },
      ],
    };
  },
  computed: {
    canSubmit() {
      return this.form.title.trim() && this.form.content.trim().length >= 10 && this.form.status;
    },
    uploadPercent() {
      if (!this.uploadTotal) return 0;
      return Math.round((this.uploadDone / this.uploadTotal) * 100);
    },
    activeImage() {
      return this.detailImages[this.activeImageIndex] || null;
    },
  },
  mounted() {
    this.loadRecords();
  },
  beforeUnmount() {
    this.revokeDetailImages();
  },
  methods: {
    displayDateTime(value) {
      return displayBrowserDateTime(value);
    },
    requireHttpClient() {
      if (
        !this.httpClient
        || typeof this.httpClient.get !== "function"
        || typeof this.httpClient.post !== "function"
        || typeof this.httpClient.put !== "function"
        || typeof this.httpClient.delete !== "function"
      ) {
        throw new Error("插件 HTTP 客户端未注入");
      }
      return this.httpClient;
    },
    payloadOf(response) {
      const payload = response?.data ?? response;
      if (
        payload
        && typeof payload === "object"
        && Object.prototype.hasOwnProperty.call(payload, "status")
        && Object.prototype.hasOwnProperty.call(payload, "data")
      ) {
        return payload.data;
      }
      return payload;
    },
    setNotice(text, type = "info") {
      this.notice = text;
      this.noticeType = type;
    },
    statusClass(status) {
      if (status === "异常") return "patrol-status--error";
      if (status === "待观察") return "patrol-status--warning";
      return "patrol-status--success";
    },
    async loadRecords(page = this.recordsPage) {
      const requestedPage = Number.isFinite(Number(page)) ? Number(page) : this.recordsPage;
      const nextPage = Math.max(1, requestedPage);
      this.loading = true;
      try {
        const res = await this.requireHttpClient().get(`${this.apiBase}/records`, {
          params: { page: nextPage, pageSize: this.recordsPageSize },
        });
        const payload = this.payloadOf(res);
        this.records = payload?.list || [];
        this.recordsPage = Number(payload?.currentPage || payload?.page || nextPage);
        this.recordsMaxPage = Math.max(1, Number(payload?.maxPage || 1));
        this.recordsTotal = Number(payload?.totalCount || payload?.total || this.records.length);
      } catch (e) {
        this.records = [];
        this.recordsMaxPage = 1;
        this.recordsTotal = 0;
        this.setNotice(e?.message || "读取巡检记录失败", "error");
      } finally {
        this.loading = false;
      }
    },
    openAdd() {
      this.editingId = null;
      this.form = { title: "", content: "", status: "正常" };
      this.imageHashes = [];
      this.formDialog = true;
    },
    openEdit(item) {
      this.editingId = item.id;
      this.form = {
        title: item.title || "",
        content: item.content || "",
        status: item.status || "正常",
      };
      this.imageHashes = this.normalizeImageHashes(item.images || []);
      this.formDialog = true;
    },
    async submitForm() {
      if (!this.canSubmit) return;
      this.saving = true;
      try {
        const payload = { ...this.form };
        if (this.editingId) {
          await this.requireHttpClient().put(`${this.apiBase}/records/${this.editingId}`, payload);
          this.setNotice("巡检记录已更新", "success");
          await this.loadRecords(this.recordsPage);
        } else {
          await this.requireHttpClient().post(`${this.apiBase}/records`, { ...payload, images: this.imageHashes });
          this.setNotice("巡检记录已创建", "success");
          await this.loadRecords(1);
        }
        this.formDialog = false;
      } catch (e) {
        this.setNotice(e?.message || "保存巡检记录失败", "error");
      } finally {
        this.saving = false;
      }
    },
    openDelete(item) {
      this.deleteTarget = item;
      this.deleteDialog = true;
    },
    async confirmDelete() {
      if (!this.deleteTarget.id) return;
      try {
        await this.requireHttpClient().delete(`${this.apiBase}/records/${this.deleteTarget.id}`);
        this.setNotice("巡检记录已删除", "success");
        this.deleteDialog = false;
        const nextPage = this.records.length <= 1 && this.recordsPage > 1 ? this.recordsPage - 1 : this.recordsPage;
        await this.loadRecords(nextPage);
      } catch (e) {
        this.setNotice(e?.message || "删除巡检记录失败", "error");
      }
    },
    async openDetail(item) {
      let detailRecord = item;
      this.detailDialog = true;
      this.imagePreviewDialog = false;
      this.activeImageIndex = 0;
      this.revokeDetailImages();
      if (item?.id) {
        try {
          const res = await this.requireHttpClient().get(`${this.apiBase}/records/${item.id}`);
          detailRecord = { ...item, ...(this.payloadOf(res) || {}) };
        } catch (e) {
          this.setNotice("读取巡检详情失败，已显示列表摘要", "warning");
        }
      }
      this.detailRecord = detailRecord;
      const hashes = this.normalizeImageHashes(detailRecord.images || []);
      const images = [];
      for (const hash of hashes) {
        try {
          const res = await this.requireHttpClient().get(`${this.apiBase}/images/${hash}`, { responseType: "blob" });
          const payload = this.payloadOf(res);
          if (payload?.url) {
            images.push({ hash, url: payload.url });
          } else {
            const blob = payload instanceof Blob ? payload : res?.data;
            if (!(blob instanceof Blob)) throw new Error("图片响应格式无效");
            images.push({ hash, url: URL.createObjectURL(blob) });
          }
        } catch (e) {
          this.setNotice("部分巡检图片读取失败", "warning");
        }
      }
      this.detailImages = images;
    },
    closeDetail() {
      this.detailDialog = false;
      this.imagePreviewDialog = false;
      this.revokeDetailImages();
    },
    openImagePreview(index) {
      this.activeImageIndex = index;
      this.imagePreviewDialog = true;
    },
    showPreviousImage() {
      if (!this.detailImages.length) return;
      this.activeImageIndex = (this.activeImageIndex - 1 + this.detailImages.length) % this.detailImages.length;
    },
    showNextImage() {
      if (!this.detailImages.length) return;
      this.activeImageIndex = (this.activeImageIndex + 1) % this.detailImages.length;
    },
    revokeDetailImages() {
      this.detailImages.forEach((image) => {
        if (image.url) URL.revokeObjectURL(image.url);
      });
      this.detailImages = [];
    },
    normalizeImageHashes(images) {
      return (images || [])
        .map((image) => (typeof image === "string" ? image : image?.hash))
        .filter(Boolean);
    },
    async updateRecordImages(payload) {
      if (!this.editingId) return;
      this.imageUpdating = true;
      try {
        await this.requireHttpClient().put(`${this.apiBase}/records/${this.editingId}/images`, {
          add: payload.add || [],
          remove: payload.remove || [],
        });
      } finally {
        this.imageUpdating = false;
      }
    },
    async reorderRecordImages(nextHashes) {
      if (!this.editingId) return;
      this.imageUpdating = true;
      try {
        await this.requireHttpClient().post(`${this.apiBase}/records/${this.editingId}/images/reorder`, {
          order: nextHashes.map((hash) => ({ hash })),
        });
      } finally {
        this.imageUpdating = false;
      }
    },
    async removeImage(hash) {
      if (!hash || this.uploading || this.imageUpdating) return;
      const nextHashes = this.imageHashes.filter((item) => item !== hash);
      try {
        if (this.editingId) {
          await this.updateRecordImages({ remove: [hash] });
        }
        this.imageHashes = nextHashes;
        this.setNotice("巡检图片已移除", "success");
      } catch (e) {
        this.setNotice(e?.message || "移除巡检图片失败", "error");
      }
    },
    async moveImage(index, direction) {
      const targetIndex = index + direction;
      if (
        this.uploading
        || this.imageUpdating
        || targetIndex < 0
        || targetIndex >= this.imageHashes.length
      ) {
        return;
      }
      const nextHashes = [...this.imageHashes];
      const [item] = nextHashes.splice(index, 1);
      nextHashes.splice(targetIndex, 0, item);
      try {
        if (this.editingId) {
          await this.reorderRecordImages(nextHashes);
        }
        this.imageHashes = nextHashes;
        this.setNotice("巡检图片顺序已更新", "success");
      } catch (e) {
        this.setNotice(e?.message || "更新巡检图片顺序失败", "error");
      }
    },
    async uploadImages(event) {
      const files = Array.from(event.target.files || []);
      if (!files.length) return;
      this.uploading = true;
      this.uploadTotal = files.length;
      this.uploadDone = 0;
      this.uploadProgress = `0/${files.length}`;
      const uploadedHashes = [];
      try {
        for (let index = 0; index < files.length; index += 1) {
          const hash = await this.uploadOneImage(files[index]);
          if (hash && !this.imageHashes.includes(hash) && !uploadedHashes.includes(hash)) {
            uploadedHashes.push(hash);
          }
          this.uploadDone = index + 1;
          this.uploadProgress = `${index + 1}/${files.length}`;
        }
        if (this.editingId && uploadedHashes.length) {
          await this.updateRecordImages({ add: uploadedHashes });
        }
        if (uploadedHashes.length) {
          this.imageHashes = [...this.imageHashes, ...uploadedHashes];
        }
        this.setNotice(uploadedHashes.length ? "图片上传完成" : "图片已存在", "success");
      } catch (e) {
        this.setNotice(e?.message || "图片上传失败", "error");
      } finally {
        this.uploading = false;
        event.target.value = "";
      }
    },
    async uploadOneImage(file) {
      const client = this.requireHttpClient();
      const hash = await this.sha256(file);
      const presignRes = await client.post(`${this.apiBase}/upload/presign`, {
        file_name: file.name,
        hash,
        size: file.size,
      });
      const presignData = this.payloadOf(presignRes);
      if (!presignData?.exists) {
        if (!presignData?.upload_url) throw new Error("上传授权失败");
        const headers = presignData.headers || {};
        if (!Object.keys(headers).length && file.type) {
          headers["Content-Type"] = file.type;
        }
        await client.put(presignData.upload_url, file, { headers });
      }
      const completeRes = await client.post(`${this.apiBase}/upload/complete`, {
        file_name: file.name,
        hash,
        size: file.size,
      });
      return this.payloadOf(completeRes)?.hash || hash;
    },
    async sha256(blob) {
      const buffer = await blob.arrayBuffer();
      const digest = await crypto.subtle.digest("SHA-256", buffer);
      return Array.from(new Uint8Array(digest))
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");
    },
  },
};
</script>

<style scoped>
.patrol-page {
  display: grid;
  gap: 16px;
}

.patrol-page__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 0 4px;
  border: 0;
  border-radius: 0;
  background: transparent;
  box-shadow: none;
}

.patrol-page__header p,
.patrol-page__header h2 {
  margin: 0;
}

.patrol-page__header p {
  color: rgba(var(--v-theme-on-surface), 0.62);
  font-size: 13px;
}

.patrol-page__header h2 {
  font-size: 16px;
  font-weight: 700;
}

.patrol-page__actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 8px;
}

.patrol-page__panel {
  overflow: hidden;
  border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface));
  box-shadow: var(--sm-shadow);
}

.patrol-page__table-wrap {
  overflow-x: auto;
}

.patrol-record-table {
  width: 100%;
  border-collapse: collapse;
}

.patrol-record-table th,
.patrol-record-table td {
  padding: 12px 16px;
  border-bottom: 1px solid rgba(var(--v-border-color), 0.1);
  text-align: left;
  vertical-align: middle;
}

.patrol-record-table th {
  height: 44px;
  background: color-mix(in srgb, rgb(var(--v-theme-surface-variant)) 62%, rgb(var(--v-theme-surface)));
  color: rgba(var(--v-theme-on-surface), 0.72);
  font-size: 12px;
  font-weight: 760;
}

.patrol-record-table td {
  font-size: 13px;
}

.patrol-record-table tbody tr:hover {
  background: rgba(var(--v-theme-primary), 0.035);
}

.patrol-record-table tr:last-child td {
  border-bottom: 0;
}

.patrol-status {
  display: inline-flex;
  align-items: center;
  min-height: 24px;
  max-width: 100%;
  padding: 3px 8px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 700;
  line-height: 1.3;
}

.patrol-status--success {
  background: rgba(var(--v-theme-success), 0.14);
  color: rgb(var(--v-theme-success));
}

.patrol-status--warning {
  background: rgba(var(--v-theme-warning), 0.16);
  color: rgb(var(--v-theme-warning));
}

.patrol-status--error {
  background: rgba(var(--v-theme-error), 0.14);
  color: rgb(var(--v-theme-error));
}

.patrol-pagination {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 12px 16px;
  border-top: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  color: rgba(var(--v-theme-on-surface), 0.62);
  font-size: 13px;
}

.patrol-pagination__actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.patrol-page__empty {
  display: flex;
  flex-direction: column;
  padding: 20px 12px;
  align-items: center;
  justify-content: center;
  min-height: 180px;
  gap: 8px;
  border: 1px solid rgba(var(--v-border-color), var(--sm-card-border-opacity, 0.12));
  border-radius: var(--sm-radius, 8px);
  background: rgb(var(--v-theme-surface));
  box-shadow: var(--sm-shadow);
  color: rgba(var(--v-theme-on-surface), 0.58);
}

.patrol-upload__button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  width: max-content;
  padding: 8px 12px;
  border: 1px solid rgba(var(--v-border-color), 0.2);
  border-radius: 8px;
  background: rgb(var(--v-theme-surface));
  cursor: pointer;
  font-weight: 650;
  transition: opacity var(--tenon-motion-duration-short, 150ms) var(--tenon-motion-ease-standard, cubic-bezier(0.25, 0.1, 0.25, 1));
}

.patrol-upload__button:hover {
  border-color: rgba(var(--v-theme-primary), 0.42);
  color: rgb(var(--v-theme-primary));
}

.patrol-upload__button input {
  display: none;
}

.patrol-dialog {
  border-radius: var(--sm-radius, 8px);
}

.patrol-dialog__title {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 18px 20px 12px;
  font-size: 18px;
  font-weight: 760;
}

.patrol-dialog__icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 8px;
  background: rgba(var(--v-theme-primary), 0.12);
  color: rgb(var(--v-theme-primary));
}

.patrol-dialog__body {
  padding: 12px 20px 18px;
}

.patrol-dialog__actions {
  gap: 8px;
  justify-content: flex-end;
  padding: 12px 20px 18px;
}

.patrol-form-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 180px;
  gap: 12px;
}

.patrol-content-input {
  margin-top: 4px;
}

.patrol-upload-panel {
  display: grid;
  gap: 12px;
  padding: 14px;
  border: 1px solid rgba(var(--v-border-color), 0.18);
  border-radius: var(--sm-radius, 8px);
  background: rgba(var(--v-theme-surface-variant), 0.22);
}

.patrol-upload-panel__copy {
  display: flex;
  align-items: center;
  gap: 10px;
  color: rgba(var(--v-theme-on-surface), 0.72);
}

.patrol-upload-panel__copy strong,
.patrol-upload-panel__copy span {
  display: block;
}

.patrol-upload-panel__copy strong {
  color: rgb(var(--v-theme-on-surface));
  font-size: 14px;
}

.patrol-upload-panel__copy span,
.patrol-upload-progress span {
  color: rgba(var(--v-theme-on-surface), 0.62);
  font-size: 13px;
}

.patrol-image-list {
  display: grid;
  gap: 8px;
}

.patrol-image-list__item {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 8px;
  min-height: 34px;
  padding: 6px 8px;
  border: 1px solid rgba(var(--v-border-color), 0.16);
  border-radius: 8px;
  background: rgb(var(--v-theme-surface));
}

.patrol-image-list__hash {
  overflow: hidden;
  color: rgba(var(--v-theme-on-surface), 0.72);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.patrol-image-list__actions {
  display: inline-flex;
  align-items: center;
  gap: 2px;
}

.patrol-upload-progress {
  display: grid;
  gap: 7px;
}

.patrol-detail-dialog__title {
  justify-content: space-between;
}

.patrol-dialog__eyebrow {
  display: block;
  margin-bottom: 4px;
  color: rgba(var(--v-theme-on-surface), 0.56);
  font-size: 12px;
  font-weight: 650;
}

.patrol-detail-dialog__title h2 {
  margin: 0;
  font-size: 20px;
  line-height: 1.25;
}

.patrol-detail {
  display: grid;
  gap: 16px;
}

.patrol-detail__meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.patrol-detail__meta span {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px 9px;
  border-radius: 999px;
  background: rgba(var(--v-theme-surface-variant), 0.48);
  color: rgba(var(--v-theme-on-surface), 0.68);
  font-size: 12px;
}

.patrol-detail__section {
  display: grid;
  gap: 8px;
}

.patrol-detail__section h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 760;
}

.patrol-detail__content {
  margin: 0;
  padding: 12px;
  border-radius: var(--sm-radius, 8px);
  background: rgba(var(--v-theme-surface-variant), 0.25);
  line-height: 1.7;
  white-space: pre-wrap;
}

.patrol-detail__images {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
  gap: 12px;
}

.patrol-detail__image {
  position: relative;
  display: block;
  overflow: hidden;
  min-width: 0;
  aspect-ratio: 4 / 3;
  padding: 0;
  border: 1px solid rgba(var(--v-border-color), 0.18);
  border-radius: 8px;
  background: rgba(var(--v-theme-surface-variant), 0.32);
  cursor: zoom-in;
}

.patrol-detail__image img {
  width: 100%;
  height: 100%;
  object-fit: cover;
}

.patrol-detail__image span {
  position: absolute;
  right: 8px;
  bottom: 8px;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px 7px;
  border-radius: 999px;
  background: rgba(0, 0, 0, 0.62);
  color: white;
  font-size: 12px;
}

.patrol-detail__empty-images {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  min-height: 86px;
  border: 1px dashed rgba(var(--v-border-color), 0.24);
  border-radius: var(--sm-radius, 8px);
  color: rgba(var(--v-theme-on-surface), 0.56);
}

.patrol-image-preview {
  background: rgb(var(--v-theme-surface));
}

.patrol-image-preview__bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 12px;
  font-size: 14px;
}

.patrol-image-preview__body {
  display: grid;
  grid-template-columns: 44px minmax(0, 1fr) 44px;
  align-items: center;
  gap: 10px;
  min-height: 70vh;
  padding: 12px;
  background: rgba(0, 0, 0, 0.88);
}

.patrol-image-preview__body img {
  display: block;
  max-width: 100%;
  max-height: 76vh;
  margin: 0 auto;
  border-radius: 6px;
  object-fit: contain;
}

@media (max-width: 700px) {
  .patrol-page__header {
    align-items: stretch;
    flex-direction: column;
  }

  .patrol-page__actions {
    justify-content: flex-start;
  }

  .patrol-pagination {
    align-items: stretch;
    flex-direction: column;
  }

  .patrol-pagination__actions {
    justify-content: flex-start;
  }

  .patrol-form-grid {
    grid-template-columns: 1fr;
  }

  .patrol-image-preview__body {
    grid-template-columns: 36px minmax(0, 1fr) 36px;
    min-height: 58vh;
    padding: 8px;
  }
}
</style>
