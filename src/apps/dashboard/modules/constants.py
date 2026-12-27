"""仪表盘常量：网格布局、主题色、展示模式与模块图标白名单。"""

GRID_COLUMNS = 12
GRID_MAX_ROWS = 96
MAX_DASHBOARD_CONFIGS = 3

ALLOWED_THEME_COLORS = {
    "primary",
    "secondary",
    "success",
    "warning",
    "error",
    "info",
    "surface",
    "surface-variant",
}

DISPLAY_MODES = {
    "card",
    "metric",
    "chart",
    "list",
    "table",
    "compact",
    "detail",
    "custom",
}

DEFAULT_GRID = {
    "columns": GRID_COLUMNS,
    "rowHeight": 72,
    "gap": 10,
}

FIELD_ALIGNMENTS = {"start", "center", "end"}
FIELD_WIDTHS = {"auto", "narrow", "normal", "wide"}
DISPLAY_DENSITIES = {"compact", "comfortable", "spacious"}

ALLOWED_MODULE_ICONS = {
    "mdi-alert-circle-outline",
    "mdi-alert-decagram-outline",
    "mdi-alert-octagon-outline",
    "mdi-alert-outline",
    "mdi-apps",
    "mdi-bell-alert-outline",
    "mdi-calendar-clock",
    "mdi-card-text-outline",
    "mdi-chart-donut",
    "mdi-chart-line",
    "mdi-chart-timeline-variant",
    "mdi-check-circle-outline",
    "mdi-check-network-outline",
    "mdi-chip",
    "mdi-circle-small",
    "mdi-clock-outline",
    "mdi-console-network-outline",
    "mdi-database-outline",
    "mdi-email-open-outline",
    "mdi-email-outline",
    "mdi-format-list-bulleted",
    "mdi-grid",
    "mdi-ip-network-outline",
    "mdi-server",
    "mdi-server-network",
    "mdi-server-off",
    "mdi-server-security",
    "mdi-sitemap-outline",
    "mdi-speedometer",
    "mdi-table",
    "mdi-tag-outline",
    "mdi-text-box-outline",
    "mdi-view-compact-outline",
    "mdi-view-dashboard-outline",
    "mdi-view-grid-outline",
    "mdi-web",
    "mdi-web-cancel",
    "mdi-web-check",
}
