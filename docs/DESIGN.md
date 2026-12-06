---
version: "alpha"
name: Tenon Control Plane
description: A quiet, dense control-plane interface for operating server clusters, nodes, jobs, plugins, and audit trails.
colors:
  background: "#F5F7FA"
  surface: "#FFFFFF"
  surface-variant: "#EEF2F7"
  on-background: "#1F2937"
  on-surface: "#1F2937"
  on-surface-variant: "#344054"
  primary: "#1867C0"
  primary-hover: "#12539D"
  on-primary: "#FFFFFF"
  secondary: "#5CBBF6"
  on-secondary: "#0B3154"
  appbar: "#1867C0"
  on-appbar: "#FFFFFF"
  success: "#2E7D32"
  on-success: "#FFFFFF"
  warning: "#ED6C02"
  on-warning: "#3B2200"
  error: "#D32F2F"
  on-error: "#FFFFFF"
  info: "#0288D1"
  on-info: "#00151D"
  border: "#D0D5DD"
typography:
  display:
    fontFamily: "Roboto, Noto Sans SC, Arial, sans-serif"
    fontSize: 32px
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: 0em
  h1:
    fontFamily: "Roboto, Noto Sans SC, Arial, sans-serif"
    fontSize: 24px
    fontWeight: 800
    lineHeight: 1.2
    letterSpacing: 0em
  h2:
    fontFamily: "Roboto, Noto Sans SC, Arial, sans-serif"
    fontSize: 20px
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: 0em
  body-md:
    fontFamily: "Roboto, Noto Sans SC, Arial, sans-serif"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: 0em
  body-sm:
    fontFamily: "Roboto, Noto Sans SC, Arial, sans-serif"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: 0em
  label:
    fontFamily: "Roboto, Noto Sans SC, Arial, sans-serif"
    fontSize: 12px
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: 0em
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: 0em
rounded:
  none: 0px
  sm: 4px
  md: 8px
  lg: 12px
  pill: 999px
spacing:
  xxs: 4px
  xs: 8px
  sm: 12px
  md: 16px
  lg: 24px
  xl: 32px
  page-max-width: 1480px
components:
  appbar:
    backgroundColor: "{colors.appbar}"
    textColor: "{colors.on-appbar}"
    height: 64px
    padding: "{spacing.md}"
    rounded: "{rounded.none}"
  page:
    backgroundColor: "{colors.background}"
    textColor: "{colors.on-background}"
    padding: "{spacing.lg}"
    rounded: "{rounded.none}"
  panel:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.on-surface}"
    padding: "{spacing.md}"
    rounded: "{rounded.md}"
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    padding: "{spacing.xs} {spacing.md}"
    rounded: "{rounded.md}"
  button-primary-hover:
    backgroundColor: "{colors.primary-hover}"
    textColor: "{colors.on-primary}"
    rounded: "{rounded.md}"
  button-secondary:
    backgroundColor: "{colors.secondary}"
    textColor: "{colors.on-secondary}"
    padding: "{spacing.xs} {spacing.md}"
    rounded: "{rounded.md}"
  field:
    backgroundColor: "{colors.surface-variant}"
    textColor: "{colors.on-surface}"
    padding: "{spacing.xs} {spacing.sm}"
    rounded: "{rounded.md}"
  navigation-item:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.on-surface-variant}"
    padding: "{spacing.xs} {spacing.sm}"
    rounded: "{rounded.md}"
  navigation-item-active:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    padding: "{spacing.xs} {spacing.sm}"
    rounded: "{rounded.md}"
  table-header:
    backgroundColor: "{colors.surface-variant}"
    textColor: "{colors.on-surface-variant}"
    padding: "{spacing.xs} {spacing.sm}"
    rounded: "{rounded.none}"
  divider:
    backgroundColor: "{colors.border}"
    textColor: "{colors.on-background}"
    height: 1px
    rounded: "{rounded.none}"
  status-success:
    backgroundColor: "{colors.success}"
    textColor: "{colors.on-success}"
    rounded: "{rounded.pill}"
  status-warning:
    backgroundColor: "{colors.warning}"
    textColor: "{colors.on-warning}"
    rounded: "{rounded.pill}"
  status-error:
    backgroundColor: "{colors.error}"
    textColor: "{colors.on-error}"
    rounded: "{rounded.pill}"
  status-info:
    backgroundColor: "{colors.info}"
    textColor: "{colors.on-info}"
    rounded: "{rounded.pill}"
---

## Overview

Tenon is an operational control plane, not a marketing surface. The interface should feel dependable, quiet, and easy to scan during repeated administrative work. Its visual reference is a modern monitoring console: clear rows, stable panels, restrained emphasis, and enough density to compare nodes, tasks, logs, and permissions without ornamental UI.

The primary product surface uses Vuetify Material Design 3 with a light and dark theme. The light theme is the baseline in the tokens above. The dark theme keeps the same hierarchy with `#18191B` as the page background, `#252629` as the surface, `#323438` as the surface variant, `#9BB7D4` as primary, and `#D7DADE` as muted text. Theme switching must preserve meaning, contrast, and layout rather than introduce a second visual language.

The login and installation flows may use a more branded composition, including the existing blue-green gradient. Authenticated operational pages should remain neutral and information-first.

## Colors

The palette is built around neutral surfaces and one blue action family.

- **Background** `{colors.background}` is the page canvas. Keep it visibly separate from panels without using heavy shadows.
- **Surface** `{colors.surface}` is the default panel, table, dialog, and form surface.
- **Surface variant** `{colors.surface-variant}` is reserved for table headers, fields, selected-but-not-primary areas, and low-level grouping.
- **Primary** `{colors.primary}` is the main interactive color for navigation, confirmation, links, and the app bar. Use it deliberately; do not turn every label into an accent.
- **Success**, **warning**, **error**, and **info** communicate state and must not be used as decoration.
- **Border** `{colors.border}` is a quiet structural line. Prefer a 1px border with low opacity over a visible shadow for panel boundaries.

Color values are semantic. Components should consume the named roles rather than inventing new per-page colors. Text on a colored surface must use its paired `on-*` token so status chips, buttons, and alerts remain readable in both translated and compact layouts.

## Typography

Roboto is the primary Latin UI font and Noto Sans SC is the local fallback for Simplified Chinese. Headings are compact and strong, but never oversized for an operations screen. Body copy uses 13-14px for dense tables and controls. Labels and metadata use 12px with weight rather than color alone to establish hierarchy.

Use the `mono` face for node identifiers, IP addresses, image tags, commands, file paths, timestamps, and terminal output. Monospace content must be allowed to wrap or scroll deliberately; it must not force a page wider than the viewport.

Do not use negative letter spacing. Preserve `letterSpacing: 0` unless a component has a documented technical reason to differ.

## Layout

Authenticated pages are full-width application bands with a constrained inner content region up to `{spacing.page-max-width}`. The usual page rhythm is a title/header row, a compact action or filter toolbar, then panels or tables. Keep 16px as the primary internal spacing and 24px as the page-level spacing.

The desktop shell consists of an app bar, a navigation drawer or rail, and a scrollable main region. On mobile, actions stack vertically, search fields become full width, tables provide horizontal scrolling, and no label or button text may overlap its neighboring control.

Prefer stable dimensions for toolbars, icon buttons, table headers, status indicators, charts, and node-control panels. Loading, empty, error, and success states should occupy the same structural region as their resolved content so that realtime updates do not shift the surrounding layout.

## Elevation & Depth

Depth is quiet. Panels use a 1px border and a small `0 1px 2px` shadow in the light theme. The dark theme generally removes the shadow and relies on surface contrast and borders. Dialogs and transient menus may use a stronger shadow because they must separate from the page, but they should not look like floating marketing cards.

Avoid nested cards. A page section is an unframed layout band; use a panel only for a genuinely framed tool, repeated item, dialog, or data surface.

## Shapes

The normal control and panel radius is `{rounded.md}` (8px). Use 4px only for compact technical elements and 12px only where a larger control grouping benefits from it. Pills are reserved for status indicators and compact filters. Do not use large rounded containers as decoration.

## Components

### Navigation and app bar

The app bar is a stable, shallow anchor with the current product title, contextual actions, locale control, and theme control. The navigation drawer uses a neutral surface, 40px-ish items, 8px corners, and a restrained primary-tinted active state. Icons are from the existing MDI set and must have a tooltip or visible label when their meaning is not obvious.

### Panels, tables, and toolbars

Panels establish a clear surface for forms, charts, dashboard modules, and node-control sections. Toolbars group search, filters, refresh, and create actions before the data surface. Tables are dense and scannable: muted headers, compact rows, monospace technical values, and horizontal overflow on small screens.

### Buttons and fields

Primary buttons are for the next consequential action. Secondary and outlined actions are for adjacent or reversible work. Icon-only buttons are appropriate for familiar commands such as refresh, close, menu, theme, and copy; unfamiliar icons need a tooltip. Form fields use the surface-variant fill with an explicit focus state and readable error text.

### Status and realtime states

Status colors describe node health, task lifecycle, worker state, and validation results. Always pair color with text or an icon. Realtime connection, loading, empty, error, and retry states should be explicit and occupy stable layout slots. Never use a fast visual pulse as the only indication of a state change.

### Node control and technical content

Node control is a work surface: tabs and panels should prioritize terminal, process, file, Docker, remote desktop, and performance workflows. Commands, logs, paths, and protocol values use the monospace token. Long output gets a bounded scroll region, copy action, and clear truncation behavior.

## Do's and Don'ts

- **Do** optimize for scanning, comparison, repeated actions, and safe destructive-operation confirmation.
- **Do** keep the existing light/dark semantic hierarchy and validate contrast for every new colored component.
- **Do** reuse Vuetify components, MDI icons, shared realtime clients, and existing page primitives before adding local variants.
- **Do** make mobile layouts usable at narrow widths and keep actions reachable without horizontal overflow.
- **Do** show loading, empty, error, retry, and disabled states with stable dimensions.
- **Don't** add marketing hero sections, oversized headlines, decorative gradients, glassmorphism, or bokeh to authenticated control-plane pages.
- **Don't** use color as the only status signal or introduce a new accent color for a single feature.
- **Don't** nest cards, use deep shadows, or make every action a rounded text pill.
- **Don't** put raw technical identifiers in proportional typography or let long logs expand the page indefinitely.
- **Don't** hide destructive actions behind ambiguous icons, or make a familiar icon-only command into a large text button.
