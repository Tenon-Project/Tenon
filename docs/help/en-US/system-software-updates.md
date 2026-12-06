---
id: system-software-updates
title: System and software updates
summary: Safely inspect and manage system updates and packages on a node.
tags: [nodes, updates, packages, audit]
---

# System and software updates

The node detail **System & Software Updates** tab uses signed, predefined maintenance actions. It never accepts shell text, PowerShell text, or sudo passwords, and it never reboots a node automatically.

Linux detection combines `os-release`, `ID`, `ID_LIKE`, and executable discovery for APT, DNF/DNF5, YUM, Zypper, Pacman, and APK. Windows Update is separate from winget, and the profile reports native API/PowerShell availability, service state, policy state, and WSUS management. A disabled service or restricted policy fails preflight with a specific error. macOS `softwareupdate` is separate from Homebrew formulae and casks. Unsupported or unrecognised systems fail closed.

Read-only checks require view permission. Refreshing Homebrew metadata, installs, and targeted upgrades require maintenance permission. Every package-manager state change is serialised per node, including `brew update`; Homebrew itself does not require sudo. Removal and autoremove require a one-time confirmation. System updates, full/release upgrades, and repair require high-risk permission plus approval; requesters cannot approve themselves. Preflight checks online state, declared capability, disk space, conflicts, and Agent package risk.

Use the tab to inspect the profile, select a predefined operation, run preflight, and submit. Windows/macOS updates are listed before installation and selected with `update_ids`; Homebrew formulae and casks are selected and upgraded separately. History shows structured progress, readable errors, restart requirement, and redacted logs. Audit records retain actor, node, platform, package manager, request/preflight summary, approval/confirmation, outcome, error code, and log reference without credentials.

API resources are available below `/api/nodes/{node_uuid}/system-maintenance/` for `profile`, `preflight`, `operations`, operation `confirm`, and `cancel`. Requests only accept `operation`, `packages`, `update_ids`, `query`, `package_kind`, and `idempotency_key`; unknown fields are rejected. `update_ids` is valid only for `install_system_updates` and must come from the corresponding Windows KB or macOS update listing.

## Using Agent Core

With **Agent Core** and the **Agent Ops Module** enabled, an Agent can use fixed tools to read the profile, run preflight, create a maintenance task, read its status, and request cancellation. Tool inputs remain a node UUID, an allowlisted operation, package and update identifiers, a search term, and an idempotency key; there is no command-text field.

- Medium-risk tasks still require the Agent confirmation flow and node-maintenance permissions.
- Removal and autoremove create a `waiting_confirmation` task. The one-time token is only returned to the final user's node page, never to an Agent, plugin, or conversation log.
- System updates, full/release upgrades, and repair create a `waiting_approval` task. An Agent confirmation never substitutes for the approval centre.
- Every Agent call rechecks final-user node visibility and permission, and writes both system-service and node-maintenance audit records.
