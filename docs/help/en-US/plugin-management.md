---
id: plugin-management
title: Plugin management
summary: How to install, enable, disable, configure, and uninstall plugins.
tags: [plugins, install, configure]
---

# Plugin management

Plugins provide extended functionality such as captcha, message channels, AI agents, and more. You can manage all plugins here.

## Viewing installed plugins

1. Click "Plugin Management" in the left navigation
2. The "Installed Plugins" tab is shown by default
3. Each plugin shows: name, version, author, and current status (enabled/disabled/error)
4. Click a plugin to view detailed information

## Installing a plugin

### Upload a package

1. Click the "Install Plugin" dropdown menu
2. Select "Upload Package"
3. Choose a `.zip`, `.tar.gz`, or `.tgz` plugin package
4. Click "Install"

### Install from a Git repository

1. Click the "Install Plugin" dropdown menu
2. Select "Git Repository"
3. Enter the Git repository URL (e.g., `https://github.com/example/plugin.git`)
4. Enter the branch name (default: `main`)
5. Click "Install"

## Enabling/disabling a plugin

1. In the installed plugins list, each plugin has a toggle switch on the right
2. Toggle the switch to enable or disable the plugin
3. When enabling, the system may prompt about:
   - Dependencies that need to be enabled together
   - Permission declarations that need approval
   - User agreements that need acceptance
4. When disabling, the system warns about other plugins that depend on it

## Configuring a plugin

1. Click a plugin name in the list
2. Click the "Configure" button in the detail dialog
3. Modify the plugin's settings
4. Click "Save"

## Viewing plugin details

Click a plugin name to open the detail dialog, where you can see:

- **Basic info**: Name, version, author, description
- **Runtime status**: Whether loaded, whether running in sandbox
- **Dependencies**: Other plugins it depends on and plugins that depend on it
- **Install source**: Git repository URL and version info
- **Error message**: If the plugin status is error, the specific error is shown

### Plugin actions

In the detail dialog you can:

| Action | Description |
|--------|-------------|
| Enable/Disable | Toggle the plugin's running state |
| Configure | Modify plugin settings |
| Permission Approval | View and approve plugin permissions |
| Package Management | Manage the plugin's Python dependencies |
| Service Logs | View plugin runtime logs |
| Reload | Reload the plugin (without restarting the system) |
| Unload | Unload the plugin from memory |

## Uninstalling a plugin

1. Find the "Delete Plugin" button at the bottom of the plugin detail dialog
2. Click it and select data to clean up:
   - Registered data (plugin data in the database)
   - Object storage (plugin files in S3 storage)
   - Local data (files in the plugin directory)
3. Click "Delete"

> **Note**: Deleting a plugin is irreversible. Confirm you no longer need it before proceeding.

## Installing plugins

The plugin page offers two install paths via "Install plugin" in the top right:

- **Upload package**: supports `.zip` / `.tar.gz` / `.tgz`
- **Git repository**: provide the repository URL and branch to install directly

Requested permissions are reviewed and approved after installation.

## Updating plugins

Plugins installed from Git repositories support online updates:

- If a new version is available, an "Update available" badge appears in the plugin list
- Click the "Upgrade" button in the plugin details
- Upgrading may require re-approving permissions
