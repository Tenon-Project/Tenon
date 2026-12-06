---
id: node-management
title: Node management
summary: How to add nodes, view node status, use the remote terminal, remote desktop, and file manager.
tags: [nodes, terminal, remote desktop, files]
---

# Node management

Node management is the core feature. Here you can add server nodes, view their status, and control them remotely.

## Viewing the node list

1. Click "Node List" in the left navigation
2. The page displays all registered nodes

### Filtering nodes

- **Search**: Type a node name in the search box to find it quickly
- **By status**: Select "Online", "Offline", or "Uninitialized"
- **By warning**: Select "Has warning" or "No warning"
- **By access restriction**: Select "Enabled" or "Disabled"
- Click the clear button in the filter bar to reset all filters

### Switching views

Click the view switch button to toggle between card view and table view.

## Adding a node

### Single add

1. Click the "Add Node" button at the top
2. Select the "Single" tab
3. Fill in node information:
   - **Node name** (required): An easily identifiable name
   - **Description** (optional): Purpose of the node
   - **Tags** (optional): Add tags for categorization; press Enter after typing
   - **Node group** (optional): Add the node to an existing group
   - **Access restriction** (optional): Restrict connections to specific IP/subnet/MAC addresses
4. If you want automatic installation, enable the "Remote auto-install" switch and fill in SSH connection details
5. Click "Confirm"

### Batch add

1. Click the "Add Node" button
2. Select the "Multiple" tab
3. Download the configuration template
4. Fill in multiple node entries following the template format
5. Upload the completed configuration file
6. Click "Save and download config"

### Installing the node client

After adding a node, the system displays a configuration guide:

1. Copy the installation command or configuration shown
2. Execute the installation command on the target server
3. The node client automatically connects to the management server after starting

## Viewing node details

Click a node in the list to enter the node control page. The top shows basic info and status; below are feature tabs.

### Resource monitoring

The default view shows resource usage:

- **CPU usage**: Overall and per-core utilization
- **Memory usage**: Used/total
- **Disk I/O**: Read/write rates
- **Network traffic**: Send/receive rates
- **Load**: 1/5/15-minute average load

### Remote terminal

1. Click the "Terminal" tab on the node control page
2. A command-line terminal window opens
3. Type commands as if operating directly on the server
4. You can open multiple terminal sessions

### Remote desktop

1. Click the "Remote Desktop" tab on the node control page
2. You need the "Remote desktop" permission
3. After connecting, you can see the node's desktop
4. Use your mouse and keyboard to operate

### File manager

1. Click the "Files" tab on the node control page
2. Browse the node's file directory
3. Upload files to the node or download files from it

### Docker management

1. Click the "Docker" tab on the node control page
2. View the list of containers and their running status
3. Start, stop, or restart containers
4. Click a container to view its logs

### Process list

1. Click the "Process List" tab on the node control page
2. View the list of running processes on the node

## Editing a node

1. In the node list, click "Edit" in the node's action menu
2. Modify the node name, description, tags, or group
3. Click "Confirm" to save

## Resetting a node token

1. In the node list, click "Reset Token" in the node's action menu
2. Confirm the operation (requires 2FA verification)
3. After reset, you need to reconfigure the node client with the new token

> **Note**: After resetting a token, the old token becomes invalid immediately. The node disconnects until reconfigured with the new token.

## Deleting a node

1. In the node list, click "Delete" in the node's action menu
2. Confirm in the dialog

> **Note**: Deleting a node removes its registration and historical data. This action is irreversible.
