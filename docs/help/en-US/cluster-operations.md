---
id: cluster-operations
title: Cluster operations
summary: How to manage node groups, execute batch commands, create scheduled tasks, distribute files, use playbooks, and detect configuration drift.
tags: [cluster, commands, tasks, files, playbook, drift]
---

# Cluster operations

Cluster operations let you perform the same action on a group of nodes simultaneously, improving operations efficiency.

## Node group management

Node groups are the foundation of cluster operations, organizing multiple nodes for batch management.

### Creating a node group

1. Click "Node Groups" in the left navigation
2. Click the "Create Group" button
3. Enter a group name
4. Select nodes to add
5. Click "Confirm"

### Editing a node group

1. Find the target group in the list
2. Click the "Edit" button
3. Modify the group name or adjust member nodes
4. Click "Confirm" to save

### Viewing group information

1. Click the "View Info" button for a group
2. View the group's details and member list

### Deleting a node group

1. Click the "Delete" button for a group
2. Confirm in the dialog

> **Note**: Deleting a node group does not delete the nodes within it; it only removes the grouping.

## Cluster command execution

Execute commands on all nodes in a group simultaneously, viewing real-time output from each node.

1. Click "Cluster Commands" in the left navigation
2. Select the target node group
3. Enter the command in the input box
4. Click "Execute"
5. The page shows real-time command output from each node
6. View summary results after completion

> **Note**: The system detects dangerous commands (e.g., `rm -rf`) and shows a warning before execution. You must confirm to proceed.

## Cluster scheduled tasks

Create tasks that run automatically on a schedule, supporting interval, one-time, and recurring execution.

### Creating a scheduled task

1. Click "Cluster Tasks" in the left navigation
2. Click the "Create Task" button
3. Fill in task information:
   - **Task name** (required): An easily identifiable name
   - **Target cluster** (required): Select the node group to execute on
   - **Execution type** (required): Choose a schedule type
     - Interval: Run every fixed time period
     - Date-time: Run once at a specified time
     - Recurring: Run on specified days and times each week
   - **Command content** (required): The command to execute
   - **Execution path** (optional): Working directory for the command
   - **Enable**: Whether to enable the task immediately after creation
4. Click "Confirm"

### Managing scheduled tasks

- **Enable/Disable**: Toggle the switch in the task list
- **Edit**: Click "Edit" to modify task configuration
- **View details**: Click "View Details" to see execution records
- **Delete**: Click "Delete" to remove a task

### Filtering tasks

- By enable status: Enabled/Disabled
- By execution type: Interval/Date-time/Recurring
- By cluster: Select a specific node group

## File distribution

Send files in batch to all nodes in a group.

### Creating a file distribution task

1. Click "File Distribution" in the left navigation
2. In the left panel, create a new task:
   - Select the target node group
   - Upload the file to distribute
   - Set the target path
3. Click "Send"

### Viewing distribution results

1. Find the target task in the right-side task list
2. Click "View Info"
3. Check the distribution status for each node (success/failure)

## Playbook management

Playbooks are reusable operation scripts composed of multiple steps, each using a command template.

### Creating a command template

1. Click "Playbooks" in the left navigation
2. Select the "Templates" tab
3. Click the "Create Template" button
4. Fill in template information:
   - **Name** (required)
   - **Audit level**: None/Command/Full
   - **Description**
   - **Command content** (required): The template's command code
   - **Params schema** (optional): Define parameters the template accepts, as a JSON array
5. Click "Save"

### Creating a playbook

1. Switch to the "Playbooks" tab
2. Click the "Create Playbook" button
3. Fill in the name and description
4. Add steps:
   - Click "Add Step"
   - For each step: set step name, select a command template, set failure policy (Stop/Continue/Rollback)
   - Optional: set parameter overrides and register variables
5. Click "Save"

### Running a playbook

1. Click the "Run" button in the playbook list
2. Select the target cluster
3. Fill in run variables (JSON format)
4. Optional: enable "Dry run" mode (check only, no actual execution)
5. Click "Run"

## Configuration drift detection

Detect whether node configurations have deviated from baselines.

### Creating a detection profile

1. Click "Drift Detection" in the left navigation
2. Click the "Create Profile" button
3. Fill in information:
   - **Name** (required)
   - **Target cluster** (required)
   - **Detection interval** (minutes)
   - **Enabled**
   - **Initial probes**: Select items to detect (Service status/File hash/Package version/Kernel params/Custom command)
4. Click "Save"

### Managing probes

1. Click "View Details" in the profile list
2. Manage detection items in the probe list:
   - **Add probe**: Set name, type, severity, comparator
   - **Collect baseline**: Select a reference node and collect current config as baseline
   - **Edit/Delete** probes

### Viewing detection results

1. Switch to the "Runs" tab
2. View historical detection results
3. Click "View Findings" to see drift details:
   - Which nodes have configuration changes
   - Expected vs. actual values
   - Severity levels

## Federation operations

Execute operations across multiple node groups in sequence, supporting canary deployment strategies.

### Creating a federation

1. Click "Federations" in the left navigation
2. Click the "Create Federation" button
3. Fill in name, description, and abort policy (abort on failure/continue)
4. Add member clusters:
   - Select a node group
   - Set role: Canary/Staging/Production
   - Set execution order
5. Click "Save"

### Executing a federation operation

1. Click "Execute" in the federation list
2. Fill in execution details:
   - Execution directory
   - Shell command
   - Execution strategy (JSON format)
   - Abort on failure toggle
3. Click "Execute"
4. View execution results for each member cluster

## Cluster actions

Execute predefined batch operations with one click.

1. Click "Cluster Actions" in the left navigation
2. Select an action in the left table (shows name, risk level, and parameter description)
3. Configure execution parameters in the right panel:
   - Select target cluster
   - Select target nodes (select all or individually)
   - Fill in required action parameters
4. Click "Execute Action"
5. View the submission result and task ID
