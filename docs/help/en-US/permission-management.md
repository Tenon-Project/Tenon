---
id: permission-management
title: Permission management
summary: How to create roles, assign permissions, and manage user access.
tags: [permissions, roles, access control]
---

# Permission management

The permission management page lets you control what different users can access through roles. You need the "Manage permissions" permission to access this page.

## Understanding the permission model

The system uses "roles" to manage permissions:

- A **role** is a collection of permissions, e.g., "Operator" includes node viewing and command execution
- **Users** are assigned one or more roles, gaining the corresponding permissions
- Users without a role can only access basic features

## Viewing roles

1. Click "Permission Management" in the left navigation
2. The page displays all roles and their permissions

## Creating a role

1. Click the "Add Group" button
2. Enter a role name and description
3. Check the permissions this role should have
4. Click "Confirm" to create

## Common permissions

| Permission | Allowed operations |
|------------|-------------------|
| View all nodes | View node list and status |
| Edit nodes | Modify node info, reset tokens |
| Remote desktop | Use the remote desktop feature |
| Manage node groups | Create, edit, and delete node groups |
| View commands | View command execution records |
| Execute commands | Execute commands on nodes |
| Cluster tasks | Create and manage scheduled tasks |
| File distribution | Distribute files to node groups |
| View playbooks | View operation playbooks |
| Edit playbooks | Create and modify playbooks |
| Execute playbooks | Run playbooks |
| View drift | View drift detection results |
| Execute drift detection | Initiate drift detection |
| View federations | View federation operations |
| Execute federations | Execute cross-cluster operations |
| Execute cluster actions | Execute predefined batch actions |
| View web monitoring | View monitoring target status |
| Edit web monitoring | Add and modify monitoring targets |
| Manage users | Create, edit, and delete users |
| Manage permissions | Create and modify roles |
| View audit | View operation audit records |
| Modify settings | Modify system configuration |
| Manage plugins | Install, enable, and configure plugins |
| View data screen | Access the data screen page |

## Editing a role

1. Find the target role in the list
2. Click "Edit"
3. Modify the role name, description, or permissions
4. Click "Confirm" to save

## Deleting a role

1. Find the target role in the list
2. Click "Delete"
3. Confirm the operation

> **Note**: Deleting a role removes the corresponding permissions from all users assigned to that role.

## Assigning roles to users

1. Go to the "User Management" page
2. Edit the target user
3. Select the role(s) to assign in the role field
4. Save the changes
