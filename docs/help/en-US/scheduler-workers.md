---
id: scheduler-workers
title: Scheduler and workers
summary: How to view background scheduled task status and handle failed work entries.
tags: [scheduler, worker, DLQ]
---

# Scheduler and workers

## Scheduled tasks

The scheduled tasks page shows the status of background tasks running in the system for administrator monitoring.

### Viewing scheduled tasks

1. Click "Scheduler Jobs" in the left navigation
2. The top of the page shows summary cards:
   - **Runner status**: Whether the scheduler is running
   - **Total jobs**: Number of registered scheduled tasks
   - **Running jobs**: Currently executing tasks
   - **Plugin jobs**: Tasks registered by plugins

### Task list

The task table shows details for each scheduled task:

| Column | Description |
|--------|-------------|
| Job ID | Unique task identifier |
| Owner | Task source (system/plugin) |
| Source | Built-in or plugin task |
| Kind | Cron or interval |
| Schedule | Specific execution schedule |
| Description | Task function description |
| Status | Running/Idle |

> **Note**: This is a read-only monitoring page. Creating or editing scheduled tasks is not supported here.

## Worker dead-letter queue

When background work execution fails, the failed task enters the dead-letter queue (DLQ). Administrators can view and retry here.

### Viewing the DLQ

1. Click "Worker DLQ" in the left navigation
2. The top shows summary cards:
   - **Pending**: Work items waiting to be processed
   - **Active queues**: Currently active queue count
   - **Handlers**: Registered work handler count
   - **DLQ**: Failed work entry count

### Runtime information

The page also shows runtime panels:

- **Queue backlog**: Pending count per queue
- **Registered handlers**: List of registered work handlers
- **Runtime config**: Work mode, concurrency, poll intervals
- **Retry policies**: Retry counts, delays, and backoff strategies per queue
- **Circuit breakers**: Circuit breaker status per queue (closed/half-open/open)

### Handling dead letters

In the DLQ table, each entry supports:

- **Retry**: Click the retry button to resubmit the failed task to the queue
- **Acknowledge**: Click the acknowledge button to mark the entry as handled and remove it from the queue
