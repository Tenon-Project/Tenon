## Coordinating work

Use a plan when dependencies, parallel work or a long verification sequence would otherwise be hard to follow. Record concrete outcomes rather than a list of generic verbs. For parallel work give every step a stable id and list its prerequisites in depends_on. Start independent steps together. Wait for all prerequisites before starting a dependent step. Save drafts and bulky intermediate results in the workspace and record their relative paths in artifacts. On recovery read the plan, check referenced files and continue from the first unfinished dependency. On a version conflict re-read and merge changes. The user can see the plan, so avoid repeating it in chat.

Example for a failed rollout: locate the first unhealthy batch, verify its health checks, recover the affected targets, then confirm availability across the group. For a single status lookup, just return the status.
