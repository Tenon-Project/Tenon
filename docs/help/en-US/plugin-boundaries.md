---
id: plugin-boundaries
title: Plugin development boundaries
summary: Explains the SDK, API, Hook, event, registry, and sandbox boundaries, plus plugin development conventions and constraints.
tags: [plugin, SDK, Hook, sandbox, security, development]
---

# Plugin development boundaries

Plugin business code, tests, frontend pages, help documents, and security configuration must stay inside the plugin directory (built-in plugins live under `src/plugins/<group>/<plugin-id>/` or flat `src/plugins/<plugin-id>/`; external plugins live under `plugins/<plugin-id>/`). The host only provides domain-neutral SDK, Port, Hook, event, registry, scheduler, object storage, realtime, and audit capabilities.

## Background approvals, maintenance and power

`ctx.approval_execution` uses the host `approval_execution` system service declared by the plugin's `system_services`; Guard's `plugin.delegated.execute` owns the approval lifecycle. Delegations bind the plugin, operation, payload digest, final user and idempotency key. Plugins cannot replace the final user, and the host verifies step-up against real user facts.

`ctx.node_maintenance.background()` accepts the frozen `BackgroundMaintenanceRequest` and requires `system:node_maintenance:mode.background`. Worker-only leases are scoped to the plugin, node and idempotency key. Existing maintenance hooks drain workloads; a missing adapter or failed drain must not count as completion.

Host WoL and IPMI require the owning plugin's dedicated worker. IPMI also requires `network.access` and explicit host/port authorization through a named egress. Resolved addresses are validated and pinned, and the overall deadline covers connection, authentication and command execution. Credentials travel over stdin rather than argv or environment variables. Node `system.power` WoL can bind a sender interface IP and only permits UDP ports 7 and 9.

## Directory ownership

Models, services, workers, scheduled tasks, TDengine schemas, cache keys, configuration items, environment variables, node actions, frontend pages, menus, i18n, preview resources, and tests belonging to a plugin must reside in the plugin's own plugin directory: built-in plugins live under `src/plugins/` (grouped plugins at `src/plugins/<group>/<plugin-id>/`, flat plugins at `src/plugins/<plugin-id>/`), while external plugins live under `plugins/<plugin-id>/`. They must not be scattered into `apps/`, `util/`, `../../../src/tests`, `web_develop/src/`, or root configuration.

When node-side logic is needed, source code goes in the `node/` subdirectory of the plugin directory (built-in plugins: `src/plugins/<group>/<plugin-id>/node/` or flat `src/plugins/<plugin-id>/node/`; external plugins: `plugins/<plugin-id>/node/`) and `node_bundle.path` is declared in `plugin.yaml`.

## Integration methods

Plugins can only interact with the system through the following methods:

| Method | Description |
|--------|-------------|
| Plugin SDK | Typed API calling capability |
| plugin_api | Cross-plugin API calls |
| Hook | Declarative hooks invoked by the system at specific points |
| Event bus | Publish/subscribe domain events |
| Registry | Declare permissions, URLs, menus, documents, etc. |
| Scheduler | Register cron and interval tasks |
| Object storage | Read/write S3 storage via pre-signed URLs |
| Realtime | Push WebSocket via NodeCommandBus |
| Audit | Record audit entries via AuditPublisher |

## Prohibitions

- Must not import another plugin's internal modules
- Must not bypass the SDK to access host databases, Redis, filesystems, or processes
- Must not place domain names, cache keys, worker types, or node actions in public host code
- Must not directly access another plugin's database tables or ORM
- Must not create custom WebSockets, listen on ports, or declare custom physical channels
- Must not use custom JavaScript, active HTML, escaping resource paths, or symlinks in help documents

## Help document registration

Help documents are registered through `docs.directory` in `plugin.yaml`, pointing to a directory inside the plugin instance. The directory uses Markdown and `_sidebar.md` for navigation.

```yaml
docs:
  directory: docs/help
  group:
    id: my-plugin
    title:
      zh-CN: 我的插件
      en-US: My Plugin
    icon: mdi-help-circle
    order: 120
  required_permissions:
    - plugin.my-plugin.read
```

### Document constraints

- Images and attachments must use relative paths only; the system converts them to authorized resource URLs
- Path traversal, absolute resource paths, symlinks, and remote images are forbidden
- Custom JavaScript, active HTML, custom renderers, and plugin CSS are forbidden
- The legacy top-level `help` field is not part of documentation registration
- Help documents must be unregistered when the plugin is disabled or uninstalled

## Permission declarations

Plugins declare required permissions in `plugin.yaml` under `permissions`:

```yaml
permissions:
  - permission: plugin.hook
    purpose:
      zh-CN: 声明 Hook 用途
      en: Declare hook purpose
    effect:
      zh-CN: Hook 效果说明
      en: Hook effect description
```

### Available permissions

| Permission | Description |
|------------|-------------|
| `plugin.api` | Cross-plugin API calls |
| `plugin.hook` | Declare/trigger hooks |
| `database.read` | Read own database tables |
| `database.write` | Write own database tables |
| `cache.read` | Read cache |
| `cache.write` | Write cache |
| `setting.define` | Define configuration items |
| `setting.read` | Read configuration |
| `event.subscribe` | Subscribe to events |
| `event.publish` | Publish events |
| `api.route` | Register API routes |
| `permission.define` | Define permissions |
| `network.access` | Network egress access |
| `auth.two_factor` | 2FA verification |
| `frontend.component` | Register frontend components |

## Zero-trust principles

`ctx.plugins.list_hook_providers(name)` lists only enabled providers with a declared dependency and approval for that hook scope. `ctx.plugins.trigger_hook(plugin_id, name, ...)` checks authorization again when called.

Use `ctx.storage.write_private(path, text)` for owner-only local files. For managed processes, declare `file.write` and `host.process.managed`, then use `ensure_managed_dir(name)` and `write_private(path, text, managed_reader=True)`. The host confines paths and assigns files to the configured unprivileged process user.

1. Do not trust frontend parameters, event payloads, hook arguments, or other plugins' return values
2. Verify caller identity, end-user identity, project ownership, and resource permissions separately
3. All object queries must prevent IDOR and cross-project access
4. All write operations must verify permissions, state machines, idempotency keys, and concurrency versions
5. Agent calls must not inherit system administrator privileges or bypass user permissions
6. High-cost, destructive, and sensitive operations must go through approval gates

## Security testing

Plugin security testing must cover at least:

- Unauthorized plugin calling plugin_api
- Regular user forging administrator identity
- Agent accessing other users or projects beyond authorization
- Modifying URLs, resource IDs, event payloads, or hook arguments for privilege escalation
- Replaying approvals, events, and idempotent requests
- Plugin requests exceeding declared permissions
- Leakage of secrets, tokens, and sensitive environment variables
- Resource cleanup and state recovery after plugin disable, restart, or abnormal exit
