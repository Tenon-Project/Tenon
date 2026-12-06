---
id: system-settings
title: System settings
summary: How to modify system configuration, configure message channels, and check the runtime environment.
tags: [settings, configuration, environment]
---

# System settings

The system settings page lets you modify global configuration. You need the "Modify settings" permission and must have bound two-factor authentication.

## Modifying settings

1. Click "System Settings" in the left navigation
2. The left panel shows configuration categories; click a category to switch
3. The right panel shows all settings in that category
4. Modify the settings you want to change
5. Click "Save Settings"

### Configuration categories

| Category | Content |
|----------|---------|
| Base | Server name, site title, and other basic settings |
| Security | Sign-in policy, session policy, WebSocket policy |
| Node | Node connection and heartbeat settings |
| Node Usage | Monitoring data collection and storage settings |
| Node Default Alarm | Default alarm rules |
| Message | Notification channels and rules |
| Web Status | Monitoring detection parameters |
| Terminal Audit | Terminal operation audit settings |
| Screen | Data screen display settings |
| Plugin | Plugin runtime settings |
| Container Registry | Container image registry settings |
| Two Factor | 2FA policy settings |
| Captcha | Captcha service settings |
| OAuth2 | Third-party sign-in settings |

### Setting field types

- **Switch**: Toggle to enable or disable
- **Text field**: Enter text content
- **Dropdown**: Select one value from options
- **Number input**: Enter a numeric value
- **Slider**: Drag to adjust a value

### Unsaved changes warning

- After modifying a setting, an "Unsaved" badge appears next to the category title
- When switching to another category, the system asks if you want to discard unsaved changes
- Leaving the page also triggers a warning

## Environment check

1. Click "Environment Check" in the left navigation
2. The page shows the connection status of each dependency service
3. Checked items include: database, Redis, S3 storage, TDengine, Python dependencies
4. Green indicates normal; red indicates a problem
