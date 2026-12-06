---
id: plugin-usage
title: Plugin usage guide
summary: Learn about the various plugins available in the system and how to use their features.
tags: [plugins, features, usage]
---

# Plugin usage guide

Plugins extend the system with additional features. After installing and enabling a plugin, its new features appear in the corresponding pages.

## Authentication and security plugins

These plugins take effect automatically during sign-in — no manual action needed:

| Plugin | Feature |
|--------|---------|
| TOTP 2FA | Requires a dynamic verification code at sign-in |
| Traditional Captcha | Displays an image captcha at sign-in |
| hCaptcha | Uses hCaptcha for human verification |
| reCAPTCHA | Uses Google human verification |
| Tencent Captcha | Uses Tencent Tianyu captcha |
| Cloudflare Turnstile | Uses Cloudflare human verification |
| GitHub sign-in | Shows a GitHub sign-in button on the login page |
| Google sign-in | Shows a Google sign-in button on the login page |
| Microsoft sign-in | Shows a Microsoft sign-in button on the login page |
| Email verification | Receives verification codes via email |

## Message channel plugins

Once enabled, system alerts and notifications are sent through the corresponding channel:

| Plugin | How you receive notifications |
|--------|-------------------------------|
| SMTP Email | Email notifications |
| Feishu | Feishu group bot messages |
| WeCom | WeCom group bot messages |
| Aliyun SMS | SMS notifications on your phone |

### Configuring message channels

1. Go to the "Plugin Management" page
2. Find the desired message channel plugin
3. Click the "Configure" button
4. Fill in the channel parameters (e.g., SMTP server address, webhook URL)
5. Save the configuration

## AI Agent plugins

AI Agent provides intelligent assistant features to help you query information and perform operations:

| Plugin | Feature |
|--------|---------|
| Agent Core | AI conversation and task execution platform |
| OpenAI LLM | Connects to OpenAI large language models |
| Anthropic LLM | Connects to Anthropic large language models |
| Milvus Memory | AI long-term memory storage |
| Install Repair Agent | Automatically diagnoses and repairs node installation failures |

> **Note**: The Agent can only use the permissions your current account already has — it does not gain extra privileges.

## Training platform plugins

Provides AI model training management features:

| Plugin | Feature |
|--------|---------|
| Training Core | Manage training projects, experiments, and jobs |
| Docker Runner | Run training jobs in Docker containers |
| Venv Runner | Run training jobs in virtual environments |
| Training Scheduler | Training job queuing and scheduling |
| Training Optimizer | Automatic hyperparameter search |

## Operations tool plugins

| Plugin | Feature |
|--------|---------|
| Duty Records | Duty check-in and duty calendar |
| Device Patrol | Device inspection records and image uploads |

## Plugin pages

Some plugins add new page entries to the navigation menu when enabled. Click the entry to use the plugin's features.

## Plugin help documentation

Some plugins provide their own help documentation. After enabling, you can see the plugin's documentation group in the "System Documentation" page navigation.
