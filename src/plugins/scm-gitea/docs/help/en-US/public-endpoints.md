# Gitea public endpoints

The Panel owns the root path: `http://localhost/` opens the Panel directly; Gitea never owns the root.

For `base_path`, the default configuration uses `/gitea`, and `GITEA_PUBLIC_BASE_PATH` must match the plugin setting. The Gitea root entry is:

```text
http://localhost/gitea
```

The project entry is:

```text
http://localhost/gitea/<project_id>/gitea
```

You may choose another independent Base Path such as `/source-control`, but it must not equal or be a prefix of the Workspace Base Path (and vice versa); Nginx rejects overlapping paths because they cannot be routed unambiguously. `PANEL_DOMAIN` must differ from `GITEA_DOMAIN`. Expose only stable 80/443. Git Smart HTTP, LFS, and API bodies must go directly from Nginx to Gitea. The `subdomain` style remains available and requires DNS/TLS for the configured Gitea host.

For production, configure A/AAAA records and TLS for `panel.example.com` and, in subdomain style, `git.panel.example.com`. Workspace subdomain style additionally requires wildcard DNS/TLS for `*.workspaces.panel.example.com`. Expose only 80/443 and explicitly enabled administrator SSH; do not publish random Gitea, Gateway, or Workspace container ports.
