# Security Policy

## Reporting a Vulnerability

Please report security issues privately through GitHub's **Report a vulnerability** button on the [Security tab](https://github.com/liquidmonks/silo-plugin-notify/security/advisories/new) rather than opening a public issue.

## Security Design Notes

- Non-administrator profile owners configure notification destinations, so outbound hosts are constrained by capability (`ntfy` and `pushover` use administrator/fixed service hosts, `discord` canonicalizes snowflake ID and token onto `https://discord.com`, and `webhook` blocks private, loopback, link-local, and CGNAT IP literals and DNS resolutions at connect time unless explicitly permitted by the server administrator).
- Outbound HTTP clients never follow redirects (`http.ErrUseLastResponse`).
- Secrets (`access_token`, `webhook_url`, `app_token`, `signing_secret`, `bearer_token`) are marked `secret: true` in `manifest.json` and are never included in user-facing validation or delivery error messages.
