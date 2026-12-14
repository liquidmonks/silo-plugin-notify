# `silo-plugin-notify` — Multi-Channel Notification Plugin for Silo

A standalone [`notification_channel.v1`](https://github.com/Silo-Server/silo-plugin-sdk/blob/main/docs/notification-channel.md) plugin for [Silo Server](https://github.com/Silo-Server/silo-server), built and maintained by **[Liquid Monks](https://liquidmonks.com)**.

Adds four personal notification destination types in one binary while delegating per-profile preferences, rate limits, durable queuing, retry backoff, and encrypted secret storage to Silo:

| Capability ID | Destination Type | Outbound Host Policy |
| :--- | :--- | :--- |
| `ntfy` | **ntfy** topic push (`Title`, `Click`, `Attach`, `Priority`, `X-ID` idempotency, optional `Bearer` token) | Posted to the server administrator's configured `server_url` (defaults to `https://ntfy.sh`) |
| `discord` | **Discord Webhook** rich embed (`title`, `description`, `url`, `timestamp`, `https://` `thumbnail`) | Canonicalized and pinned strictly to `https://discord.com/api/webhooks/{id}/{token}` |
| `pushover` | **Pushover** user/group push (`user_key`, optional per-destination or shared admin `app_token`, `device`, `priority` `-2..1`) | Fixed to `https://api.pushover.net/1/messages.json` |
| `webhook` | **Signed JSON Webhook** (`Idempotency-Key`, optional `X-Silo-Signature-256` HMAC-SHA256, optional `Bearer` token) | HTTPS-only and blocks loopback, RFC1918, link-local, and CGNAT IP literals + DNS resolutions unless enabled by the server administrator |

## Security & Delivery Outcomes

- **No arbitrary SSRF from non-admin forms**: Because non-admin profile owners configure destinations under **Settings > Notifications**, `ntfy` and `pushover` take their service hosts from fixed defaults or administrator global settings, `discord` extracts only validated snowflake IDs and webhook tokens against `discord.com`, and `webhook` enforces connect-time IP checks (`DialContext`) plus optional administrator hostname allowlists.
- **No redirect following**: Outbound HTTP clients return `http.ErrUseLastResponse` so a proxy login redirect (`302` → `200 OK`) is retried (`RETRY`) rather than misreported as `DELIVERED`.
- **Outcome mapping**: Only verified service rejections (ntfy JSON `401xx`/`403xx`, Discord error codes `10015`/`50027`, Pushover `status: 0` invalid user/token/device, or HTTP `410 Gone` on webhooks) return `DESTINATION_INVALID`. Proxy `401`/`403`, `429` (passing `Retry-After` / `retry_after` through), timeouts, and `5xx` return `RETRY`.

## Build & Verify

Requires Go `1.26+` (pinned against `github.com/Silo-Server/silo-plugin-sdk v0.40.0`):

```sh
make test
make vet
make build
./silo-plugin-notify manifest
```

Cross-compile release binaries (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `freebsd/amd64`, `freebsd/arm64`) with SHA-256 checksums:

```sh
make dist
```

## Install in Silo

1. Build or download `plugin-<os>-<arch>` matching your Silo Server host (`plugin-linux-amd64` or `plugin-linux-arm64` for Linux containers and Synology DSM).
2. In Silo, open **Admin > Plugins**, upload the binary via **Manual Install**, and configure any optional administrator defaults (custom ntfy server URL, shared Pushover application API token, or webhook hostname policy).
3. Each user can then add **ntfy**, **Discord Webhook**, **Pushover**, or **Signed JSON Webhook** destinations under **Settings > Notifications** and send a test notification.

## Trademark & Attribution

- Plugin publisher: **Liquid Monks** (<https://liquidmonks.com>), licensed under [MIT](./LICENSE).
- *Silo* and *Silo Server* are trademarks of Silo Media L.L.C. This repository is an independent community plugin compatible with Silo Server and is not operated or endorsed by Silo Media L.L.C.
