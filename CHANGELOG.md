# Changelog

All notable changes to `silo-plugin-notify` are documented in this file.

## [0.1.0] - 2026-12-13

### Added
- Initial `notification_channel.v1` plugin built on `github.com/Silo-Server/silo-plugin-sdk v0.40.0` (`plugin_id`: `liquidmonks.notify`, publisher: `Liquid Monks`).
- Four destination capabilities in one binary:
  - `ntfy` (RFC 2047-encoded `Title`/`Click`/`Attach`, `Priority`, `X-ID` idempotency, Bearer auth, administrator-configured `server_url`).
  - `discord` (rich embed notifications pinned strictly to `https://discord.com/api/webhooks/{id}/{token}`).
  - `pushover` (30-character user/group keys, optional device filter, priority `-2..1`, and optional shared administrator application token).
  - `webhook` (structured JSON envelope, `Idempotency-Key`, optional `X-Silo-Signature-256` HMAC-SHA256 signing, Bearer auth, and connect-time SSRF protection blocking loopback, private, link-local, and CGNAT addresses by default).
- Multi-platform CI and Sigstore-attested release workflows for `linux/amd64`, `linux/arm64`, `darwin/arm64`, `freebsd/amd64`, and `freebsd/arm64`.
