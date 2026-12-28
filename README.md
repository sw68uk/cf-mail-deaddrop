# cf-mail-deaddrop

**English** | [简体中文](./README.zh-CN.md)

A zero-knowledge, end-to-end encrypted email relay for Cloudflare Email Routing that delivers external mail safely and reliably to a local LMTP mail server.

## Architecture Overview

Two coordinated channels share the same **RSA-4096 + AES-256-GCM (`MRL1`)** envelope format, local private key, and SQLite deduplication pipeline:

1. **Primary Channel (R2 Encrypted Staging + Doorbell / Periodic Polling)**: The Cloudflare Email Worker encrypts raw emails into `.enc` objects in R2 and sends an empty-body `POST` webhook ("doorbell") to wake the local Receiver immediately. In addition to doorbell wakeups, the Receiver **pulls immediately on startup** and **polls R2 periodically** on a configurable interval (`R2_POLL_INTERVAL`, default `5m`). The doorbell automatically routes via **Cloudflare Workers VPC** when `DOORBELL_VPC` is bound, or over public `fetch` otherwise.
2. **Fallback Channel (Cron Escalation + Generic IMAP Relay)**: When an encrypted object remains in R2 longer than the configured delay, the Worker Cron job forwards the `.enc` payload as an attachment to a fallback IMAP mailbox. The Receiver scans that mailbox on a configurable interval (`poll_interval_seconds`, default `300s`) with optional **RFC 2177 `IDLE` real-time push**, feeding messages into the same deduplication and LMTP delivery pipeline.

---

## Quick Start

### 1. Start the Local Receiver (Docker Compose)

1. Copy the environment template and configure R2 and LMTP settings:
   ```bash
   cp .env.example .env
   ```
   > `ADMIN_USER`, `ADMIN_PASSWORD`, and `X-Wake-Secret` are **not** stored in `.env`. On first startup, the Receiver automatically generates high-entropy random credentials, prints them **once** to stdout, and persists only strong hashes in `/data/auth.json` (mode `0600`).

2. Create the data directory and start the container:
   ```bash
   mkdir -p data
   docker compose up -d
   docker compose logs -f receiver
   ```
   > By default, `compose.yaml` pulls `ghcr.io/sw68uk/cf-mail-deaddrop:latest` (published on `v*` release tags). For the latest `main` branch build, use `:main`, or uncomment the `build:` block in `compose.yaml` to build locally.
   Save these values from the first-run log banner:
   - `ADMIN_USER`
   - `ADMIN_PASSWORD`
   - `X-Wake-Secret`

3. **Port Isolation**:
   - `8787` (Doorbell port): The **only** port meant to be exposed to Cloudflare Tunnel / Workers VPC. Accepts empty-body `POST` requests only.
   - `127.0.0.1:8080` (Admin Web UI & API): **Strictly localhost / LAN only.** Never expose this port publicly.

4. Open `http://127.0.0.1:8080`, sign in, and copy the **Worker Public Key (`public.pem`)**.

---

### 2. Deploy the Cloudflare Worker

1. Create an R2 bucket (e.g., `mail-deaddrop`) and issue a bucket-scoped S3 API token for the Receiver's `.env`.
2. Copy and customize the Wrangler config template:
   ```bash
   cp wrangler.toml.example wrangler.toml
   ```
   - Set `bucket_name`, `RELAY_FROM`, `FALLBACK_EMAIL`, and `DOORBELL_URL`.
   - **Optional Cloudflare Workers VPC**: Uncomment `[[vpc_services]]` (binding name `DOORBELL_VPC`) and point `DOORBELL_URL` to your private service URL (e.g., `http://receiver.internal:8787/hook/wake`). When omitted, requests automatically use public `fetch`.
3. Configure secrets:
   ```bash
   wrangler secret put RSA_PUBLIC_KEY_PEM      # Paste public.pem from the Admin UI
   wrangler secret put WORKER_API_TOKEN        # Random high-entropy token
   wrangler secret put WAKE_SECRET             # Paste X-Wake-Secret from first-run logs
   # Only needed for public mode behind Cloudflare Access:
   wrangler secret put CF_ACCESS_CLIENT_ID
   wrangler secret put CF_ACCESS_CLIENT_SECRET
   ```
4. Deploy and bind Cloudflare Email Routing (Catch-All or specific addresses) to this Worker:
   ```bash
   cd worker && npm install && npx wrangler deploy
   ```

---

## Configuration & Operations

### Polling Intervals
- **R2 Primary Channel**: Set `R2_POLL_INTERVAL` in `.env` (Go duration format, e.g., `5m`, `15m`, `1h`; default `15m`). The Receiver always pulls once on startup and polls on this interval as a fallback even if doorbell delivery fails.
- **Fallback IMAP Channel**: Configure **Poll Interval (seconds)** live in the Admin Web UI (applied immediately without restarting). You can also seed it via `IMAP_POLL_INTERVAL_SECONDS` in `.env` before first run (default `300`).

### Worker Debug Panel
- Set `ENABLE_WEB_UI = "true"` in `wrangler.toml` and redeploy to enable the browser dashboard at `/`. It uses standard HTTP Basic Auth (any username; password is `WORKER_API_TOKEN`).
- Recommended for production: set `ENABLE_WEB_UI = "false"`. All non-`/api/*` paths return `404`, while `/api/*` remains available for server-side aggregation in the Receiver Admin UI (`Authorization: Bearer <WORKER_API_TOKEN>` only).

### Fallback IMAP & `IDLE` Real-Time Push
All fallback IMAP settings can be updated live in the Receiver Admin UI (no restart required):
- Passwords are encrypted at rest in `/data/config.json` using AES-256-GCM with a key derived from `private.pem` and are never returned to the browser.
- **`IDLE` Push (RFC 2177)**: When enabled, maintains a long-lived connection on the primary folder (first entry in `folders`, default `INBOX`) to wake fetching immediately upon new mail. Automatically degrades to polling (`IDLE: unsupported`) if the server does not advertise `IDLE`. The polling timer always remains active to cover secondary folders (e.g., `Junk`).
- **Plain Email Switch**: Disabled by default (only messages containing `.enc` attachments are processed). When enabled, non-encrypted emails are forwarded with `X-Relay-Channel: imap-plain`.
- **IMAP Provider Compatibility (RFC 2971 `ID` Limitation)**: Due to an upstream bug in `go-imap/v2@v2.0.0-beta.10` (`imapclient/id.go` calls `ExpectNIL()` on non-NIL `* ID (...)` responses), the Receiver intentionally skips sending the `ID` command. Standard providers that do **not** require `ID` (e.g., Gmail, iCloud Mail, Fastmail, QQ Mail, Zoho Mail, Dovecot, Stalwart, Mailcow) work normally; providers that enforce RFC 2971 `ID` before `SELECT` — notably the **NetEase Mail family (`163.com`, `126.com`, `yeah.net`, `vip.163.com`, `vip.126.com`, `qiye.163.com`)** — may fail with `Unsafe Login` until an upstream fix is released.

### Telegram Bot Alerts & Cloudflare Quota Monitoring
- **Telegram Alerts**: Enable and configure in the Admin Web UI (Bot Token is encrypted at rest and redacted on `GET`). Triggers immediate alerts on decryption failures / `failed/` objects and alerts after consecutive channel outages (`channel_down_minutes`), with per-event cooldown throttling and zero email content leakage.
- **Cloudflare Quota Monitoring**: Optionally set `CF_ACCOUNT_ID` and read-only `CF_ANALYTICS_TOKEN` (`Account Analytics: Read`) in `.env` to monitor daily Workers requests and monthly R2 storage / Class A / Class B usage in the Admin UI, with early Telegram alerts when reaching `CF_QUOTA_WARN_PERCENT` (default `80%`).

### LMTP Spam-Filter Recommendations & Tuning
- **Rate limiting & `LHLO` hostname**:
  - `LMTP_MIN_INTERVAL_MS` (default `100`ms; `0` disables): Smooths out backlog bursts so the local LMTP server does not hit connection rate limits.
  - `LMTP_LHLO_HOST` (default `cf-mail-deaddrop.local`): Set to a real FQDN under your domain (e.g., `relay.example.com`) to avoid `HELO_NOT_FQDN` spam scores.
- **Spam filtering on LMTP**: Because the connecting IP is the local Receiver (`127.0.0.1` or Docker bridge) rather than the original sender's MX IP, disabling **only SPF** is usually not enough:
  - **Prefer loopback (`127.0.0.1` / `::1`) when possible**: Servers like Stalwart automatically skip IP-based DNSBL lookups for loopback addresses while keeping content, URL/domain DNSBL, and upstream `Received` checks.
  - **Stalwart `Settings › Spam Filter › DNSBL › Servers` (if not using loopback)**: When connecting from a Docker bridge / RFC 1918 IP (e.g. `192.168.x.x`) or using public DNS resolvers, disable or scope the IP-based blocklists that commonly false-positive on relayed mail — specifically the 4 servers observed in local testing: **Barracuda** (`RBL_BARRACUDA`), **BlocklistDE** (`RBL_BLOCKLISTDE` / `RECEIVED_BLOCKLISTDE`), **SpamCop** (`RBL_SPAMCOP`), and **SEM** (`RBL_SEM`). Keep **Domain/URL** DNSBLs (e.g., SURBL) enabled.
  - **Disable connection/IP-based checks on the LMTP listener** (or exempt the Receiver's internal IP): SPF, IP-based DNSBL/RBL, rDNS/PTR/FCrDNS, EHLO/LHLO hostname checks (unless `LMTP_LHLO_HOST` is a real FQDN), and greylisting.
  - **Keep content and cryptographic checks**: DKIM verification remains valid because `X-Relay-Channel` and `X-Relay-ID` are prepended without modifying or re-encoding the original message bytes. Keep Bayes/URL/phishing/attachment/virus filters enabled.
  - **DMARC note**: DMARC still passes when aligned DKIM is present, though messages without DKIM that relied on SPF alignment may score as failing.
  - **Minimal exemption tip**: Inspect only the spam-filter **rule names and scores** on a misclassified message to exempt strictly the rules triggered by internal-IP relay delivery.

### Offline Emergency Decryption Tools
If your local NAS/server is temporarily unreachable, you can decrypt `.enc` files downloaded from R2 or your fallback IMAP mailbox using your backed-up `private.pem`:

1. **Browser Offline PWA (`/decrypt/`)**:
   - Built directly into the Receiver Admin UI at `http://127.0.0.1:8080/decrypt/` (also standalone in `receiver/internal/web/decrypt/`).
   - Pure Web Crypto decryption with strict CSP (`connect-src 'none'`), zero backend communication, in-memory keys only, and sandboxed `<iframe sandbox="">` HTML rendering with attachment/EML downloads.
   - **Standalone subpath install**: Opening `/decrypt/` on `127.0.0.1` or `https://` allows installing **just `/decrypt/`** as an offline PWA (`scope: "./"`), which works offline even when the Receiver server is stopped.
   - Can also be served standalone without Receiver:
     ```bash
     python3 -m http.server 8090 --bind 127.0.0.1 --directory receiver/internal/web/decrypt
     ```
2. **Standalone Go CLI (`deaddrop-decrypt`)**:
   - Build a static standalone binary from `receiver/`:
     ```bash
     cd receiver
     CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o deaddrop-decrypt ./cmd/deaddrop-decrypt
     ```
   - Decrypt an `.enc` file to `.eml` (metadata is printed to `stderr`; omitting `-out` writes raw `.eml` bytes to `stdout`):
     ```bash
     ./deaddrop-decrypt -key private.pem -in message.enc -out message.eml
     ```

### Credential Rotation
- Update the admin username/password anytime in the Admin UI (requires current password).
- **Regenerate `X-Wake-Secret`**: The new secret is returned **strictly once** with `Cache-Control: no-store`. Copy it immediately and update the Worker secret `WAKE_SECRET`. The old secret returns `403` immediately.

---

## Troubleshooting

- **Doorbell returns `413`**: The doorbell port rejects any non-empty request body. Ensure only an empty `POST` is sent.
- **Doorbell returns `403`**: Verify Worker secret `WAKE_SECRET` matches the Receiver's active `X-Wake-Secret`.
- **R2 connection errors**: Double-check `R2_ENDPOINT` (`https://<ACCOUNT_ID>.r2.cloudflarestorage.com`), bucket-scoped API token permissions, and optional `HTTPS_PROXY`.
- **LMTP delivery failures**: Run **Local Connectivity Diagnostics** in the Admin UI. Transient errors (`4xx`) stay in R2 `pending/` for retry; permanent errors (`5xx` or corrupted ciphertext) move to `failed/`.

---

## AI Usage Disclosure

This project was designed, implemented, and documented in collaboration with an AI coding assistant, under human architectural direction, incremental step-by-step review, and explicit approval at each stage.

## License

Licensed under the [MIT License](./LICENSE).
