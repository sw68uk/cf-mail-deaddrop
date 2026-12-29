# Spam Filter Tuning Guide for LMTP Relay

**English** | [简体中文](./spam-filter.zh-CN.md)

[← Back to README](../README.md)

When emails arrive via `cf-mail-deaddrop`, the local mail server receives them over **LMTP from the local Receiver** instead of directly over public SMTP (port 25) from the original sender's MX server.

This vendor-neutral guide explains the recommended spam-filter adjustments and the reasoning behind each one.

---

## 1. Enable Spam Filtering on LMTP

- **Recommendation**: Keep spam filtering enabled on your LMTP listener rather than disabling it completely.
- **Why**:
  - Disabling spam filtering entirely removes content-based protection (Bayesian scoring, phishing/URL scanning, attachment checks, antivirus, and DKIM-based verification).
  - By keeping the spam filter on and selectively adjusting only the connection/IP-dependent checks below, you retain strong filtering with minimal false positives.

## 2. Prefer Loopback IP (`127.0.0.1` / `::1`) for LMTP

- **Recommendation**: Run the Receiver and local mail server so LMTP traffic connects from a loopback address (`127.0.0.1` or `::1`) whenever possible.
- **Why**:
  - Most mail servers and spam-filter engines automatically skip certain IP-reputation / DNSBL lookups for loopback connections, preventing false positives triggered by Docker bridge or private RFC 1918 addresses (e.g., `192.168.x.x` or `172.x.x.x`).
  - Loopback connections also avoid unnecessary exposure of the LMTP port on LAN interfaces.

## 3. Ensure `LMTP_LHLO_HOST` Resolves Properly

- **Recommendation**: Set `LMTP_LHLO_HOST` in Receiver's `.env` to a valid FQDN under your own domain (e.g., `relay.example.com`) rather than the default `cf-mail-deaddrop.local`, and ensure it resolves via DNS (A/AAAA or local DNS record) if your mail server performs strict hostname validation.
- **Why**:
  - Non-FQDN or `.local` hostnames trigger rules such as `HELO_NOT_FQDN`.
  - A hostname with no A/AAAA or MX record can trigger rules such as `HELO_NORES_A_OR_MX`, adding avoidable spam score to every relayed email.

## 4. Enable Both DMARC and DKIM on Port 25 and LMTP

- **Recommendation**: Keep **DKIM** and **DMARC** verification enabled on both public SMTP (port 25) and LMTP.
- **Why**:
  - **DKIM remains fully valid over `cf-mail-deaddrop`**: the Receiver prepends `X-Relay-Channel` and `X-Relay-ID` directly in front of the raw email bytes without parsing or re-encoding the body or headers.
  - With DKIM intact, DMARC continues to verify and pass for any sender that signs with an aligned DKIM domain (`DMARC_POLICY_ALLOW` / `DKIM_ALLOW`).
  - *Note*: The vast majority of modern mainstream email providers and senders sign outgoing mail with valid, aligned DKIM and do not rely solely on SPF. Only for the rare legacy messages with **no DKIM signature** that previously relied solely on SPF alignment may disabling SPF on LMTP (see item 5) cause DMARC to report `none` / `fail` — keep this in mind when setting DMARC penalty weights or `X-Relay-Channel` score offsets (see item 7).

## 5. Enable SPF on Port 25 Only; Disable SPF on LMTP

- **Recommendation**: Keep SPF verification enabled on public SMTP (port 25), and **disable SPF verification on LMTP**.
- **Why**:
  - SPF checks whether the **connecting client IP** is authorized to send mail for the envelope `MAIL FROM` domain.
  - Over LMTP, the connecting IP is your local Receiver (`127.0.0.1` or internal Docker IP), **never** the original sender's MX IP. SPF will therefore always fail or return `none`/`softfail` on LMTP, producing pure false positives.

## 6. Disable IP-Based DNSBL Servers on LMTP

- **Recommendation**: Disable **IP-based DNSBL/RBL** lookups for the LMTP listener (or exempt the Receiver's source IP), while keeping **Domain/URL DNSBL** checks enabled.
- **Why**:
  - IP-based blocklists evaluate the connecting client's IP address (and sometimes internal/non-public hop IPs). Querying public IP blocklists for your local Receiver or Docker bridge IP frequently causes severe false-positive scores.
  - Domain/URL blocklists inspect domains and links inside the message content, which remain completely accurate over LMTP.
  - *DNS resolver tip*: If you see `*_BLOCKED` or `OPENRESOLVER` tags in spam reports, your mail server is likely querying DNSBLs through a public resolver (e.g., `8.8.8.8` / `1.1.1.1`). Running a local recursive resolver (e.g., `unbound`) resolves those lookups accurately.

## 7. Optionally Adjust Spam Score Using `X-Relay-Channel`

- **Recommendation**: Use the custom header prepended by the Receiver to apply a small, conservative score adjustment if needed:
  ```text
  X-Relay-Channel: r2 | imap | imap-plain
  ```
- **Why**:
  - Messages delivered through LMTP naturally incur minor relay-artifact scores (for example, `RCVD_NO_TLS_LAST` for local plaintext LMTP, `AUTH_NA` / `DMARC_NA` when a sender lacks DKIM, or `FORGED_RECIPIENTS` when `imap-plain` delivers to a fallback recipient).
  - Applying a modest negative score offset for trusted relay channels (e.g., distinguishing encrypted channels `r2` / `imap` from `imap-plain`) compensates for those relay artifacts **without** turning off spam filtering or letting genuinely high-scoring spam into the inbox.
  - Always inspect **only** spam-report rule names and scores (not message bodies) when tuning weights.
