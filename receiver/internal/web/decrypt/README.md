# MRL1 Offline Decryptor (PWA)

A fully offline, zero-backend browser tool to decrypt `.enc` (`MRL1`) relay files using your backed-up `private.pem`.

## Security Guarantees

- **Zero network communication**: Enforced by CSP `connect-src 'none'`.
- **In-memory only**: `private.pem` and decrypted mail are never saved to `localStorage`, `sessionStorage`, `IndexedDB`, or cookies.
- **Sandboxed HTML preview**: Rendered inside `<iframe sandbox="">` with a strict inner CSP (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`) — scripts and external tracking pixels are blocked.

## How to Use

### Option 1: Install as Offline PWA (Recommended)
Service Workers require `https://` or `localhost`/`127.0.0.1`. Serve this folder locally once:

```bash
python3 -m http.server 8090 --bind 127.0.0.1 --directory receiver/internal/web/decrypt
```

Open `http://127.0.0.1:8090` in Chrome / Edge / Safari, click **"Install App"** (or Add to Home Screen). Once installed, you can stop the server and use it completely offline anytime.

### Option 2: Direct Local File
You can also double-click `receiver/internal/web/decrypt/index.html` directly in a browser without running any server (offline Web Crypto decryption works identically; only Service Worker installation requires `http://127.0.0.1` or `https://`).
