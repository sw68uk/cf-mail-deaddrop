# cf-mail-deaddrop

[English](./README.md) | **简体中文**

零知识、端到端加密的 Cloudflare Email Routing 邮件中继系统，将外部邮件安全、可靠地投递至本地 LMTP 邮件服务器。

## 架构简介

系统由两条协同通道组成，共享同一套 **RSA-4096 + AES-256-GCM（`MRL1`）** 加密格式、本地私钥和 SQLite 去重管线：

1. **主通道（R2 加密暂存 + 门铃推送 / 定期轮询兜底）**：Cloudflare Worker 将加密后的 `.enc` 写入 R2，并通过空载荷 `POST` Webhook（门铃）秒级唤醒本地 Receiver。除了门铃唤醒外，Receiver 还会在**启动时立即拉取**，并按可配置间隔（`R2_POLL_INTERVAL`，默认 `5m`）**主动定期轮询 R2** 兜底。门铃根据是否绑定 `DOORBELL_VPC` 自动选择 **Cloudflare Workers VPC** 或公网 `fetch`。
2. **备用通道（Cron 超时升级 + 通用 IMAP 中转）**：当邮件滞留 R2 超过阈值时，Worker Cron 自动将已加密的 `.enc` 作为附件转发至备用 IMAP 邮箱；Receiver 按可配置间隔（管理后台「轮询间隔（秒）」或初始环境变量 `IMAP_POLL_INTERVAL_SECONDS`，默认 `300s`）定时扫描，并支持可选 **RFC 2177 `IDLE` 实时推送**，取回后注入同一投递管线。

---

## 快速部署

### 1. 启动本地 Receiver（Docker Compose）

1. 复制环境变量模板并填写 R2 与 LMTP 参数：
   ```bash
   cp .env.example .env
   ```
   > `ADMIN_USER`、`ADMIN_PASSWORD` 和 `X-Wake-Secret` **不需要**写入 `.env`。首次启动时会自动生成高熵随机值，在日志中打印**一次**，并仅将强哈希持久化至 `/data/auth.json`（权限 `0600`）。

2. 创建持久化目录并启动容器：
   ```bash
   mkdir -p data
   docker compose up -d
   docker compose logs -f receiver
   ```
   > `compose.yaml` 默认拉取 `ghcr.io/sw68uk/cf-mail-deaddrop:latest`（仅在发布 `v*` Tag 时更新）；如需使用 `main` 分支最新构建可改为 `:main`，也可取消注释 `compose.yaml` 中的 `build:` 改为本地构建。
   在首次启动日志中保存：
   - `ADMIN_USER`
   - `ADMIN_PASSWORD`
   - `X-Wake-Secret`

3. **端口隔离说明**：
   - `8787`（门铃端口）：唯一可对外暴露给 Cloudflare Tunnel / Workers VPC 触发的端口，仅接收空载荷 `POST`。
   - `127.0.0.1:8080`（管理后台）：**严格仅限本机/内网访问**，切勿对外暴露。

4. 访问 `http://127.0.0.1:8080` 登录管理后台，复制 **Worker 公钥（`public.pem`）**。

---

### 2. 部署 Cloudflare Worker

1. 创建 R2 Bucket（例如 `mail-deaddrop`），并为其签发仅限该 Bucket 读写的 Scoped S3 API Token（填入 Receiver 的 `.env`）。
2. 复制并编辑配置模板：
   ```bash
   cp wrangler.toml.example wrangler.toml
   ```
   - 填写 `bucket_name`、`RELAY_FROM`、`FALLBACK_EMAIL`、`DOORBELL_URL`。
   - **可选 Workers VPC 直连**：取消注释 `[[vpc_services]]`（绑定名 `DOORBELL_VPC`）并将 `DOORBELL_URL` 改为内网地址（如 `http://receiver.internal:8787/hook/wake`）。未绑定时自动走公网 `fetch`。
3. 写入 Secrets：
   ```bash
   wrangler secret put RSA_PUBLIC_KEY_PEM      # 粘贴管理后台复制的 public.pem
   wrangler secret put WORKER_API_TOKEN        # 随机高熵 Token（用于统计 API / 调试面板）
   wrangler secret put WAKE_SECRET             # 粘贴首次启动日志中的 X-Wake-Secret
   # 仅公网模式且启用了 Cloudflare Access 时需要：
   wrangler secret put CF_ACCESS_CLIENT_ID
   wrangler secret put CF_ACCESS_CLIENT_SECRET
   ```
4. 部署并绑定 Cloudflare Email Routing Catch-All（或指定地址）到此 Worker：
   ```bash
   cd worker && npm install && npx wrangler deploy
   ```

---

## 日常使用与配置说明

### 轮询间隔配置
- **R2 主通道**：在 `.env` 中通过 `R2_POLL_INTERVAL` 配置（Go duration 格式，例如 `5m`、`15m`、`1h`，默认 `15m`）。无论门铃是否可用，Receiver 都会在启动时立刻拉取一次并按该间隔主动兜底轮询。
- **备用 IMAP 通道**：在管理后台「备用 IMAP 通道配置」面板中修改 **「轮询间隔（秒）」** 并保存（实时生效，无需重启容器）；首次运行前也可通过 `.env` 的 `IMAP_POLL_INTERVAL_SECONDS` 指定初始值（默认 `300`）。

### Worker 调试面板
- 将 `wrangler.toml` 中 `ENABLE_WEB_UI` 设为 `"true"` 并重新部署后，访问 Worker 根路径 `/` 会弹出浏览器原生 Basic Auth 登录框（用户名任意，密码填 `WORKER_API_TOKEN`）。
- 生产环境建议设为 `"false"`：此时 `/` 及所有非 `/api/*` 路径直接返回 `404`，而 `/api/*` 保持可用供 Receiver 管理后台聚合展示（仅接受 `Authorization: Bearer <WORKER_API_TOKEN>`）。

### 备用 IMAP 与 `IDLE` 实时推送
在 Receiver 管理后台的 **「备用 IMAP 通道配置」** 面板可直接修改并实时生效（无需重启容器）：
- 密码采用由 `private.pem` 派生的密钥经 AES-256-GCM 加密保存在 `/data/config.json`，页面不会回显明文。
- **`IDLE` 实时推送（RFC 2177）**：开启后会在主文件夹（`folders` 首项，默认 `INBOX`）维持长连接，收到新邮件即刻触发拉取；若服务器不支持 `IDLE`，会自动降级为轮询并在页面显示 `IDLE: unsupported`。轮询定时器始终保留作为其余文件夹（如 `Junk`）的兜底。
- **明文邮件开关**：默认关闭，仅处理含 `.enc` 附件的邮件；开启后非加密邮件会标记为 `imap-plain` 直接注入 LMTP。
- **IMAP 邮箱供应商兼容性说明（RFC 2971 `ID` 限制）**：受上游依赖 `go-imap/v2@v2.0.0-beta.10` 的已知 Bug 影响（`imapclient/id.go` 对非 `NIL` 的 `* ID (...)` 响应误调 `ExpectNIL()` 导致断连），Receiver 当前主动跳过发送 `ID` 命令。**无需 `ID` 的主流邮箱与自建服务可正常使用**（如 Gmail、iCloud、Fastmail、QQ 邮箱、Zoho、Dovecot、Stalwart、Mailcow）；但部分强制要求先发 `ID` 的供应商——主要是**网易系邮箱（`163.com`、`126.com`、`yeah.net`、`vip.163.com`、`vip.126.com`、网易企业邮 `qiye.163.com`）**——在 `SELECT` 时可能报错 `Unsafe Login`，暂不支持，待上游修复后恢复。

### Telegram Bot 严重错误告警与 Cloudflare 额度监控
- **Telegram 告警**：在管理后台启用并配置（Bot Token 经 AES-256-GCM 加密落盘，GET 接口脱敏）。支持解密失败 / 迁入 `failed/` 即时告警与通道失联超阈值（`channel_down_minutes`）告警，内置冷却节流，绝不泄露邮件正文。
- **Cloudflare 额度监控**：在 `.env` 中配置 `CF_ACCOUNT_ID` 与只读 `CF_ANALYTICS_TOKEN`（`Account Analytics: Read`），即可在管理后台展示 Workers 今日请求与 R2 存储 / Class A / Class B 月度用量进度条，达到 `CF_QUOTA_WARN_PERCENT`（默认 `80%`）时通过 Telegram 提前告警。

### LMTP 调优与垃圾邮件过滤最小化豁免建议
- **自我限流与 `LHLO` 主机名**：
  - `LMTP_MIN_INTERVAL_MS`（默认 `100`ms，设为 `0` 关闭）：在积压邮件集中投递时平滑建连速率，避免触发本地邮件服务器限流。
  - `LMTP_LHLO_HOST`（默认 `cf-mail-deaddrop.local`）：建议设为自己域名下的合法 FQDN（例如 `relay.example.com`），避免触发 `HELO_NOT_FQDN` 加分。
- **LMTP 垃圾邮件过滤**：经由 Receiver 通过 LMTP 投递时，连接本地邮件服务器的是 Receiver 的内网 IP（`127.0.0.1` 或 Docker 网桥地址），而非原始发件服务器的公网 MX IP，因此**通常只关闭 SPF 是不够的**：
  - **优先走回环地址（`127.0.0.1` / `::1`）**：例如 Stalwart 默认会跳过回环地址的 IP 类 DNSBL 查询，同时保留内容、Domain/URL DNSBL 与上游 `Received` 跳点检测。
  - **Stalwart `Settings › Spam Filter › DNSBL › Servers`（非回环连接时）**：如果 Receiver 经由 Docker 网桥 / RFC 1918 内网 IP（如 `192.168.x.x`）连接，或服务器使用公共 DNS 解析器，建议关闭或限制以下 4 个在实测中最易对中继 IP 误报的 IP 类 DNSBL：**Barracuda**（`RBL_BARRACUDA`）、**BlocklistDE**（`RBL_BLOCKLISTDE` / `RECEIVED_BLOCKLISTDE`）、**SpamCop**（`RBL_SPAMCOP`）、**SEM**（`RBL_SEM`）；同时保留 **Domain/URL** 类 DNSBL（如 SURBL）。
  - **建议仅针对 LMTP 监听器（或 Receiver 内网 IP）关闭连接/IP 类检查**：SPF、IP 类 DNSBL/RBL、rDNS/PTR/FCrDNS、EHLO/LHLO 主机名校验（若已配置合法 `LMTP_LHLO_HOST` 可保留）、灰名单（Greylisting）。
  - **建议保留内容与签名检查**：Receiver 直接在头部前置 `X-Relay-Channel` 与 `X-Relay-ID`，不重编码原始邮件字节，因此 **DKIM 验签依然有效**；内容/贝叶斯/URL/钓鱼/附件/病毒扫描均可正常保留。
  - **DMARC 说明**：含有效且对齐 DKIM 的邮件仍可通过 DMARC；不含 DKIM、原本仅靠 SPF 对齐的邮件在关闭 SPF 后可能会被判 fail 并加分。
  - **最小化调整技巧**：如遇误进垃圾箱，仅查看该邮件头中垃圾邮件报告的**规则名与分值**，按需精确豁免由内网中继触发的规则即可。

### 离线应急解密工具
当本地 NAS / 服务器临时宕机或无法访问时，可用异地备份的 `private.pem` 直接解密从 R2 或备用 IMAP 邮箱下载的 `.enc` 文件：

1. **浏览器离线 PWA（`/decrypt/`）**：
   - 已内置在 Receiver 管理后台的 `/decrypt/` 子路径（例如 `http://127.0.0.1:8080/decrypt/`），源文件位于 `receiver/internal/web/decrypt/`。
   - 纯本地 Web Crypto 解密（CSP 强制 `connect-src 'none'`），零后端通信、私钥仅存内存，HTML 邮件在空权限 `<iframe sandbox="">` 中安全渲染，支持下载附件与原始 `.eml`。
   - **独立子路径安装**：在 `127.0.0.1` 或 `https://` 下访问 `/decrypt/` 时，可**单独将 `/decrypt/` 子路径安装为离线 PWA**（`scope: "./"`），安装后即使停止 Receiver 也能完全离线运行。
   - 也可脱离 Receiver 单独启动静态服务使用：
     ```bash
     python3 -m http.server 8090 --bind 127.0.0.1 --directory receiver/internal/web/decrypt
     ```
2. **独立 Go 命令行工具（`deaddrop-decrypt`）**：
   - 在 `receiver/` 目录编译为纯静态单文件二进制：
     ```bash
     cd receiver
     CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o deaddrop-decrypt ./cmd/deaddrop-decrypt
     ```
   - 解密 `.enc` 为 `.eml`（信封元数据输出到 `stderr`；省略 `-out` 时将原始 `.eml` 输出到 `stdout`）：
     ```bash
     ./deaddrop-decrypt -key private.pem -in message.enc -out message.eml
     ```

### 凭证轮换
- 在管理后台可随时修改管理员账号/密码（需验证当前密码）。
- **重新生成 `X-Wake-Secret`**：新密钥仅在点击重置的当次响应中显示一次（`Cache-Control: no-store`），请立即复制并更新 Worker Secret `WAKE_SECRET`。旧密钥会立刻在门铃端口返回 `403`。

---

## 常见问题排查

- **门铃返回 `413`**：门铃端口拒绝任何非空请求体，请确认仅发送空载荷 `POST`。
- **门铃返回 `403`**：核对 Worker 的 `WAKE_SECRET` 与 Receiver 当前生效的 `X-Wake-Secret` 是否一致。
- **R2 拉取连接失败**：检查 `.env` 中的 `R2_ENDPOINT`（`https://<ACCOUNT_ID>.r2.cloudflarestorage.com`）、Scoped API Token 权限，以及是否需要配置 `HTTPS_PROXY`。
- **LMTP 投递失败**：在管理后台点击「本地连通性诊断 → 重新检测」查看 `LMTP` 状态与延迟；临时错误（`4xx`）会保留在 R2 `pending/` 自动重试，永久错误（`5xx` / 密文损坏）会迁移至 `failed/`。

---

## AI 使用说明

本项目在人类架构设计与逐阶段评审确认下，使用 AI 编程助手协作完成代码实现与文档编写。

## 开源协议

本项目采用 [MIT License](./LICENSE) 开源。
