# LMTP 中继垃圾邮件过滤调优指南

[English](./spam-filter.md) | **简体中文**

[← 返回 README](../README.zh-CN.md)

经由 `cf-mail-deaddrop` 投递的邮件，是由**本地 Receiver 通过 LMTP** 交给本地邮件服务器的，而不是由原始发件服务器的公网 MX 直接通过 SMTP（25 端口）投递。

本文以**不绑定特定邮件服务器**的方式，说明推荐的 7 项垃圾邮件过滤调整及各自原因。

---

## 1. LMTP 需开启 Spam Filter

- **建议**：保持 LMTP 监听器上的垃圾邮件过滤处于开启状态，不要为了避免误报直接整段关闭。
- **原因**：
  - 彻底关闭会一并失去内容层防护（贝叶斯评分、钓鱼/URL 检测、附件与病毒扫描、DKIM 验签等）。
  - 保留开启，再针对下方与连接 IP 强相关的少数项做精准调整，才能兼顾拦截能力与低误报率。

## 2. LMTP 优先使用本机回环 IP（`127.0.0.1` / `::1`）

- **建议**：在部署架构允许时，尽量让 Receiver 通过本机回环地址（`127.0.0.1` 或 `::1`）连接 LMTP。
- **原因**：
  - 许多邮件服务器和反垃圾引擎默认会对回环连接跳过部分 IP 信誉 / DNSBL 检查，能有效避免 Docker 网桥或 RFC 1918 内网地址（如 `192.168.x.x`、`172.x.x.x`）触发大面积误报。
  - 同时也能避免把 LMTP 端口暴露在局域网或更大网段上。

## 3. 保证 `LMTP_LHLO_HOST` 的正确解析

- **建议**：将 Receiver `.env` 中的 `LMTP_LHLO_HOST` 设为自己域名下的合法 FQDN（例如 `relay.example.com`，不要保留默认的 `cf-mail-deaddrop.local`），并在邮件服务器做严格校验时确保该域名可正确解析（配置 A/AAAA 或内网 DNS 记录）。
- **原因**：
  - 非 FQDN 或 `.local` 结尾的主机名会触发 `HELO_NOT_FQDN` 等规则加分。
  - 域名无法解析（无 A/AAAA 或 MX 记录）可能触发 `HELO_NORES_A_OR_MX` 等规则，给每封经中继投递的邮件凭空增加分值。

## 4. DMARC 和 DKIM 均开启 25 端口和 LMTP

- **建议**：在公网 SMTP（25 端口）和 LMTP 上**同时保留 DKIM 与 DMARC 检查**。
- **原因**：
  - **经 `cf-mail-deaddrop` 投递不会破坏 DKIM**：Receiver 仅在原始邮件字节流最头部前置拼接 `X-Relay-Channel` 与 `X-Relay-ID`，不做解析或重编码。
  - 只要原邮件带有与发件域对齐的有效 DKIM 签名，LMTP 阶段依然可以正常通过 DKIM 与 DMARC（`DKIM_ALLOW` / `DMARC_POLICY_ALLOW`）。
  - *注意*：绝大部分现代主流邮箱和正规发件方都会附带有效的对齐 DKIM 签名，并不会只依赖 SPF。仅针对极少数**自身不带 DKIM 签名**、原本仅靠 SPF 对齐的旧系统邮件，在关闭 LMTP 上的 SPF（见第 5 项）后才可能出现 `DMARC` 未通过或 `none`/`fail`，可通过评分权重或第 7 项做温和补偿。

## 5. SPF 只开 25 端口，LMTP 关闭

- **建议**：公网 SMTP（25 端口）保持开启 SPF，**LMTP 上关闭 SPF**。
- **原因**：
  - SPF 校验的是**直连客户端 IP** 是否被允许代表信封 `MAIL FROM` 域名发信。
  - 走 LMTP 时，直连客户端 IP 是本地 Receiver（`127.0.0.1` 或内网 IP），**永远不是**原始发件方的公网 MX IP，因此 LMTP 上开 SPF 只会产生误报。

## 6. LMTP 禁用基于 IP 的 DNSBL Server

- **建议**：在 LMTP 监听器上禁用（或豁免 Receiver 源 IP 的）**基于 IP 的 DNSBL / RBL Server**，同时保留基于 **Domain / URL 的 DNSBL**。
- **原因**：
  - IP 类黑名单检查的是连接源 IP（有时还包括中间内网跳点），对本地 Receiver / Docker 网桥 IP 查公网黑名单极易引发高分误报。
  - Domain / URL 类黑名单检测的是邮件正文和头部的域名与链接，在 LMTP 下依然准确有效。
  - *DNS 解析器提示*：如果报告里出现大量 `*_BLOCKED` 或 `OPENRESOLVER`，通常是服务器通过公共 DNS（如 `8.8.8.8` / `1.1.1.1`）查询黑名单被限流所致，改用本地递归解析器（如 `unbound`）可恢复正常。

## 7. 可根据 Header `X-Relay-Channel` 适当调整 Spam 评分

- **建议**：利用 Receiver 前置写入的来源标识头，按通道给予适度、保守的评分调整：
  ```text
  X-Relay-Channel: r2 | imap | imap-plain
  ```
- **原因**：
  - 中继邮件难免会带一点轻微的链路特征分（例如本地明文 LMTP 产生的 `RCVD_NO_TLS_LAST`、无 DKIM 邮件的 `AUTH_NA` / `DMARC_NA`，以及 `imap-plain` 走兜底收件人时产生的 `FORGED_RECIPIENTS`）。
  - 通过对可信中继通道（可区分加密通道 `r2` / `imap` 与明文通道 `imap-plain`）设置小幅负分补偿，既能抵消中继副作用分，又不会关掉反垃圾防线、不会放行真正高分的垃圾邮件。
  - 调权时只需查看误判邮件报告中的**规则名和分值**，无需读取正文。
