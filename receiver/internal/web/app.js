async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

let latestLocalRecent = [];
let latestWorkerEvents = [];

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function badge(ok, text) {
  return `<span class="badge ${ok ? "ok" : "err"}">${escapeHtml(text)}</span>`;
}

function warnBadge(text) {
  return `<span class="badge warn">${escapeHtml(text)}</span>`;
}

function copyText(text) {
  if (!navigator.clipboard) {
    prompt("复制内容：", text);
    return;
  }
  navigator.clipboard.writeText(text).then(() => alert("已复制"));
}

function formatLocalTime(val, fallback = "-") {
  if (!val) return fallback;
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val);
  return d.toLocaleString();
}

function formatWorkerEvent(ev) {
  if (ev.type === "email_received") return badge(ev.ok !== false, `已入队${ev.size ? ` (${ev.size}B)` : ""}`);
  if (ev.type === "doorbell") {
    const label = ev.status ? `门铃 ${ev.status}` : ev.ok ? "门铃 OK" : "门铃失败";
    const lat = ev.latency_ms != null ? ` ${ev.latency_ms}ms` : "";
    return badge(!!ev.ok, `${label}${lat}`);
  }
  if (ev.type === "fallback_relayed") return warnBadge(`已转IMAP${ev.size ? ` (${ev.size}B)` : ""}`);
  if (ev.type === "fallback_alert") return warnBadge("超大告警");
  if (ev.type === "test_email") return badge(!!ev.ok, ev.ok ? "测试邮件已发" : "测试邮件失败");
  return badge(!!ev.ok, ev.type || "event");
}

function shortenDomain(domain) {
  if (!domain) return "";
  const parts = domain.split(".").filter(Boolean);
  let out = domain;
  if (parts.length >= 3) {
    const tail2 = parts.slice(-2).join(".").toLowerCase();
    const multiTLD = /^(co|com|org|net|gov|edu|ac)\.[a-z]{2}$/.test(tail2);
    const keep = multiTLD ? 3 : 2;
    if (parts.length > keep) {
      out = parts.slice(-keep).join(".");
    }
  }
  if (out.length > 18) {
    return `${out.slice(0, 6)}…${out.slice(-4)}`;
  }
  return out;
}

function formatShortId(id) {
  if (!id || id === "-") return "-";
  const atIdx = id.lastIndexOf("@");
  if (atIdx > 0) {
    const local = id.slice(0, atIdx);
    const shortDomain = shortenDomain(id.slice(atIdx + 1));
    const shortLocal = local.length > 6 ? `${local.slice(0, 4)}…` : local;
    return `${shortLocal}@${shortDomain}`;
  }
  if (id.length > 14) {
    return `${id.slice(0, 6)}…${id.slice(-4)}`;
  }
  return id;
}

function copyIdChip(btn) {
  const fullId = btn.getAttribute("data-full-id") || "";
  if (!fullId || fullId === "-") return;
  const orig = btn.getAttribute("data-short-id") || btn.textContent;
  const flash = () => {
    btn.textContent = "已复制";
    btn.classList.add("copied");
    setTimeout(() => {
      btn.textContent = orig;
      btn.classList.remove("copied");
    }, 1200);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(fullId).then(flash).catch(() => prompt("复制完整 ID：", fullId));
  } else {
    prompt("复制完整 ID：", fullId);
  }
}

function renderMergedRecent() {
  const byId = new Map();
  const standalone = [];

  for (const r of latestLocalRecent) {
    const ts = r.created_at ? new Date(r.created_at).getTime() : 0;
    if (!r.id) {
      standalone.push({ ts, id: "-", workerEvents: [], local: r });
      continue;
    }
    const row = byId.get(r.id) || { ts: 0, id: r.id, workerEvents: [], local: null };
    row.local = r;
    if (ts > row.ts) row.ts = ts;
    byId.set(r.id, row);
  }

  for (const ev of latestWorkerEvents) {
    const ts = ev.ts ? new Date(ev.ts).getTime() : 0;
    if (!ev.id) {
      standalone.push({ ts, id: "-", workerEvents: [ev], local: null });
      continue;
    }
    const row = byId.get(ev.id) || { ts: 0, id: ev.id, workerEvents: [], local: null };
    row.workerEvents.push(ev);
    if (ts > row.ts) row.ts = ts;
    byId.set(ev.id, row);
  }

  const rows = [...byId.values(), ...standalone].sort((a, b) => b.ts - a.ts);
  if (rows.length === 0) {
    document.getElementById("recent-body").innerHTML = '<tr><td colspan="5" class="muted">暂无记录</td></tr>';
    return;
  }

  document.getElementById("recent-body").innerHTML = rows
    .map((row) => {
      const timeStr = row.ts ? formatLocalTime(row.ts) : "-";
      const shortId = formatShortId(row.id);
      const idHtml =
        row.id && row.id !== "-"
          ? `<button type="button" class="id-chip mono" data-full-id="${escapeHtml(row.id)}" data-short-id="${escapeHtml(shortId)}" title="点击复制完整 ID: ${escapeHtml(row.id)}" onclick="copyIdChip(this)">${escapeHtml(shortId)}</button>`
          : '<span class="muted">-</span>';
      const workerHtml = row.workerEvents.length
        ? `<div class="badge-group">${row.workerEvents
            .slice()
            .sort((a, b) => (a.ts || 0) - (b.ts || 0))
            .map(formatWorkerEvent)
            .join("")}</div>`
        : '<span class="muted">-</span>';
      const localHtml = row.local
        ? `<div class="badge-group">${badge(row.local.status === "delivered", `${row.local.channel}: ${row.local.status}`)}${row.local.latency_ms != null ? `<span class="muted">${row.local.latency_ms}ms</span>` : ""}</div>`
        : '<span class="muted">-</span>';
      const details = [];
      if (row.local && row.local.error) details.push(`本地: ${row.local.error}`);
      for (const ev of row.workerEvents) {
        if (ev.detail && ev.detail !== "probe") details.push(`Worker: ${ev.detail}`);
      }
      const detailText = details.join(" | ");
      const detailClass = detailText ? "cell-detail" : "cell-detail is-empty";
      return `<tr><td class="cell-time">${escapeHtml(timeStr)}</td><td class="cell-id">${idHtml}</td><td class="cell-worker" data-label="Worker">${workerHtml}</td><td class="cell-local" data-label="本地">${localHtml}</td><td class="${detailClass}">${escapeHtml(detailText)}</td></tr>`;
    })
    .join("");
}

async function loadOverview() {
  const d = await api("/api/overview");
  const stats = d.stats || {};
  document.getElementById("stat-r2").textContent = (stats.r2 && stats.r2.delivered) || 0;
  document.getElementById("stat-imap").textContent = (stats.imap && stats.imap.delivered) || 0;
  document.getElementById("stat-plain").textContent = (stats["imap-plain"] && stats["imap-plain"].delivered) || 0;
  document.getElementById("last-doorbell").textContent = formatLocalTime(d.last_doorbell_at, "尚未收到");
  document.getElementById("pub-pem").value = d.public_key_pem || "";
  if (d.auth) {
    document.getElementById("auth-user").textContent = d.auth.admin_user;
    document.getElementById("wake-updated").textContent = formatLocalTime(d.auth.wake_secret_updated_at, "-");
  }
  updateIdleBadge(d.imap_idle_state || "disabled");
  latestLocalRecent = d.recent || [];
  renderMergedRecent();
}

function updateIdleBadge(state) {
  const el = document.getElementById("idle-badge");
  el.textContent = `IDLE: ${state}`;
  el.className = "badge " + (state === "connected" ? "ok" : state === "unsupported" || state === "reconnecting" ? "warn" : "");
}

async function loadDiagnostics() {
  const d = await api("/api/diagnostics");
  const lines = [
    `R2: ${badge(d.r2.ok, d.r2.ok ? `OK (${d.r2.latency_ms}ms)` : d.r2.error || "FAIL")}`,
    `LMTP: ${badge(d.lmtp.ok, d.lmtp.ok ? `OK (${d.lmtp.latency_ms}ms)` : d.lmtp.error || "FAIL")}`,
    `IMAP: ${!d.imap.enabled ? '<span class="badge">未启用</span>' : badge(d.imap.ok, d.imap.ok ? `OK (${d.imap.latency_ms}ms)` : d.imap.error || "FAIL")}`,
  ];
  document.getElementById("diag-list").innerHTML = lines.join("<br/>");
}

async function loadWorkerStats() {
  try {
    const d = await api("/api/worker/stats");
    if (d.configured === false) {
      document.getElementById("worker-status").textContent = "未配置 WORKER_API_URL / WORKER_API_TOKEN";
      document.getElementById("btn-probe-worker").disabled = true;
      document.getElementById("btn-test-email").disabled = true;
      document.getElementById("wstat-pending").textContent = "-";
      document.getElementById("wstat-relayed").textContent = "-";
      document.getElementById("wstat-failed").textContent = "-";
      latestWorkerEvents = [];
      renderMergedRecent();
      return;
    }
    document.getElementById("btn-probe-worker").disabled = false;
    document.getElementById("btn-test-email").disabled = false;
    const c = d.counts || {};
    document.getElementById("wstat-pending").textContent = c.pending ?? 0;
    document.getElementById("wstat-relayed").textContent = c.relayed ?? 0;
    document.getElementById("wstat-failed").textContent = c.failed ?? 0;
    const db = d.last_doorbell
      ? `${d.last_doorbell.mode || "?"} / ${d.last_doorbell.status || d.last_doorbell.error || "-"} (${d.last_doorbell.latency_ms}ms)${d.last_doorbell.ts ? " @ " + formatLocalTime(d.last_doorbell.ts) : ""}`
      : "无";
    const pendingList = (d.pending_objects || []);
    const pendingNote = pendingList.length
      ? `<br/>滞留队列: ${pendingList.length} 封`
      : "";
    document.getElementById("worker-status").innerHTML =
      `Pending: <strong>${c.pending ?? 0}</strong> | Relayed: <strong>${c.relayed ?? 0}</strong> | Failed: <strong>${c.failed ?? 0}</strong><br/>最近门铃: ${escapeHtml(db)}${pendingNote}`;
    latestWorkerEvents = d.events || [];
    renderMergedRecent();
  } catch (e) {
    document.getElementById("worker-status").textContent = "拉取失败: " + e.message;
  }
}

async function probeWorker() {
  const out = document.getElementById("worker-probe-out");
  out.classList.remove("hidden");
  out.textContent = "探测中...";
  try {
    const d = await api("/api/worker/probe-doorbell", { method: "POST" });
    out.textContent = JSON.stringify(d, null, 2);
  } catch (e) {
    out.textContent = e.message;
  }
}

async function sendWorkerTestEmail() {
  const out = document.getElementById("worker-probe-out");
  out.classList.remove("hidden");
  out.textContent = "正在发送测试邮件...";
  try {
    const d = await api("/api/worker/send-test-email", { method: "POST" });
    out.textContent = JSON.stringify(d, null, 2);
    await loadWorkerStats();
  } catch (e) {
    out.textContent = e.message;
  }
}

async function loadIMAPConfig() {
  const d = await api("/api/config/imap");
  const c = d.config || {};
  document.getElementById("imap-enabled").checked = !!c.enabled;
  document.getElementById("imap-idle").checked = !!c.idle_enabled;
  document.getElementById("imap-plain").checked = !!c.fetch_plain_emails;
  document.getElementById("imap-mark-read").checked = c.mark_read !== false;
  document.getElementById("imap-host").value = c.host || "";
  document.getElementById("imap-port").value = c.port || 993;
  document.getElementById("imap-user").value = c.username || "";
  document.getElementById("imap-pass").value = "";
  document.getElementById("imap-pass-hint").textContent = c.has_password ? "(已配置)" : "(未配置)";
  document.getElementById("imap-interval").value = c.poll_interval_seconds || 60;
  document.getElementById("imap-folders").value = (c.folders || []).join(",");
  document.getElementById("imap-senders").value = c.allowed_senders || "";
  document.getElementById("imap-plain-to").value = c.plain_fallback_to || "";
  document.getElementById("imap-action").value = c.post_action || "delete";
  document.getElementById("imap-archive").value = c.archive_folder || "Archive";
  updateIdleBadge(d.idle_state || "disabled");
}

function collectIMAPForm() {
  return {
    enabled: document.getElementById("imap-enabled").checked,
    idle_enabled: document.getElementById("imap-idle").checked,
    fetch_plain_emails: document.getElementById("imap-plain").checked,
    mark_read: document.getElementById("imap-mark-read").checked,
    host: document.getElementById("imap-host").value.trim(),
    port: Number(document.getElementById("imap-port").value) || 993,
    username: document.getElementById("imap-user").value.trim(),
    password: document.getElementById("imap-pass").value,
    poll_interval_seconds: Number(document.getElementById("imap-interval").value) || 60,
    folders: document.getElementById("imap-folders").value.split(",").map((s) => s.trim()).filter(Boolean),
    allowed_senders: document.getElementById("imap-senders").value.trim(),
    plain_fallback_to: document.getElementById("imap-plain-to").value.trim(),
    post_action: document.getElementById("imap-action").value,
    archive_folder: document.getElementById("imap-archive").value.trim(),
  };
}

async function saveIMAP(ev) {
  ev.preventDefault();
  const msg = document.getElementById("imap-msg");
  try {
    await api("/api/config/imap", { method: "PUT", body: JSON.stringify(collectIMAPForm()) });
    msg.textContent = "已保存并实时生效。";
    await loadIMAPConfig();
  } catch (e) {
    msg.textContent = "保存失败：" + e.message;
  }
}

async function testIMAP() {
  const msg = document.getElementById("imap-msg");
  msg.textContent = "正在测试 IMAP 连接...";
  try {
    const r = await api("/api/config/imap/test", { method: "POST", body: JSON.stringify(collectIMAPForm()) });
    msg.textContent = r.ok ? `连接成功（${r.latency_ms}ms）` : `连接失败：${r.error}`;
  } catch (e) {
    msg.textContent = "测试请求失败：" + e.message;
  }
}

async function updateAdmin(ev) {
  ev.preventDefault();
  try {
    await api("/api/auth/admin", {
      method: "POST",
      body: JSON.stringify({
        current_password: document.getElementById("adm-cur").value,
        new_username: document.getElementById("adm-user").value,
        new_password: document.getElementById("adm-new").value,
      }),
    });
    alert("管理员凭证已更新并生效。");
    document.getElementById("adm-cur").value = "";
    document.getElementById("adm-new").value = "";
    await loadOverview();
  } catch (e) {
    alert("更新失败：" + e.message);
  }
}

async function regenWake(ev) {
  ev.preventDefault();
  if (!confirm("确认重新生成 X-Wake-Secret？旧密钥将立即失效！")) return;
  try {
    const r = await api("/api/auth/wake-secret/regenerate", {
      method: "POST",
      body: JSON.stringify({ current_password: document.getElementById("wake-cur").value }),
    });
    document.getElementById("wake-cur").value = "";
    document.getElementById("wake-once-val").textContent = r.wake_secret;
    document.getElementById("wake-once-box").classList.remove("hidden");
    await loadOverview();
  } catch (e) {
    alert("重置失败：" + e.message);
  }
}

async function triggerSync(channel) {
  try {
    await api(`/api/sync/${channel}`, { method: "POST" });
    alert(`已触发 ${channel.toUpperCase()} 同步`);
  } catch (e) {
    alert("触发失败：" + e.message);
  }
}

async function replayR2Failed() {
  if (!confirm("确认将 R2 failed/ 中的所有 .enc 对象移回 pending/ 并立即重试投递吗？")) return;
  try {
    const r = await api("/api/r2/replay-failed", { method: "POST" });
    alert(`已重放 ${r.replayed || 0} 封对象回 pending/，并已触发 R2 同步。`);
    await refreshAll();
  } catch (e) {
    alert("重放失败：" + e.message);
  }
}

async function loadTelegramConfig() {
  const d = await api("/api/config/telegram");
  const c = d.config || {};
  document.getElementById("tg-enabled").checked = !!c.enabled;
  document.getElementById("tg-chat-id").value = c.chat_id || "";
  document.getElementById("tg-token").value = "";
  document.getElementById("tg-token-hint").textContent = c.has_bot_token ? "(已配置)" : "(未配置)";
  document.getElementById("tg-api-base").value = c.api_base_url || "https://api.telegram.org";
  document.getElementById("tg-cooldown").value = c.cooldown_minutes || 30;
  document.getElementById("tg-down-min").value = c.channel_down_minutes || 30;
}

function collectTelegramForm() {
  return {
    enabled: document.getElementById("tg-enabled").checked,
    bot_token: document.getElementById("tg-token").value,
    chat_id: document.getElementById("tg-chat-id").value.trim(),
    api_base_url: document.getElementById("tg-api-base").value.trim(),
    cooldown_minutes: Number(document.getElementById("tg-cooldown").value) || 30,
    channel_down_minutes: Number(document.getElementById("tg-down-min").value) || 30,
  };
}

async function saveTelegram(ev) {
  ev.preventDefault();
  const msg = document.getElementById("tg-msg");
  try {
    await api("/api/config/telegram", { method: "PUT", body: JSON.stringify(collectTelegramForm()) });
    msg.textContent = "已保存并实时生效。";
    await loadTelegramConfig();
  } catch (e) {
    msg.textContent = "保存失败：" + e.message;
  }
}

async function testTelegram() {
  const msg = document.getElementById("tg-msg");
  msg.textContent = "正在发送测试消息...";
  try {
    const r = await api("/api/config/telegram/test", { method: "POST", body: JSON.stringify(collectTelegramForm()) });
    msg.textContent = r.ok ? "测试消息已发送！" : `发送失败：${r.error}`;
  } catch (e) {
    msg.textContent = "测试请求失败：" + e.message;
  }
}

const QUOTA_LABELS = {
  workers_requests_daily: "Workers 今日请求",
  r2_storage_bytes: "R2 当前存储",
  r2_class_a_ops_monthly: "R2 Class A 操作 (本月)",
  r2_class_b_ops_monthly: "R2 Class B 操作 (本月)",
};

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB", "PB"];
  let val = n;
  let idx = -1;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  const str = Number.isInteger(val) ? String(val) : val.toFixed(2).replace(/\.?0+$/, "");
  return `${str} ${units[idx]}`;
}

async function loadCFQuota() {
  const el = document.getElementById("cf-quota-body");
  try {
    const d = await api("/api/cf/quota");
    if (!d.configured) {
      el.textContent = "未配置 CF_ACCOUNT_ID / CF_ANALYTICS_TOKEN（可选）。";
      return;
    }
    if (d.error) {
      el.textContent = "采集失败：" + d.error;
      return;
    }
    el.innerHTML = (d.metrics || [])
      .map((m) => {
        const pct = Math.min(100, Math.max(0, m.percent || 0));
        const cls = pct >= 90 ? "err" : pct >= 80 ? "warn" : "";
        const isBytes = m.name === "r2_storage_bytes";
        const usedStr = isBytes ? formatBytes(m.used) : m.used.toLocaleString();
        const limitStr = isBytes ? formatBytes(m.limit) : m.limit.toLocaleString();
        return `<div class="quota-item"><div style="display:flex;justify-content:space-between;font-size:0.82rem;"><span>${QUOTA_LABELS[m.name] || m.name}</span><span>${usedStr} / ${limitStr} (${(m.percent || 0).toFixed(1)}%)</span></div><div class="progress"><div class="progress-bar ${cls}" style="width:${pct.toFixed(1)}%"></div></div></div>`;
      })
      .join("") + `<div class="muted">更新时间：${formatLocalTime(d.updated_at)}</div>`;
  } catch (e) {
    el.textContent = "拉取失败：" + e.message;
  }
}

async function refreshAll() {
  await Promise.allSettled([loadOverview(), loadDiagnostics(), loadWorkerStats(), loadCFQuota(), loadIMAPConfig(), loadTelegramConfig()]);
}

refreshAll();
