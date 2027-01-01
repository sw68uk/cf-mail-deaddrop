export function renderDebugUI(): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>cf-mail-deaddrop Worker Debug</title>
  <style>
    body { font-family: ui-sans-serif, system-ui, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }
    h1 { font-size: 1.25rem; margin-bottom: 12px; }
    .card { background: #1e293b; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
    .grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
    .metric { font-size: 1.5rem; font-weight: 700; }
    button { background: #3b82f6; color: #fff; border: 0; border-radius: 6px; padding: 8px 14px; cursor: pointer; }
    pre, table { width: 100%; font-size: 0.85rem; border-collapse: collapse; }
    th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #334155; }
    .muted { color: #94a3b8; }
  </style>
</head>
<body>
  <h1>cf-mail-deaddrop Worker 调试面板</h1>
  <div class="card">
    <div class="grid">
      <div><div class="muted">Pending</div><div class="metric" id="c-pending">-</div></div>
      <div><div class="muted">Relayed</div><div class="metric" id="c-relayed">-</div></div>
      <div><div class="muted">Failed</div><div class="metric" id="c-failed">-</div></div>
    </div>
    <p style="margin-top:12px;">
      <label>API Token (可选，Basic Auth 登录时可留空并手动输入):
        <input id="tok" type="password" placeholder="Bearer token" style="margin-left:8px;padding:4px 8px;border-radius:4px;border:1px solid #475569;background:#0f172a;color:#e2e8f0;" />
      </label>
      <button onclick="loadStats()">刷新统计</button>
      <button onclick="probeDoorbell()">探测门铃</button>
      <button onclick="sendTestEmail()">发送测试邮件</button>
    </p>
    <div id="probe-out" class="muted"></div>
  </div>
  <div class="card">
    <h2 style="font-size:1rem;margin-top:0;">最近门铃状态</h2>
    <pre id="doorbell">-</pre>
  </div>
  <div class="card">
    <h2 style="font-size:1rem;margin-top:0;">滞留对象（pending/）</h2>
    <table><thead><tr><th>ID</th><th>Key</th><th>Size</th><th>Uploaded</th><th>Alerted</th></tr></thead><tbody id="pending-body"></tbody></table>
  </div>
  <div class="card">
    <h2 style="font-size:1rem;margin-top:0;">最近事件（最多 50 条）</h2>
    <table><thead><tr><th>Time</th><th>Type</th><th>OK</th><th>ID</th><th>Detail</th></tr></thead><tbody id="events-body"></tbody></table>
  </div>
  <script>
    function authHeaders() {
      const t = document.getElementById('tok').value.trim();
      return t ? { Authorization: 'Bearer ' + t } : {};
    }
    async function loadStats() {
      const res = await fetch('/api/stats', { headers: authHeaders() });
      const data = await res.json();
      if (!res.ok) { alert(data.error || res.status); return; }
      document.getElementById('c-pending').textContent = data.counts.pending;
      document.getElementById('c-relayed').textContent = data.counts.relayed;
      document.getElementById('c-failed').textContent = data.counts.failed;
      document.getElementById('doorbell').textContent = JSON.stringify(data.last_doorbell || null, null, 2);
      document.getElementById('pending-body').innerHTML = (data.pending_objects || []).map(o =>
        '<tr><td>' + (o.id || '') + '</td><td>' + o.key + '</td><td>' + o.size + '</td><td>' + o.uploaded + '</td><td>' + (o.alerted ? 'yes' : 'no') + '</td></tr>'
      ).join('');
      document.getElementById('events-body').innerHTML = (data.events || []).map(e =>
        '<tr><td>' + new Date(e.ts).toISOString() + '</td><td>' + e.type + '</td><td>' + e.ok + '</td><td>' + (e.id || '') + '</td><td>' + (e.detail || '') + '</td></tr>'
      ).join('');
    }
    async function probeDoorbell() {
      const res = await fetch('/api/probe-doorbell', { method: 'POST', headers: authHeaders() });
      const data = await res.json();
      document.getElementById('probe-out').textContent = JSON.stringify(data);
    }
    async function sendTestEmail() {
      const out = document.getElementById('probe-out');
      out.textContent = '发送测试邮件中...';
      const res = await fetch('/api/send-test-email', { method: 'POST', headers: authHeaders() });
      const data = await res.json();
      out.textContent = JSON.stringify(data);
    }
    loadStats();
  </script>
</body>
</html>`;
}
