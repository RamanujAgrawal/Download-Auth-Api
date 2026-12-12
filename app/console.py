"""Self-contained interactive HTML prototype console served at GET /."""

CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Download Authorization API — Live Prototype Console</title>
  <style>
    :root {
      --navy: #0f172a;
      --slate-900: #1e293b;
      --slate-700: #334155;
      --slate-500: #64748b;
      --border: #cbd5e1;
      --bg: #f8fafc;
      --white: #ffffff;
      --teal: #0e7490;
      --teal-hover: #155e75;
      --green-bg: #dcfce7;
      --green-text: #166534;
      --red-bg: #fee2e2;
      --red-text: #991b1b;
      --amber-bg: #fef3c7;
      --amber-text: #92400e;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--slate-900);
      line-height: 1.45;
    }
    header {
      background: var(--navy);
      color: var(--white);
      padding: 18px 28px;
      border-bottom: 4px solid var(--teal);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .brand h1 {
      margin: 0;
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.2px;
    }
    .brand p {
      margin: 3px 0 0 0;
      font-size: 13px;
      color: #cbd5e1;
    }
    .nav-links {
      display: flex;
      gap: 10px;
      align-items: center;
      flex-wrap: wrap;
    }
    .nav-links a {
      color: #e2e8f0;
      text-decoration: none;
      font-size: 13px;
      font-weight: 600;
      padding: 7px 12px;
      border-radius: 6px;
      border: 1px solid #334155;
      background: #1e293b;
    }
    .nav-links a:hover {
      border-color: #22d3ee;
      color: #ffffff;
    }
    .badge-live {
      background: #064e3b;
      color: #6ee7b7;
      border: 1px solid #059669;
      padding: 5px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
    }
    main {
      max-width: 1240px;
      margin: 22px auto;
      padding: 0 20px 36px 20px;
      display: grid;
      gap: 18px;
    }
    .presets-bar {
      background: var(--white);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }
    .presets-title {
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.7px;
      color: var(--slate-500);
      font-weight: 700;
      margin-bottom: 10px;
    }
    .presets-grid {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }
    .preset-btn {
      border: 1px solid var(--border);
      background: #f1f5f9;
      color: var(--slate-900);
      padding: 7px 11px;
      border-radius: 6px;
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .preset-btn:hover {
      background: #e2e8f0;
      border-color: var(--teal);
    }
    .preset-btn.allow { border-left: 4px solid #16a34a; }
    .preset-btn.deny { border-left: 4px solid #dc2626; }
    .preset-btn.replay { border-left: 4px solid #d97706; }

    .two-col {
      display: grid;
      grid-template-columns: 1fr 1.15fr;
      gap: 18px;
    }
    @media (max-width: 900px) {
      .two-col { grid-template-columns: 1fr; }
    }
    .card {
      background: var(--white);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    .card h2 {
      margin: 0;
      font-size: 16px;
      color: var(--navy);
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid #e2e8f0;
      padding-bottom: 10px;
    }
    label {
      display: block;
      font-size: 12.5px;
      font-weight: 600;
      color: var(--slate-700);
      margin-bottom: 4px;
    }
    select, input {
      width: 100%;
      padding: 8px 10px;
      border: 1px solid var(--border);
      border-radius: 6px;
      font-size: 13.5px;
      font-family: inherit;
      background: var(--white);
    }
    .row-2 {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
    }
    .btn-primary {
      background: var(--teal);
      color: var(--white);
      border: none;
      border-radius: 6px;
      padding: 10px 14px;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
    }
    .btn-primary:hover { background: var(--teal-hover); }
    .btn-secondary {
      background: var(--navy);
      color: var(--white);
      border: none;
      border-radius: 6px;
      padding: 9px 13px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }
    .btn-secondary:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .status-pill {
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
    }
    .status-ok { background: var(--green-bg); color: var(--green-text); }
    .status-err { background: var(--red-bg); color: var(--red-text); }
    .status-idle { background: #e2e8f0; color: var(--slate-700); }
    pre {
      margin: 0;
      background: var(--navy);
      color: #e2e8f0;
      padding: 12px 14px;
      border-radius: 8px;
      font-family: Consolas, Monaco, monospace;
      font-size: 12.2px;
      overflow-x: auto;
      min-height: 170px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .redeem-box {
      background: #f1f5f9;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
    }
    th {
      background: #f1f5f9;
      text-align: left;
      padding: 8px 10px;
      color: var(--slate-700);
      border-bottom: 1px solid var(--border);
    }
    td {
      padding: 7px 10px;
      border-bottom: 1px solid #e2e8f0;
      font-family: inherit;
    }
    .mono { font-family: Consolas, monospace; font-size: 12px; }
    .tag {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 700;
    }
    .tag-allow { background: var(--green-bg); color: var(--green-text); }
    .tag-deny { background: var(--red-bg); color: var(--red-text); }
    .tag-warn { background: var(--amber-bg); color: var(--amber-text); }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <h1>Download Authorization API — Prototype Console</h1>
      <p>VaultDrop Digital (Simulated Environment) • Default-Deny Authorization Gate &amp; Signed Single-Use Grants</p>
    </div>
    <div class="nav-links">
      <span class="badge-live">Live Public Prototype</span>
      <a href="/docs" target="_blank">OpenAPI / Swagger Docs</a>
      <a href="/health" target="_blank">Health JSON</a>
    </div>
  </header>

  <main>
    <section class="presets-bar">
      <div class="presets-title">One-Click Verification Scenarios (Success, Unauthorized Rejections, Boundary &amp; Replay)</div>
      <div class="presets-grid">
        <button class="preset-btn allow" onclick="runScenario('valid_alice')">Valid: Alice &rarr; Q4 Financials (200)</button>
        <button class="preset-btn allow" onclick="runScenario('valid_public')">Valid: Bob &rarr; Public Handbook (200)</button>
        <button class="preset-btn deny" onclick="runScenario('no_auth')">Reject: Missing Token (401)</button>
        <button class="preset-btn deny" onclick="runScenario('tampered')">Reject: Tampered Token (401)</button>
        <button class="preset-btn deny" onclick="runScenario('quarantined')">Reject: Quarantined File (403)</button>
        <button class="preset-btn deny" onclick="runScenario('revoked')">Reject: Insufficient Clearance (403)</button>
        <button class="preset-btn deny" onclick="runScenario('suspended')">Reject: Suspended User (403)</button>
        <button class="preset-btn deny" onclick="runScenario('traversal')">Reject: Path Traversal Input (422)</button>
        <button class="preset-btn replay" onclick="runScenario('idempotent')">Test Idempotent Replay (200)</button>
      </div>
    </section>

    <section class="two-col">
      <div class="card">
        <h2>Authorization Request Builder</h2>
        <div>
          <label for="persona">Caller Identity / Token State</label>
          <select id="persona">
            <option value="alice">usr_alice (Active Analyst, Clearance 2, reports:read)</option>
            <option value="bob">usr_bob (Active Contractor, Clearance 1, public:read)</option>
            <option value="carol">usr_carol (Active Auditor, Clearance 3, executive:read + audit:read)</option>
            <option value="dave">usr_dave_suspended (Suspended Account, Clearance 2)</option>
            <option value="alice_no_scope">usr_alice without reports:read scope</option>
            <option value="expired_alice">usr_alice with Expired Token (401)</option>
            <option value="tampered">Tampered Signature Token (401)</option>
            <option value="none">No Authorization Header (401)</option>
          </select>
        </div>

        <div class="row-2">
          <div>
            <label for="filePreset">Catalog File Preset</label>
            <select id="filePreset" onchange="document.getElementById('fileId').value = this.value">
              <option value="file_q4_financials">file_q4_financials (active, limit 2)</option>
              <option value="file_public_handbook">file_public_handbook (public, limit 5)</option>
              <option value="file_board_strategy">file_board_strategy (clearance 3, limit 1)</option>
              <option value="file_quarantined_dump">file_quarantined_dump (quarantined)</option>
              <option value="file_archived_2022">file_archived_2022 (archived)</option>
              <option value="file_unknown_999">file_unknown_999 (missing 404)</option>
            </select>
          </div>
          <div>
            <label for="fileId">file_id Payload (Editable)</label>
            <input id="fileId" type="text" value="file_q4_financials" />
          </div>
        </div>

        <div class="row-2">
          <div>
            <label for="purpose">Purpose</label>
            <select id="purpose">
              <option value="export">export</option>
              <option value="view">view</option>
              <option value="backup">backup</option>
            </select>
          </div>
          <div>
            <label for="idemKey">Idempotency-Key (Optional)</label>
            <input id="idemKey" type="text" placeholder="e.g. demo-retry-0001" />
          </div>
        </div>

        <button class="btn-primary" onclick="sendAuthorize()">Authorize Download (POST /api/v1/downloads/authorize)</button>
      </div>

      <div class="card">
        <h2>
          <span>Decision Output</span>
          <span id="statusPill" class="status-pill status-idle">READY</span>
        </h2>
        <pre id="responseJson">Click any scenario above or "Authorize Download" to inspect the live API response.</pre>
        <div class="redeem-box">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap;">
            <span class="mono" id="grantLabel">No active grant issued yet.</span>
            <button id="redeemBtn" class="btn-secondary" disabled onclick="redeemGrant()">Redeem Single-Use Grant</button>
          </div>
          <div id="redeemResult" class="mono" style="color:#334155;"></div>
        </div>
      </div>
    </section>

    <section class="two-col">
      <div class="card">
        <h2>
          <span>Simulated File Catalog (GET /api/v1/files)</span>
          <button class="preset-btn" onclick="loadCatalog()">Refresh</button>
        </h2>
        <div style="overflow-x:auto;">
          <table>
            <thead>
              <tr><th>file_id</th><th>Scope</th><th>Clearance</th><th>Status</th><th>Quota</th></tr>
            </thead>
            <tbody id="catalogBody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h2>
          <span>Persisted Audit Trail (GET /api/v1/audit-logs)</span>
          <button class="preset-btn" onclick="loadAuditLogs()">Refresh</button>
        </h2>
        <div style="overflow-x:auto;">
          <table>
            <thead>
              <tr><th>Action</th><th>User</th><th>File</th><th>Decision</th><th>Reason Code</th></tr>
            </thead>
            <tbody id="auditBody"></tbody>
          </table>
        </div>
      </div>
    </section>
  </main>

  <script>
    let lastGrantUrl = null;
    let lastAuthHeader = null;

    async function fetchDemoToken(persona) {
      if (persona === 'none') return null;
      if (persona === 'tampered') {
        const res = await fetch('/api/v1/demo/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ persona: 'alice' })
        });
        const data = await res.json();
        const parts = data.token.split('.');
        return `${parts[0]}.${parts[1]}.tamperedSignature0000`;
      }
      const res = await fetch('/api/v1/demo/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ persona })
      });
      const data = await res.json();
      return data.token;
    }

    async function sendAuthorize() {
      const persona = document.getElementById('persona').value;
      const fileId = document.getElementById('fileId').value;
      const purpose = document.getElementById('purpose').value;
      const idemKey = document.getElementById('idemKey').value.trim();

      const headers = { 'Content-Type': 'application/json' };
      const token = await fetchDemoToken(persona);
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
        lastAuthHeader = headers['Authorization'];
      } else {
        lastAuthHeader = null;
      }
      if (idemKey) {
        headers['Idempotency-Key'] = idemKey;
      }

      const res = await fetch('/api/v1/downloads/authorize', {
        method: 'POST',
        headers,
        body: JSON.stringify({ file_id: fileId, purpose })
      });

      const body = await res.json();
      const pill = document.getElementById('statusPill');
      pill.textContent = `HTTP ${res.status} ${res.ok ? 'AUTHORIZED' : (body.error?.code || 'REJECTED')}`;
      pill.className = `status-pill ${res.ok ? 'status-ok' : 'status-err'}`;
      document.getElementById('responseJson').textContent = JSON.stringify(body, null, 2);

      const redeemBtn = document.getElementById('redeemBtn');
      const grantLabel = document.getElementById('grantLabel');
      document.getElementById('redeemResult').textContent = '';
      if (res.ok && body.download_url) {
        lastGrantUrl = body.download_url;
        grantLabel.textContent = `Grant: ${body.grant_id} (Remaining quota: ${body.remaining_quota})`;
        redeemBtn.disabled = false;
      } else {
        lastGrantUrl = null;
        grantLabel.textContent = 'Authorization rejected — no download grant issued.';
        redeemBtn.disabled = true;
      }
      loadAuditLogs();
    }

    async function redeemGrant() {
      if (!lastGrantUrl) return;
      const headers = lastAuthHeader ? { 'Authorization': lastAuthHeader } : {};
      const res = await fetch(lastGrantUrl, { headers });
      const resultEl = document.getElementById('redeemResult');
      if (res.ok) {
        const text = await res.text();
        resultEl.style.color = '#166534';
        resultEl.textContent = `HTTP 200 REDEEMED: "${text.trim()}" (Click again to verify 409 GRANT_ALREADY_REDEEMED)`;
      } else {
        const err = await res.json();
        resultEl.style.color = '#991b1b';
        resultEl.textContent = `HTTP ${res.status} ${err.error?.code}: ${err.error?.message}`;
      }
      loadAuditLogs();
    }

    async function runScenario(name) {
      const set = (p, f, purp, idem = '') => {
        document.getElementById('persona').value = p;
        document.getElementById('fileId').value = f;
        document.getElementById('purpose').value = purp;
        document.getElementById('idemKey').value = idem;
      };
      if (name === 'valid_alice') set('alice', 'file_q4_financials', 'export', '');
      if (name === 'valid_public') set('bob', 'file_public_handbook', 'view', '');
      if (name === 'no_auth') set('none', 'file_q4_financials', 'view', '');
      if (name === 'tampered') set('tampered', 'file_q4_financials', 'view', '');
      if (name === 'quarantined') set('alice', 'file_quarantined_dump', 'view', '');
      if (name === 'revoked') set('bob', 'file_q4_financials', 'view', '');
      if (name === 'suspended') set('dave', 'file_q4_financials', 'view', '');
      if (name === 'traversal') set('alice', '../../etc/passwd', 'view', '');
      if (name === 'idempotent') set('alice', 'file_q4_financials', 'export', 'demo-retry-0001');
      await sendAuthorize();
    }

    async function loadCatalog() {
      const token = await fetchDemoToken('carol');
      const res = await fetch('/api/v1/files', { headers: { 'Authorization': `Bearer ${token}` } });
      if (!res.ok) return;
      const data = await res.json();
      const tbody = document.getElementById('catalogBody');
      tbody.innerHTML = data.files.map(f => {
        const cls = f.status === 'active' ? 'tag-allow' : (f.status === 'quarantined' ? 'tag-deny' : 'tag-warn');
        return `<tr>
          <td class="mono">${f.file_id}</td>
          <td class="mono">${f.required_scope}</td>
          <td>Level ${f.min_clearance}</td>
          <td><span class="tag ${cls}">${f.status}</span></td>
          <td>${f.max_downloads_per_user}</td>
        </tr>`;
      }).join('');
    }

    async function loadAuditLogs() {
      const token = await fetchDemoToken('carol');
      const res = await fetch('/api/v1/audit-logs?limit=8', { headers: { 'Authorization': `Bearer ${token}` } });
      if (!res.ok) return;
      const data = await res.json();
      const tbody = document.getElementById('auditBody');
      if (!data.logs.length) {
        tbody.innerHTML = '<tr><td colspan="5" style="color:#64748b;">No audit events recorded yet.</td></tr>';
        return;
      }
      tbody.innerHTML = data.logs.map(l => {
        const cls = l.decision === 'ALLOW' ? 'tag-allow' : 'tag-deny';
        return `<tr>
          <td class="mono">${l.action}</td>
          <td class="mono">${l.user_id || '-'}</td>
          <td class="mono">${l.file_id || '-'}</td>
          <td><span class="tag ${cls}">${l.decision}</span></td>
          <td class="mono">${l.reason_code}</td>
        </tr>`;
      }).join('');
    }

    loadCatalog();
    loadAuditLogs();
  </script>
</body>
</html>
"""
