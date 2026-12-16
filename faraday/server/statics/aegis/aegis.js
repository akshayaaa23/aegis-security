const $ = (id) => document.getElementById(id);

function showToast(msg, isError = false) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden', 'error');
  if (isError) el.classList.add('error');
  setTimeout(() => el.classList.add('hidden'), 5000);
}

function getWorkspace() {
  return ($('workspaceInput').value || 'aegis-demo').trim();
}

function getHeaders() {
  const role = $('roleSelect').value || 'admin';
  return {
    'Content-Type': 'application/json',
    'X-AEGIS-User': `aegis-${role}`,
    'X-AEGIS-Role': role,
  };
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers: { ...getHeaders(), ...(options.headers || {}) },
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) {
    throw new Error('Please sign in at "/" (Classic Console) first, then return to /aegis.');
  }
  if (!res.ok) {
    throw new Error(data.error || data.message || `HTTP ${res.status}`);
  }
  return data;
}

function prioBadge(prio) {
  const cls = prio.startsWith('P0') ? 'badge-p0' : prio.startsWith('P1') ? 'badge-p1' : prio.startsWith('P2') ? 'badge-p2' : 'badge-p3';
  return `<span class="badge ${cls}">${prio}</span>`;
}

function esc(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

async function refreshAll() {
  const ws = encodeURIComponent(getWorkspace());
  const statusFilter = encodeURIComponent($('findingStatusFilter').value || '');
  try {
    const [dash, findingsRes, remsRes, scansRes, auditRes] = await Promise.all([
      api(`/_api/v3/aegis/dashboard?workspace=${ws}`),
      api(`/_api/v3/aegis/findings?workspace=${ws}${statusFilter ? `&status=${statusFilter}` : ''}`),
      api(`/_api/v3/aegis/remediations?workspace=${ws}`),
      api(`/_api/v3/aegis/scans?workspace=${ws}`),
      api(`/_api/v3/aegis/audit?limit=40`).catch(() => ({ chain_valid: true, total_entries: 0, entries: [] })),
    ]);

    renderDashboard(dash);
    renderFindings(findingsRes.findings || []);
    renderRemediations(remsRes.remediations || []);
    renderScans(scansRes.scans || []);
    renderAudit(auditRes);
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderDashboard(dash) {
  const k = dash.kpis;
  $('kpiOpen').textContent = k.open_findings;
  $('kpiTotalSub').textContent = `${k.total_unique_findings} unique · ${k.verified_fixes} verified`;
  $('kpiFatigue').textContent = `${k.alert_fatigue_reduction_pct}%`;
  $('kpiFatigueSub').textContent = `${dash.benchmark.cvss_urgent_count} CVSS urgent -> ${dash.benchmark.aegis_urgent_count} AEGIS urgent`;
  $('kpiDedup').textContent = k.duplicates_eliminated;
  $('kpiDedupSub').textContent = `${k.dedup_reduction_pct}% scanner noise removed`;
  $('kpiRisk').textContent = k.avg_open_aegis_risk;
  $('kpiKevSub').textContent = `${k.kev_open_count} CISA KEV open`;
  $('kpiMttr').textContent = `${k.mttr_minutes}m`;
  $('kpiApprovalsSub').textContent = `${k.pending_approvals} awaiting approval`;

  const auditValid = dash.audit?.chain_valid ?? true;
  $('kpiAudit').textContent = auditValid ? 'VALID' : 'BROKEN';
  $('kpiAuditSub').textContent = `${dash.audit?.total_entries ?? 0} hash-chained events`;

  // Priority bars
  const p = dash.priority_breakdown || {};
  const maxVal = Math.max(1, ...Object.values(p));
  $('priorityBars').innerHTML = ['P0-Immediate', 'P1-Urgent', 'P2-Scheduled', 'P3-Low'].map((tier) => {
    const val = p[tier] || 0;
    const pct = Math.round((val / maxVal) * 100);
    const short = tier.slice(0, 2);
    return `
      <div class="bar-row">
        <span>${tier}</span>
        <div class="bar-track"><div class="bar-fill ${short}" style="width:${pct}%"></div></div>
        <strong>${val}</strong>
      </div>
    `;
  }).join('');

  // Risk trend
  const trend = dash.risk_trend || [];
  $('riskTrendList').innerHTML = trend.length
    ? trend.map((t) => `
      <div class="trend-item">
        <span>${esc(t.timestamp.slice(0, 19).replace('T', ' '))}</span>
        <span>Avg Risk: <strong>${t.avg_aegis_score}</strong> · Open: ${t.open_count} · Verified: ${t.verified_count}</span>
      </div>
    `).join('')
    : '<p class="panel-desc">Run a scan or click "Seed &amp; Scan Demo" to record risk posture snapshots.</p>';

  // Benchmark table
  const b = dash.benchmark;
  $('benchmarkPill').textContent = `${b.cvss_urgent_count} CVSS>=7 -> ${b.aegis_urgent_count} AEGIS>=60 (${b.alert_fatigue_reduction_pct}% reduction)`;
  $('benchmarkTableBody').innerHTML = (b.top_rank_shifts || []).map((s) => {
    const deltaStr = s.rank_delta > 0 ? `+${s.rank_delta} promoted` : s.rank_delta < 0 ? `${s.rank_delta} demoted` : 'unchanged';
    return `
      <tr>
        <td>${esc(s.title)}</td>
        <td>${s.cvss}</td>
        <td>${Math.round((s.epss || 0) * 100)}%</td>
        <td>${s.kev ? '<span class="badge badge-kev">KEV</span>' : 'No'}</td>
        <td>${s.code_reachable ? '<span class="badge badge-ok">Yes</span>' : '<span class="badge badge-muted">Unreachable</span>'}</td>
        <td><strong>${s.aegis_score}</strong> ${prioBadge(s.aegis_priority)}</td>
        <td>#${s.cvss_rank} -> #${s.aegis_rank} (${deltaStr})</td>
      </tr>
    `;
  }).join('') || '<tr><td colspan="7">No open findings to benchmark yet.</td></tr>';
}

function renderFindings(findings) {
  window.__AEGIS_FINDINGS = findings;
  $('findingsTableBody').innerHTML = findings.map((f) => `
    <tr>
      <td>${prioBadge(f.aegis_priority)}</td>
      <td><strong>${f.aegis_score}</strong>/100</td>
      <td>
        <div><strong>${esc(f.title)}</strong></div>
        <div class="kpi-sub">${esc(f.asset)} · ${esc(f.location || f.category)}</div>
      </td>
      <td>
        CVSS ${f.cvss} · EPSS ${Math.round(f.epss * 100)}%
        ${f.kev ? '<span class="badge badge-kev">CISA KEV</span>' : ''}
        ${f.internet_facing ? '<span class="badge badge-p1">Internet</span>' : '<span class="badge badge-muted">Internal</span>'}
        ${f.code_reachable ? '<span class="badge badge-ok">Reachable</span>' : '<span class="badge badge-muted">Dead Code</span>'}
      </td>
      <td>${f.sources.map((s) => `<span class="badge badge-muted">${esc(s)}</span>`).join('')} (${f.duplicate_occurrences}x)</td>
      <td><span class="badge ${f.status === 'verified' ? 'badge-ok' : 'badge-muted'}">${esc(f.status)}</span></td>
      <td>
        <button class="btn btn-sm btn-ghost" onclick="inspectFinding('${f.id}')">Explain</button>
        <button class="btn btn-sm btn-primary" onclick="proposeRemediation('${f.id}')">Auto-Fix</button>
        <button class="btn btn-sm btn-ghost" onclick="markFalsePositive('${f.id}')">FP</button>
      </td>
    </tr>
  `).join('') || '<tr><td colspan="7">No findings yet. Seed the demo or launch a scan.</td></tr>';
}

window.inspectFinding = function inspectFinding(id) {
  const f = (window.__AEGIS_FINDINGS || []).find((x) => x.id === id);
  if (!f) return;
  $('detailTitle').textContent = `${f.title} (${f.aegis_score}/100 · ${f.aegis_priority})`;
  $('detailRationale').textContent = f.rationale;
  $('detailFactors').textContent = JSON.stringify({
    cves: f.cves,
    cwe: f.cwe,
    factors: f.factors,
    sources: f.sources,
    prompt_injection_flags: f.prompt_injection_flags,
  }, null, 2);
  $('findingDetailCard').classList.remove('hidden');
};

window.proposeRemediation = async function proposeRemediation(findingId) {
  try {
    const rem = await api(`/_api/v3/aegis/findings/${findingId}/remediate`, { method: 'POST', body: '{}' });
    showToast(`Proposed fix ${rem.id} (${rem.validation.status}). Switch to Remediation & Verification tab to approve & verify.`);
    await refreshAll();
    switchTab('remediations');
  } catch (err) {
    showToast(err.message, true);
  }
};

window.markFalsePositive = async function markFalsePositive(findingId) {
  try {
    await api(`/_api/v3/aegis/findings/${findingId}/triage`, {
      method: 'PATCH',
      body: JSON.stringify({ false_positive: true }),
    });
    showToast('Finding marked False Positive and closed.');
    await refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
};

function renderRemediations(rems) {
  $('remediationsList').innerHTML = rems.map((r) => `
    <div class="rem-card">
      <div class="rem-head">
        <div>
          <strong>${esc(r.summary)}</strong>
          <div class="kpi-sub">ID: ${r.id} · Branch: ${esc(r.pr_draft?.branch || '')} · Proposed by: ${esc(r.proposed_by)}</div>
        </div>
        <div>
          <span class="badge ${r.validation?.passed ? 'badge-ok' : 'badge-p0'}">Tests: ${esc(r.validation?.status)}</span>
          <span class="badge badge-p2">${esc(r.status)}</span>
        </div>
      </div>
      <pre class="code-box">${esc(r.patch_diff || '')}</pre>
      ${r.verification ? `<p class="rationale-box">Verification (${esc(r.verification.method)}): ${esc(r.verification.message)}</p>` : ''}
      <div class="rem-actions">
        ${r.status === 'pending_approval' ? `<button class="btn btn-sm btn-primary" onclick="remAction('${r.id}','approve')">Approve Fix (Human Gate)</button>` : ''}
        ${r.status === 'pending_approval' ? `<button class="btn btn-sm btn-danger" onclick="remAction('${r.id}','reject')">Reject</button>` : ''}
        ${r.status === 'approved' ? `<button class="btn btn-sm btn-warn" onclick="remAction('${r.id}','apply')">Apply Patch + Snapshot</button>` : ''}
        ${r.status === 'applied' ? `<button class="btn btn-sm btn-success" onclick="remAction('${r.id}','verify')">Verify via Rescan</button>` : ''}
        ${(r.status === 'applied' || r.status === 'verified') ? `<button class="btn btn-sm btn-danger" onclick="remAction('${r.id}','rollback')">Rollback</button>` : ''}
      </div>
    </div>
  `).join('') || '<p class="panel-desc">No remediation proposals yet. Click "Auto-Fix" on any finding.</p>';
}

window.remAction = async function remAction(remId, action) {
  try {
    const res = await api(`/_api/v3/aegis/remediations/${remId}/${action}`, { method: 'POST', body: '{}' });
    showToast(`Remediation ${remId}: status is now "${res.status}".`);
    await refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
};

function renderScans(scans) {
  $('scansTableBody').innerHTML = scans.map((s) => `
    <tr>
      <td>${esc(s.id)}</td>
      <td>${esc(s.workspace)}</td>
      <td>${s.raw_count}</td>
      <td>${s.deduplicated_count}</td>
      <td>${s.duplicates_eliminated}</td>
      <td>${esc(s.created_by)}</td>
      <td>${esc(s.created_at.slice(0, 19).replace('T', ' '))}</td>
    </tr>
  `).join('') || '<tr><td colspan="7">No scans recorded yet.</td></tr>';
}

function renderAudit(audit) {
  $('auditStatusPill').textContent = audit.chain_valid ? 'SHA-256 Chain VALID' : 'Chain TAMPERED';
  $('auditTableBody').innerHTML = (audit.entries || []).map((e) => `
    <tr>
      <td>${e.seq}</td>
      <td>${esc(e.timestamp.slice(0, 19).replace('T', ' '))}</td>
      <td>${esc(e.actor)} (${esc(e.role)})</td>
      <td><strong>${esc(e.action)}</strong></td>
      <td>${esc(e.target_type)}:${esc(e.target_id)}</td>
      <td><code>${esc(JSON.stringify(e.details))}</code></td>
      <td><code>${esc(e.entry_hash.slice(0, 14))}...</code></td>
    </tr>
  `).join('') || '<tr><td colspan="7">No audit events yet.</td></tr>';
}

function switchTab(name) {
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.dataset.tab === name));
  document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${name}`));
}

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

$('btnCloseDetail').addEventListener('click', () => $('findingDetailCard').classList.add('hidden'));
$('findingStatusFilter').addEventListener('change', refreshAll);
$('workspaceInput').addEventListener('change', refreshAll);

$('btnSeedDemo').addEventListener('click', async () => {
  try {
    const res = await api('/_api/v3/aegis/demo', {
      method: 'POST',
      body: JSON.stringify({ workspace: getWorkspace() }),
    });
    showToast(`Demo scan complete: ${res.raw_count} raw -> ${res.deduplicated_count} unique (${res.duplicates_eliminated} duplicates removed).`);
    await refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
});

$('btnExportSarif').addEventListener('click', async () => {
  try {
    const sarif = await api(`/_api/v3/aegis/export/sarif?workspace=${encodeURIComponent(getWorkspace())}`);
    const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `aegis-${getWorkspace()}.sarif.json`;
    a.click();
    showToast('Exported SARIF 2.1.0 report.');
  } catch (err) {
    showToast(err.message, true);
  }
});

$('scanForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    const portsRaw = $('scanPorts').value.trim();
    const ports = portsRaw ? portsRaw.split(',').map((p) => parseInt(p.trim(), 10)).filter(Boolean) : null;
    const extRaw = $('scanExternalJson').value.trim();
    const extJson = extRaw ? JSON.parse(extRaw) : null;
    const res = await api('/_api/v3/aegis/scans', {
      method: 'POST',
      body: JSON.stringify({
        workspace: getWorkspace(),
        project_path: $('scanProjectPath').value.trim() || null,
        web_url: $('scanWebUrl').value.trim() || null,
        network_host: $('scanNetworkHost').value.trim() || null,
        network_ports: ports,
        external_payload: extJson,
        asset_context: {
          internet_facing: $('scanInternetFacing').checked,
          business_criticality: $('scanCriticality').value,
        },
      }),
    });
    showToast(`Scan ${res.scan_id} finished: ${res.deduplicated_count} unique findings.`);
    await refreshAll();
    switchTab('findings');
  } catch (err) {
    showToast(err.message, true);
  }
});

document.querySelectorAll('.chip').forEach((chip) => {
  chip.addEventListener('click', () => {
    $('nlqInput').value = chip.dataset.q;
    $('nlqForm').requestSubmit();
  });
});

$('nlqForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    const res = await api('/_api/v3/aegis/nlq', {
      method: 'POST',
      body: JSON.stringify({ workspace: getWorkspace(), question: $('nlqInput').value }),
    });
    $('nlqAnswer').textContent = res.answer;
    $('nlqFilter').textContent = JSON.stringify(res.faraday_filter_json, null, 2);
    $('nlqMatchedCount').textContent = res.matched_count;
    $('nlqMatches').innerHTML = (res.matched_findings || []).map(
      (f) => `<li>${prioBadge(f.aegis_priority)} <strong>${esc(f.title)}</strong> (${f.aegis_score}/100)</li>`
    ).join('') || '<li>No specific findings matched.</li>';
    $('nlqResult').classList.remove('hidden');
  } catch (err) {
    showToast(err.message, true);
  }
});

refreshAll();
