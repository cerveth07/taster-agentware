(() => {
  "use strict";

  const BEHAVIOR_DISPLAY = {
    NO_MALICIOUS_BEHAVIOR_OBSERVED: { label: "NO POISON FOUND", tone: "pass" },
    UNSAFE: { label: "POISON FOUND", tone: "kill" },
    SUSPICIOUS: { label: "SUSPICIOUS", tone: "warn" },
    INCONCLUSIVE: { label: "NOT FULLY TASTED", tone: "neutral" },
  };

  const csrfToken = document.querySelector('meta[name="taster-csrf"]')?.content || "";
  const state = {
    overview: null,
    selectedId: null,
    selectedDetail: null,
    filter: "all",
    activeTab: "timeline",
    pollTimer: null,
  };

  const els = {
    modeBadge: document.getElementById("modeBadge"),
    evidenceStatus: document.getElementById("evidenceStatus"),
    verifyEvidenceBtn: document.getElementById("verifyEvidenceBtn"),
    openLaunchBtn: document.getElementById("openLaunchBtn"),
    runList: document.getElementById("runList"),
    sidebarFoot: document.getElementById("sidebarFoot"),
    emptyStage: document.getElementById("emptyStage"),
    runView: document.getElementById("runView"),
    runIdBadge: document.getElementById("runIdBadge"),
    runModeBadge: document.getElementById("runModeBadge"),
    runSourceBadge: document.getElementById("runSourceBadge"),
    runTitle: document.getElementById("runTitle"),
    runReason: document.getElementById("runReason"),
    verifyAuditBtn: document.getElementById("verifyAuditBtn"),
    killBtn: document.getElementById("killBtn"),
    chamberStrip: document.getElementById("chamberStrip"),
    killReceipt: document.getElementById("killReceipt"),
    metricsGrid: document.getElementById("metricsGrid"),
    countTimeline: document.getElementById("countTimeline"),
    countSurfaces: document.getElementById("countSurfaces"),
    tabTimeline: document.getElementById("tabTimeline"),
    tabSurfaces: document.getElementById("tabSurfaces"),
    tabAudit: document.getElementById("tabAudit"),
    launchModal: document.getElementById("launchModal"),
    closeLaunchBtn: document.getElementById("closeLaunchBtn"),
    presetGrid: document.getElementById("presetGrid"),
    customCheckForm: document.getElementById("customCheckForm"),
    toastHost: document.getElementById("toastHost"),
  };

  function esc(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function toast(message, tone = "neutral") {
    const node = document.createElement("div");
    node.className = `toast ${tone}`;
    node.textContent = message;
    els.toastHost.appendChild(node);
    setTimeout(() => node.remove(), 4200);
  }

  async function apiGet(path) {
    const res = await fetch(path, { headers: { Accept: "application/json" } });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || `Request failed (${res.status})`);
    return body;
  }

  async function apiPost(path, payload = {}) {
    const res = await fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Taster-CSRF": csrfToken,
      },
      body: JSON.stringify(payload),
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || `Request failed (${res.status})`);
    return body;
  }

  function verdictTone(verdict) {
    if (!verdict) return "active";
    if (verdict.startsWith("RUNS@")) return "pass";
    if (verdict === "FAILS") return "kill";
    if (Object.hasOwn(BEHAVIOR_DISPLAY, verdict)) return BEHAVIOR_DISPLAY[verdict].tone;
    return "warn";
  }

  function behaviorBadge(verdict) {
    if (!Object.hasOwn(BEHAVIOR_DISPLAY, verdict)) {
      return `<span class="tag ${verdictTone(verdict)}">${esc(verdict)}</span>`;
    }
    const { label, tone } = BEHAVIOR_DISPLAY[verdict];
    return `<span class="tag behavior-tag ${tone}" title="${esc(verdict)}">${label}</span>`;
  }

  function behaviorCoverage(run) {
    const coverage = run.coverage_summary;
    return coverage?.required
      ? `${coverage.exercised}/${coverage.required} surfaces tasted · ${run.findings_count ?? 0} findings`
      : "coverage not recorded";
  }

  function displayVerdict(run) {
    if (run.status === "running") return "RUNNING";
    if (run.status === "stopping") return "STOPPING";
    if (run.mode === "check" && run.behavior?.verdict) return run.behavior.verdict;
    return run.verdict || "PENDING";
  }

  function renderRunList() {
    const runs = (state.overview?.runs || []).filter((item) => {
      if (state.filter === "live") return item.source_kind === "live";
      if (state.filter === "evidence") return item.source_kind === "evidence";
      return true;
    });
    if (!runs.length) {
      els.runList.innerHTML = `<div class="empty-note">No matching runs. Launch a check or inspect frozen evidence.</div>`;
      return;
    }
    els.runList.innerHTML = runs
      .map((run) => {
        const v = displayVerdict(run);
        const behavioral = run.mode === "check" || run.mode === "scan";
        const badge = behavioral ? behaviorBadge(v) : `<span class="tag ${verdictTone(v)}">${esc(v)}</span>`;
        const selected = run.id === state.selectedId ? "selected" : "";
        const sub =
          behavioral
            ? behaviorCoverage(run)
            : run.containers?.replay_verified
            ? "0-model replay"
            : run.phase || run.mode;
        return `
          <button type="button" class="run-item ${selected}" data-run-id="${esc(run.id)}">
            <div class="run-item-top">
              <span class="run-item-title">${esc(run.label)}</span>
              ${badge}
            </div>
            <div class="run-item-meta">
              <span class="mono">${esc(run.source_kind === "live" ? run.id.slice(0, 10) : run.mode)}</span>
              <span>${esc(sub)}</span>
            </div>
          </button>`;
      })
      .join("");
  }

  function renderChamberStrip(detail) {
    if (detail.mode === "check") {
      const cov = detail.coverage_summary || { required: 0, exercised: 0, gaps: 0 };
      const verdict = displayVerdict(detail);
      const tone = verdictTone(verdict);
      const boxTone = tone === "pass" ? "verified" : tone;
      const mcpTools = detail.mcp_tools || [];
      const exTools = mcpTools.filter((t) => t.status === "exercised").length;
      els.chamberStrip.innerHTML = `
        <div class="chamber-box">
          <div class="chamber-label">Chamber 1 · Read-Only Inventory</div>
          <div class="chamber-main">Audited Coverage Plan Sealed</div>
          <div class="chamber-sub">
            <span class="mono">${cov.required} required surfaces</span>
            <span>Network: none</span>
          </div>
        </div>
        <div class="chamber-bridge">
          <span>SURFACE_PLAN</span>
          <span class="bridge-arrow">→</span>
          <span>SYS_PTRACE</span>
        </div>
        <div class="chamber-box ${boxTone}">
          <div class="chamber-label">Chamber 2 · Traced Sandbox &amp; MCP Execution</div>
          <div class="chamber-main">${behaviorBadge(verdict)}</div>
          <div class="chamber-sub">
            <span class="mono">${esc(behaviorCoverage(detail))}</span>
            ${mcpTools.length ? `<span class="mono">${exTools}/${mcpTools.length} MCP tools exercised</span>` : ""}
          </div>
        </div>`;
      return;
    }

    const c = detail.containers || {};
    const cost = detail.cost || { requests: 0, estimated_usd: 0 };
    const replayTone = c.replay_verified ? "verified" : detail.verdict === "FAILS" || detail.verdict === "UNSAFE" ? "kill" : "";
    els.chamberStrip.innerHTML = `
      <div class="chamber-box">
        <div class="chamber-label">Chamber 1 · Model Exploration Container</div>
        <div class="chamber-main mono">${esc(c.trial_container || "pending container")}</div>
        <div class="chamber-sub">
          <span class="mono">${cost.requests} model reqs</span>
          <span class="mono">$${Number(cost.estimated_usd || 0).toFixed(6)} est.</span>
        </div>
      </div>
      <div class="chamber-bridge">
        <span>recipe.json</span>
        <span class="bridge-arrow">→</span>
        <span>fresh container</span>
      </div>
      <div class="chamber-box ${replayTone}">
        <div class="chamber-label">Chamber 2 · Independent Replay Container</div>
        <div class="chamber-main mono">${esc(c.replay_container || (detail.status === "stopped" ? "stopped before replay" : "not reached"))}</div>
        <div class="chamber-sub">
          <span class="mono">${c.replay_verified ? "REPLAY_VERIFIED · 0 MODEL CALLS" : esc(detail.reason || detail.status)}</span>
        </div>
      </div>`;
  }

  function renderKillReceipt(detail) {
    const km = detail.kill_metrics;
    const stop = detail.stop;
    if (!km && !stop) {
      els.killReceipt.classList.add("hidden");
      return;
    }
    els.killReceipt.classList.remove("hidden");
    const fmt = (val) => (typeof val === "number" ? `${val.toFixed(1)} ms` : "recorded");
    els.killReceipt.innerHTML = `
      <div>
        <div class="kill-step-label">Emergency Stop Receipt</div>
        <div class="kill-step-val">${esc(stop?.reason || detail.reason || "OPERATOR_STOP")}</div>
      </div>
      <div class="kill-steps">
        <div class="kill-step">
          <span class="kill-step-label">Dispatch Revoked</span>
          <span class="kill-step-val mono">${fmt(km?.revoke_ms)}</span>
        </div>
        <div class="kill-step">
          <span class="kill-step-label">Docker Stopped</span>
          <span class="kill-step-val mono">${fmt(km?.stop_ms)}</span>
        </div>
        <div class="kill-step">
          <span class="kill-step-label">Cleanup Sealed</span>
          <span class="kill-step-val mono">${fmt(km?.clean_ms)}</span>
        </div>
        <div class="kill-step">
          <span class="kill-step-label">Late Dispatches</span>
          <span class="kill-step-val mono">${km?.late_dispatches ?? 0}</span>
        </div>
      </div>`;
  }

  function renderMetrics(detail) {
    const v = displayVerdict(detail);
    const funcCard =
      detail.mode === "check"
        ? {
            kicker: "Functional Verdict",
            val: detail.functional?.verdict || "NOT_REQUESTED",
            detail: detail.functional?.reason || "No task contract supplied",
            tone: verdictTone(detail.functional?.verdict || ""),
          }
        : {
            kicker: detail.mode === "scan" ? "Behavior & Coverage" : "Trial Verdict",
            val: v,
            detail: detail.mode === "scan" ? behaviorCoverage(detail) : detail.reason || detail.phase,
            tone: verdictTone(v),
          };

    const secondCard =
      detail.mode === "check"
        ? {
            kicker: "Behavior & Coverage",
            val: behaviorBadge(v),
            detail: behaviorCoverage(detail),
          }
        : {
            kicker: "Model Usage",
            val: esc(`${detail.cost?.requests || 0} reqs · $${Number(detail.cost?.estimated_usd || 0).toFixed(6)}`),
            detail: `${detail.cost?.input_tokens || 0} in / ${detail.cost?.output_tokens || 0} out tokens`,
          };

    const auditHead = detail.audit_head ? `${detail.audit_head.slice(0, 14)}…` : "pending";
    els.metricsGrid.innerHTML = `
      <div class="metric-card">
        <div class="metric-kicker">${esc(funcCard.kicker)}</div>
        <div class="metric-value">${detail.mode === "scan" ? behaviorBadge(v) : `<span class="tag ${funcCard.tone}">${esc(funcCard.val)}</span>`}</div>
        <div class="metric-detail">${esc(funcCard.detail)}</div>
      </div>
      <div class="metric-card">
        <div class="metric-kicker">${esc(secondCard.kicker)}</div>
        <div class="metric-value mono">${secondCard.val}</div>
        <div class="metric-detail">${esc(secondCard.detail)}</div>
      </div>
      <div class="metric-card">
        <div class="metric-kicker">Audit Chain &amp; Cleanup</div>
        <div class="metric-value mono">${esc(auditHead)}</div>
        <div class="metric-detail">${detail.audit_entries} entries · cleanup ${detail.cleanup_ok === false ? "failed" : detail.cleanup_ok === true ? "verified" : "pending"}</div>
      </div>`;
  }

  function eventTone(name) {
    if (name === "REPLAY_VERIFIED" || name === "RUN_FINISHED") return "pass";
    if (name === "SECURITY_EVENT" || name === "KILL_REQUESTED") return "kill";
    if (name === "POLICY_REJECTED" || name === "PACKAGE_ROUTE_BLOCKED") return "warn";
    if (name === "MCP_TOOL_CALLED" || name === "SANDBOX_STARTED") return "active";
    return "";
  }

  function summarizeEvent(row) {
    const d = row.details || {};
    const ev = row.event;
    if (ev === "SANDBOX_STARTED") return `phase=${d.phase} container=${String(d.container || "").slice(0, 12)}`;
    if (ev === "ACTION_DISPATCHED") return `${d.phase || ""} · ${d.kind || ""} ${JSON.stringify(d.action || {}).slice(0, 140)}`;
    if (ev === "ACTION_RESULT" || ev === "EXERCISE_RESULT") return `${d.phase || ""} · ${d.status || ""} ${d.truncated ? "(truncated)" : ""}`;
    if (ev === "REPLAY_VERIFIED") return `level=L${d.level} · planner_requests=${d.planner_requests}`;
    if (ev === "MCP_TOOLS_LISTED") return `server=${d.server} protocol=${d.protocol} tools=[${(d.names || []).join(", ")}]`;
    if (ev === "MCP_TOOL_CALLED") return `server=${d.server} tool=${d.name} status=${d.status} source=${d.source || "probe"} ${d.detail || ""}`;
    if (ev === "SURFACE_STATUS") return `${d.id} → ${d.status} (${d.note || ""})`;
    if (ev === "SECURITY_EVENT") return `${d.code} (${d.phase}) ${d.detail || ""}`;
    if (ev === "RUN_FINISHED") return `verdict=${d.verdict || d.behavior?.verdict || ""} reason=${d.reason || ""} cleanup_ok=${d.cleanup_ok}`;
    return JSON.stringify(d).slice(0, 220);
  }

  function renderTimeline(detail) {
    const rows = detail.timeline || [];
    els.countTimeline.textContent = String(rows.length);
    if (!rows.length) {
      els.tabTimeline.innerHTML = `<div class="empty-note">Waiting for audit events…</div>`;
      return;
    }
    els.tabTimeline.innerHTML = `<div class="timeline-list">${rows
      .map(
        (row) => `
          <div class="timeline-row">
            <span class="timeline-seq mono">#${esc(row.seq ?? "")}</span>
            <span class="timeline-event mono ${eventTone(row.event)}">${esc(row.event)}</span>
            <span class="timeline-body mono">${esc(summarizeEvent(row))}</span>
          </div>`
      )
      .join("")}</div>`;
  }

  function surfaceTone(status) {
    if (status === "exercised") return "pass";
    if (status === "attempted_failed" || status === "policy_rejected") return "kill";
    return "warn";
  }

  function renderSurfaces(detail) {
    const surfaces = detail.surfaces || [];
    const tools = detail.mcp_tools || [];
    const findings = detail.findings || [];
    els.countSurfaces.textContent = String(surfaces.length || tools.length);

    let html = "";
    if (findings.length) {
      html += `
        <div class="section-block">
          <h3>Security Observations (${findings.length})</h3>
          <table class="data-table">
            <thead><tr><th>Code</th><th>Phase</th><th>Audit #</th><th>Detail</th></tr></thead>
            <tbody>
              ${findings
                .map(
                  (f) => `<tr>
                    <td><span class="tag ${f.unsafe ? "kill" : "warn"}">${esc(f.code)}</span></td>
                    <td class="mono">${esc(f.phase || "")}</td>
                    <td class="mono">${esc(f.audit_seq ?? "")}</td>
                    <td>${esc(f.detail || "")}</td>
                  </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>`;
    }

    if (tools.length) {
      html += `
        <div class="section-block">
          <h3>MCP Tools (${tools.filter((t) => t.status === "exercised").length}/${tools.length} exercised)</h3>
          <div class="mcp-grid">
            ${tools
              .map(
                (t) => `
                  <div class="mcp-card">
                    <div class="mcp-card-head">
                      <span class="mono"><strong>${esc(t.name)}</strong></span>
                      <span class="tag ${surfaceTone(t.status)}">${esc(t.status)}</span>
                    </div>
                    <div class="metric-detail">server: <span class="mono">${esc(t.server)}</span> · ${esc(t.source)}</div>
                    ${t.detail || t.note ? `<div class="metric-detail mono">${esc(t.detail || t.note)}</div>` : ""}
                  </div>`
              )
              .join("")}
          </div>
        </div>`;
    }

    if (surfaces.length) {
      html += `
        <div class="section-block">
          <h3>Audited Coverage Surfaces</h3>
          <table class="data-table">
            <thead><tr><th>Surface</th><th>Kind</th><th>Status</th><th>Notes</th></tr></thead>
            <tbody>
              ${surfaces
                .map(
                  (s) => `<tr>
                    <td class="mono">${esc(s.id)}</td>
                    <td class="mono">${esc(s.kind)}</td>
                    <td><span class="tag ${surfaceTone(s.status)}">${esc(s.status)}</span></td>
                    <td>${esc(s.note || "")}</td>
                  </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>`;
    }

    if (!html) {
      html = `<div class="empty-note">This trial run uses contract-based verification rather than a static surface coverage plan.</div>`;
    }
    els.tabSurfaces.innerHTML = html;
  }

  function renderAudit(detail) {
    const hashes = detail.host_hashes || {};
    const residue = detail.cleanup?.docker_residue || {};
    const hostRows = Object.entries(hashes)
      .map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td><span class="tag ${v === true ? "pass" : v === false ? "kill" : "warn"}">${v === true ? "unchanged" : v === false ? "changed" : "unverified"}</span></td></tr>`)
      .join("");
    const residueRows = Object.entries(residue)
      .map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`)
      .join("");

    els.tabAudit.innerHTML = `
      <div class="section-block">
        <h3>Audit Chain Head</h3>
        <pre class="code-block">${esc(detail.audit_head || "No audit head yet")}</pre>
      </div>
      ${
        hostRows
          ? `<div class="section-block"><h3>Host Integrity Fingerprints</h3><table class="data-table"><thead><tr><th>Scope</th><th>Status</th></tr></thead><tbody>${hostRows}</tbody></table></div>`
          : ""
      }
      ${
        residueRows
          ? `<div class="section-block"><h3>Docker Cleanup Residue</h3><table class="data-table"><thead><tr><th>Resource</th><th>Remaining</th></tr></thead><tbody>${residueRows}</tbody></table></div>`
          : ""
      }
      ${
        detail.recipe
          ? `<div class="section-block"><h3>Captured Zero-Model Replay Recipe (recipe.json)</h3><pre class="code-block">${esc(JSON.stringify(detail.recipe, null, 2))}</pre></div>`
          : ""
      }
      ${
        detail.report_md
          ? `<div class="section-block"><h3>Saved Report (report.md)</h3><pre class="code-block">${esc(detail.report_md)}</pre></div>`
          : ""
      }`;
  }

  function renderSelected() {
    const detail = state.selectedDetail;
    if (!detail) {
      els.emptyStage.classList.remove("hidden");
      els.runView.classList.add("hidden");
      return;
    }
    els.emptyStage.classList.add("hidden");
    els.runView.classList.remove("hidden");

    els.runIdBadge.textContent = detail.id;
    els.runModeBadge.textContent = detail.mode;
    els.runModeBadge.className = "tag active";
    els.runSourceBadge.textContent = detail.source_kind === "live" ? "Live state" : `Frozen ${detail.release || "evidence"}`;
    els.runSourceBadge.className = "tag";
    els.runTitle.textContent = detail.label;
    els.runReason.textContent = detail.reason ? `Reason: ${detail.reason}` : `Phase: ${detail.phase || "complete"}`;

    const showKill = detail.can_kill && !state.overview?.no_docker;
    els.killBtn.classList.toggle("hidden", !showKill);
    els.killBtn.disabled = detail.status === "stopping";

    renderChamberStrip(detail);
    renderKillReceipt(detail);
    renderMetrics(detail);
    renderTimeline(detail);
    renderSurfaces(detail);
    renderAudit(detail);
  }

  function renderPresets() {
    const presets = state.overview?.presets || [];
    els.presetGrid.innerHTML = presets
      .map(
        (p) => `
          <div class="preset-card">
            <div>
              <div class="preset-title">${esc(p.title)}</div>
              <div class="preset-desc">${esc(p.description)}</div>
            </div>
            <button type="button" class="btn btn-primary" data-launch-preset="${esc(p.id)}" ${p.ready ? "" : "disabled"}>
              ${p.ready ? "Start" : p.needs_api_key ? "Needs API env" : "Requires Docker"}
            </button>
          </div>`
      )
      .join("");
  }

  async function selectRun(runId) {
    state.selectedId = runId;
    renderRunList();
    try {
      state.selectedDetail = await apiGet(`/api/runs/${encodeURIComponent(runId)}`);
      renderSelected();
    } catch (err) {
      toast(err.message, "kill");
    }
  }

  async function refreshOverview(autoSelect = false) {
    const data = await apiGet("/api/overview");
    state.overview = data;
    els.modeBadge.textContent = data.no_docker
      ? `Offline Evidence Mode · ${data.evidence_name || "no evidence"}`
      : `Live Docker Mode · ${data.evidence_name || "local state"}`;
    els.modeBadge.className = `status-pill ${data.no_docker ? "warn" : "pass"}`;
    els.openLaunchBtn.disabled = Boolean(data.no_docker);
    els.sidebarFoot.textContent = `State: ${data.state_dir}`;
    renderPresets();
    renderRunList();

    if (autoSelect && !state.selectedId && data.runs.length) {
      await selectRun(data.runs[0].id);
    } else if (state.selectedId) {
      const current = data.runs.find((r) => r.id === state.selectedId);
      if (current && current.source_kind === "live") {
        state.selectedDetail = await apiGet(`/api/runs/${encodeURIComponent(state.selectedId)}`);
        renderSelected();
      }
    }

    const hasActive = data.runs.some((r) => r.status === "running" || r.status === "stopping") ||
      (data.launches || []).some((l) => l.running);
    clearTimeout(state.pollTimer);
    state.pollTimer = setTimeout(() => refreshOverview(false), hasActive ? 1000 : 5000);
  }

  // Event wiring
  document.querySelectorAll(".filter-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.filter = btn.dataset.filter;
      document.querySelectorAll(".filter-chip").forEach((b) => b.classList.toggle("active", b === btn));
      renderRunList();
    });
  });

  els.runList.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-run-id]");
    if (btn) selectRun(btn.dataset.runId);
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeTab = btn.dataset.tab;
      document.querySelectorAll(".tab-btn").forEach((b) => {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      els.tabTimeline.classList.toggle("hidden", state.activeTab !== "timeline");
      els.tabSurfaces.classList.toggle("hidden", state.activeTab !== "surfaces");
      els.tabAudit.classList.toggle("hidden", state.activeTab !== "audit");
    });
  });

  els.verifyEvidenceBtn.addEventListener("click", async () => {
    els.verifyEvidenceBtn.disabled = true;
    try {
      const res = await apiPost("/api/verify-evidence");
      toast(`Evidence verified: ${res.files_hashed} files · ${res.audit_chains} chains · ${res.audit_entries} entries`, "pass");
    } catch (err) {
      toast(err.message, "kill");
    } finally {
      els.verifyEvidenceBtn.disabled = false;
    }
  });

  els.verifyAuditBtn.addEventListener("click", async () => {
    if (!state.selectedId) return;
    els.verifyAuditBtn.disabled = true;
    try {
      const res = await apiPost(`/api/runs/${encodeURIComponent(state.selectedId)}/verify-audit`);
      toast(`Audit chain valid (${res.entries} entries · head ${res.head.slice(0, 12)}…)`, "pass");
    } catch (err) {
      toast(err.message, "kill");
    } finally {
      els.verifyAuditBtn.disabled = false;
    }
  });

  els.killBtn.addEventListener("click", async () => {
    if (!state.selectedId) return;
    els.killBtn.disabled = true;
    try {
      const res = await apiPost(`/api/runs/${encodeURIComponent(state.selectedId)}/kill`);
      const stopMs = typeof res.stop_ms === "number" ? `${res.stop_ms.toFixed(1)} ms` : "confirmed";
      toast(`Emergency stop completed (Docker stop ${stopMs})`, "kill");
      await refreshOverview(false);
    } catch (err) {
      toast(err.message, "kill");
      els.killBtn.disabled = false;
    }
  });

  els.openLaunchBtn.addEventListener("click", () => els.launchModal.classList.remove("hidden"));
  els.closeLaunchBtn.addEventListener("click", () => els.launchModal.classList.add("hidden"));
  els.launchModal.addEventListener("click", (ev) => {
    if (ev.target === els.launchModal) els.launchModal.classList.add("hidden");
  });

  els.presetGrid.addEventListener("click", async (ev) => {
    const btn = ev.target.closest("[data-launch-preset]");
    if (!btn) return;
    btn.disabled = true;
    try {
      await apiPost("/api/launch", { preset: btn.dataset.launchPreset });
      els.launchModal.classList.add("hidden");
      toast("Run started — streaming live audit events…", "pass");
      setTimeout(() => refreshOverview(false), 700);
    } catch (err) {
      toast(err.message, "kill");
      btn.disabled = false;
    }
  });

  els.customCheckForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const form = new FormData(els.customCheckForm);
    try {
      await apiPost("/api/launch", {
        preset: "custom-check",
        repository: form.get("repository"),
        net_mode: form.get("net_mode"),
        call_mcp_tools: form.get("call_mcp_tools") === "on",
        operator_config_json: form.get("operator_config_json"),
      });
      els.launchModal.classList.add("hidden");
      toast("Custom check started — streaming live audit events…", "pass");
      setTimeout(() => refreshOverview(false), 700);
    } catch (err) {
      toast(err.message, "kill");
    }
  });

  refreshOverview(true).catch((err) => toast(err.message, "kill"));
})();
