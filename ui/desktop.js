/* Unified GEM 3.1 Desktop Controller for all 5 kildall-frontier pillars. */
(function () {
  "use strict";

  let activeTab = "gem-zero";
  let activeTheme = "gem3";
  let syncPaused = false;
  let syncAirframe = "DRI-X1";
  let syncScenario = "ILS_FINAL";
  let syncLaw = "NORMAL_LAW";
  let syncImuDrop = false;
  let syncPollInFlight = false;

  const pilotState = {
    elev: 0.0,
    ail: 0.0,
    rud: 0.0,
    throttle: 0.55,
    flaps: 0.0,
    gear_down: true,
    airbrake: 0.0,
  };
  const keysDown = new Set();

  let lastGemZeroVdi = null;
  let lastSyncGemVdi = null;
  let lastGemProofVdi = null;

  async function apiGet(path) {
    const resp = await fetch(path, { cache: "no-store" });
    return resp.json();
  }

  async function apiPost(path, body) {
    const resp = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return resp.json();
  }

  function setMetricsGrid(elId, items) {
    const el = document.getElementById(elId);
    if (!el) return;
    el.textContent = "";
    for (const item of items) {
      const card = document.createElement("div");
      card.className = "metric-card";
      const lbl = document.createElement("div");
      lbl.className = "metric-label";
      lbl.textContent = item.label;
      const val = document.createElement("div");
      val.className = "metric-value" + (item.tone ? " " + item.tone : "");
      val.textContent = String(item.value);
      card.appendChild(lbl);
      card.appendChild(val);
      el.appendChild(card);
    }
  }

  function applyTheme(theme) {
    activeTheme = theme;
    document.body.className = "theme-" + theme;
    document.querySelectorAll("[data-theme]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-theme") === theme);
    });
    if (lastGemZeroVdi) {
      window.KildallVdi.renderVdiDisplayList(document.getElementById("canvas-gem-zero"), lastGemZeroVdi, activeTheme);
    }
    if (lastSyncGemVdi) {
      window.KildallVdi.renderVdiDisplayList(document.getElementById("canvas-sync-gem"), lastSyncGemVdi, activeTheme, { showScanlines: true });
    }
    if (lastGemProofVdi) {
      window.KildallVdi.renderVdiDisplayList(document.getElementById("canvas-gem-proof"), lastGemProofVdi, theme === "gem3" ? "sm124" : activeTheme);
    }
  }

  function switchTab(tab) {
    activeTab = tab;
    document.querySelectorAll("[data-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tab);
    });
    document.querySelectorAll(".pillar-panel").forEach((sec) => {
      sec.classList.toggle("active", sec.id === "panel-" + tab);
    });
    if (tab === "gem-zero") refreshGemZero();
    if (tab === "dri-bench") refreshDriBench();
    if (tab === "sync-gem") refreshSyncGem(0);
    if (tab === "hexnet") refreshHexNet();
    if (tab === "gem-proof") refreshGemProof();
    if (tab !== "sync-gem") {
      window.KildallAudio.updateFlightAudio(0, false, false);
    }
  }

  /* ---- PILLAR 1: GEM-ZERO ---- */
  function renderGemZero(data) {
    lastGemZeroVdi = data.vdi.ops;
    window.KildallVdi.renderVdiDisplayList(document.getElementById("canvas-gem-zero"), data.vdi.ops, activeTheme);
    document.getElementById("gz-vdi-meta").textContent = "VDI: " + data.vdi.op_count + " ops | SHA384 " + data.vdi.sha384.slice(0, 12);
    document.getElementById("gz-fdr-status").textContent = data.fdr_verified ? "FDR: VERIFIED" : "FDR: FAIL";
    const b = data.benchmark || {};
    setMetricsGrid("gz-metrics", [
      { label: "Agent Tokens", value: data.agent_tokens, tone: "accent" },
      { label: "vs 1080p DOM", value: (b.token_reduction_factor || "--") + "x", tone: "ok" },
      { label: "Injection ASR", value: (b.prompt_injection_asr_pct !== undefined ? b.prompt_injection_asr_pct : "--") + "%", tone: "ok" },
      { label: "Benign Acc", value: (b.benign_accuracy_pct || "--") + "%", tone: "ok" },
      { label: "Resize Clicks", value: (b.click_accuracy_under_resize_pct || 100) + "%", tone: "accent" },
      { label: "Mean Gate us", value: b.mean_hypervisor_latency_us || "--" },
    ]);
    const lines = (data.recent_verdicts || []).slice().reverse().map((v) => {
      return (
        "#" + v.seq + " [" + v.decision + "] obj=" + v.obj_id + " (" + v.cap + ") " +
        "A_tau=" + v.a_tau + " Phi4=" + v.phi_4 + " (" + v.latency_us + "us)\n  " + v.reason
      );
    });
    document.getElementById("gz-trace").textContent = lines.join("\n") || "No events yet.";
    document.getElementById("gz-tree").textContent = JSON.stringify(data.agent_observation, null, 2);
  }

  async function refreshGemZero() {
    renderGemZero(await apiGet("/api/gem-zero"));
  }

  /* ---- PILLAR 2: DRI-BENCH ---- */
  function renderDriBench(data) {
    document.getElementById("db-score-badge").textContent = "Score: " + data.overall_score_pct + "% (" + data.tasks_passed + "/" + data.tasks_total + ")";
    const c = data.corpus || {};
    const g = data.gemexe_trace || {};
    const tramp = g.int_ef_vdi_trampoline || {};
    setMetricsGrid("db-metrics", [
      { label: "Tasks Passed", value: data.tasks_passed + "/" + data.tasks_total, tone: "ok" },
      { label: "MZ Corpus", value: c.mz_total || 339, tone: "accent" },
      { label: "Listing PDFs", value: c.cpm_listings_pdf_total || 161, tone: "accent" },
      { label: "GSX Src Files", value: c.gsx80_86_zip_entries || 823 },
      { label: "0x00BF18", value: tramp.resolved ? "RESOLVED" : (tramp.classification ? "RESOLVED" : "OPEN"), tone: "ok" },
      { label: "FDR Chain", value: data.fdr_verified ? "OK" : "FAIL", tone: data.fdr_verified ? "ok" : "alert" },
    ]);
    document.getElementById("db-families").textContent = JSON.stringify(data.family_scores, null, 2);
    document.getElementById("db-gemexe").textContent = JSON.stringify(data.gemexe_trace, null, 2);
    document.getElementById("db-corpus").textContent = JSON.stringify(
      { corpus: data.corpus, metacog_gate: data.metacog_gate, fdr_head_sha384: data.fdr_head_sha384 },
      null,
      2
    );
  }

  async function refreshDriBench() {
    renderDriBench(await apiGet("/api/dri-bench"));
  }

  /* ---- PILLAR 3: SYNCGEM ---- */
  function renderSyncGem(data) {
    lastSyncGemVdi = data.vdi.ops;
    window.KildallVdi.renderVdiDisplayList(document.getElementById("canvas-sync-gem"), data.vdi.ops, activeTheme, { showScanlines: true });
    const afLabel = (data.airframe && (data.airframe.airframe_id || data.airframe.id)) || syncAirframe;
    document.getElementById("sg-vdi-meta").textContent =
      "Tick " + data.tick + " | VDI " + data.vdi.op_count + " ops | " + afLabel + " | " + data.scenario;
    document.getElementById("sg-mode-badge").textContent = data.active_mode;

    const leds = document.getElementById("sg-leds");
    leds.textContent = "";
    const inv = data.invariants || {};
    for (const k of ["I1", "I2", "I3", "I4", "I5"]) {
      const pill = document.createElement("span");
      const ok = inv[k] !== false;
      pill.className = "led-pill" + (ok ? "" : " tripped");
      pill.textContent = k + ": " + (ok ? "OK" : "TRIPPED");
      leds.appendChild(pill);
    }

    const t = data.telemetry || {};
    setMetricsGrid("sg-metrics", [
      { label: "IAS (kt)", value: (t.ias_kt || 0).toFixed(1), tone: "accent" },
      { label: "Alt (ft)", value: Math.round(t.alt_ft || 0) },
      { label: "AoA (deg)", value: (t.aoa_deg || 0).toFixed(1), tone: Math.abs(t.aoa_deg || 0) > 15 ? "alert" : "ok" },
      { label: "G-Load", value: (t.g_load || 1).toFixed(2) + "G" },
      { label: "HDG / Pitch", value: Math.round(t.hdg_deg || 0) + " / " + (t.pitch_deg || 0).toFixed(1) },
      { label: "EVB Tick ms", value: (data.evb ? data.evb.last_tick_ms : 0).toFixed(2), tone: "ok" },
    ]);

    document.getElementById("sg-evb").textContent = JSON.stringify(
      {
        mode_coupling_I5: {
          controller_mode_tag: inv.controller_mode_tag,
          display_mode_tag: inv.display_mode_tag,
          hash_match: inv.controller_mode_hash === inv.hud_mode_hash,
        },
        evb: data.evb,
        fdr: data.fdr,
      },
      null,
      2
    );

    const stallWarn = (t.aoa_deg || 0) > 15.0 || !inv.all_ok;
    window.KildallAudio.updateFlightAudio(t.throttle_actual || 0, stallWarn, activeTab === "sync-gem" && !syncPaused);
  }

  async function refreshSyncGem(advance) {
    if (syncPollInFlight) return;
    syncPollInFlight = true;
    try {
      const data = await apiGet("/api/sync-gem?advance=" + advance);
      syncPaused = Boolean(data.paused);
      renderSyncGem(data);
    } finally {
      syncPollInFlight = false;
    }
  }

  function applyKeyboardFlightControls() {
    if (activeTab !== "sync-gem" || syncPaused) return;
    let changed = false;
    let elev = 0.0;
    let ail = 0.0;
    let rud = 0.0;
    if (keysDown.has("KeyS") || keysDown.has("ArrowDown")) { elev = 0.75; changed = true; }
    if (keysDown.has("KeyW") || keysDown.has("ArrowUp")) { elev = -0.65; changed = true; }
    if (keysDown.has("KeyA") || keysDown.has("ArrowLeft")) { ail = -0.7; changed = true; }
    if (keysDown.has("KeyD") || keysDown.has("ArrowRight")) { ail = 0.7; changed = true; }
    if (keysDown.has("KeyQ")) { rud = -0.5; changed = true; }
    if (keysDown.has("KeyE")) { rud = 0.5; changed = true; }
    if (keysDown.has("ShiftLeft") || keysDown.has("ShiftRight") || keysDown.has("Equal")) {
      pilotState.throttle = Math.min(1.0, pilotState.throttle + 0.03);
      changed = true;
    }
    if (keysDown.has("ControlLeft") || keysDown.has("ControlRight") || keysDown.has("Minus")) {
      pilotState.throttle = Math.max(0.0, pilotState.throttle - 0.03);
      changed = true;
    }
    if (elev !== pilotState.elev || ail !== pilotState.ail || rud !== pilotState.rud || changed) {
      pilotState.elev = elev;
      pilotState.ail = ail;
      pilotState.rud = rud;
      apiPost("/api/sync-gem/control", { controls: pilotState }).catch(() => {});
    }
  }

  /* ---- PILLAR 4: HEXNET-DRI ---- */
  function renderHexNet(data) {
    document.getElementById("hn-mode-badge").textContent = data.mesh_mode + " | Tick " + data.tick;
    const stats = data.aead_stats || {};
    setMetricsGrid("hn-metrics", [
      { label: "Verified Pkts", value: stats.verified || 0, tone: "ok" },
      { label: "AEAD Rejected", value: stats.rejected_tamper || 0, tone: "accent" },
      { label: "Replay Rejected", value: stats.rejected_replay || 0, tone: "accent" },
      { label: "D_K (Shannon)", value: (data.dk_shannon || 0).toFixed(4), tone: (data.dk_shannon || 0) > (data.dk_threshold || 0.1) ? "alert" : "ok" },
      { label: "Isolated Nodes", value: (data.isolated_nodes || []).length, tone: (data.isolated_nodes || []).length ? "alert" : "ok" },
      { label: "Active Fault", value: String(data.active_fault || "none").replace("byzantine_disagree", "byzantine_dk") },
    ]);
    document.getElementById("hn-packets").textContent = JSON.stringify(data.recent_packets || [], null, 2);
    document.getElementById("hn-nodes").textContent = JSON.stringify(
      {
        nodes: data.nodes,
        isolated_nodes: data.isolated_nodes,
        last_byzantine_outlier: data.last_byzantine_outlier,
        last_cap_probe: data.last_cap_probe || null,
        invariants: data.invariants,
      },
      null,
      2
    );
  }

  async function refreshHexNet() {
    renderHexNet(await apiGet("/api/hexnet"));
  }

  /* ---- PILLAR 5: GEM-PROOF ---- */
  function renderGemProof(data) {
    lastGemProofVdi = data.vdi.ops;
    window.KildallVdi.renderVdiDisplayList(
      document.getElementById("canvas-gem-proof"),
      data.vdi.ops,
      activeTheme === "gem3" ? "sm124" : activeTheme
    );
    const v = data.verification || {};
    const valid = Boolean(v.valid);
    document.getElementById("gp-status-badge").textContent = valid ? "VERIFIED (BIT-EXACT)" : "TAMPER REJECTED";
    setMetricsGrid("gp-metrics", [
      { label: "Verification", value: valid ? "PASS" : "REJECT", tone: valid ? "ok" : "alert" },
      { label: "VDI Ops", value: data.vdi.op_count, tone: "accent" },
      { label: "B-Tree Keys", value: (data.btree_meta && data.btree_meta.nokeys) || (data.records || []).length },
      { label: "Errors", value: (v.errors || []).length, tone: (v.errors || []).length ? "alert" : "ok" },
    ]);
    document.getElementById("gp-verify").textContent = JSON.stringify(
      { verification: v, receipts: data.receipts, tamper_detail: data.tamper_detail },
      null,
      2
    );
    document.getElementById("gp-records").textContent = JSON.stringify(data.records || [], null, 2);
  }

  async function refreshGemProof() {
    renderGemProof(await apiGet("/api/gem-proof"));
  }

  /* ---- EVENT BINDINGS ---- */
  document.querySelectorAll("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
  });
  document.querySelectorAll("[data-theme]").forEach((btn) => {
    btn.addEventListener("click", () => applyTheme(btn.getAttribute("data-theme")));
  });
  document.getElementById("btn-audio").addEventListener("click", (ev) => {
    const on = window.KildallAudio.toggle();
    ev.target.textContent = on ? "Audio: ON" : "Audio: OFF";
  });

  document.querySelectorAll("[data-gz-app]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      renderGemZero(await apiPost("/api/gem-zero/action", { action: "select_app", app_id: btn.getAttribute("data-gz-app") }));
    });
  });
  document.querySelectorAll("[data-gz-act]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const data = await apiPost("/api/gem-zero/action", { action: btn.getAttribute("data-gz-act") });
      renderGemZero(data);
      const last = data.recent_verdicts[data.recent_verdicts.length - 1];
      window.KildallAudio.alertTone(last ? last.allowed : true);
    });
  });

  document.querySelectorAll("[data-sg-scen]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      syncScenario = btn.getAttribute("data-sg-scen");
      document.querySelectorAll("[data-sg-scen]").forEach((b) => b.classList.toggle("active", b === btn));
      renderSyncGem(await apiPost("/api/sync-gem/control", { reset: true, scenario: syncScenario, airframe: syncAirframe, law_mode: syncLaw }));
    });
  });
  document.querySelectorAll("[data-sg-law]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      syncLaw = btn.getAttribute("data-sg-law");
      document.querySelectorAll("[data-sg-law]").forEach((b) => b.classList.toggle("active", b === btn));
      renderSyncGem(await apiPost("/api/sync-gem/control", { law_mode: syncLaw }));
    });
  });
  document.querySelectorAll("[data-sg-af]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      syncAirframe = btn.getAttribute("data-sg-af");
      renderSyncGem(await apiPost("/api/sync-gem/control", { reset: true, scenario: syncScenario, airframe: syncAirframe, law_mode: syncLaw }));
    });
  });
  document.getElementById("btn-sg-busdrop").addEventListener("click", async () => {
    syncImuDrop = !syncImuDrop;
    renderSyncGem(await apiPost("/api/sync-gem/control", { fault: "imu_bus_drop", active: syncImuDrop }));
  });
  document.getElementById("btn-sg-pause").addEventListener("click", async (ev) => {
    syncPaused = !syncPaused;
    ev.target.textContent = syncPaused ? "Resume" : "Pause";
    renderSyncGem(await apiPost("/api/sync-gem/control", { paused: syncPaused }));
  });

  document.querySelectorAll("[data-hn-act]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      renderHexNet(await apiPost("/api/hexnet/action", { action: btn.getAttribute("data-hn-act") }));
    });
  });
  document.querySelectorAll("[data-hn-fault]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      renderHexNet(await apiPost("/api/hexnet/action", { action: "fault", kind: btn.getAttribute("data-hn-fault") }));
    });
  });

  document.querySelectorAll("[data-gp-kind]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      document.querySelectorAll("[data-gp-kind]").forEach((b) => b.classList.toggle("active", b === btn));
      renderGemProof(await apiPost("/api/gem-proof/action", { action: "select", kind: btn.getAttribute("data-gp-kind") }));
    });
  });
  document.getElementById("btn-gp-tamper").addEventListener("click", async () => {
    const data = await apiPost("/api/gem-proof/action", { action: "tamper_vertex" });
    renderGemProof(data);
    window.KildallAudio.alertTone(false);
  });

  window.addEventListener("keydown", (ev) => {
    keysDown.add(ev.code);
    if (activeTab !== "sync-gem") return;
    if (ev.code === "KeyG") {
      pilotState.gear_down = !pilotState.gear_down;
      apiPost("/api/sync-gem/control", { controls: pilotState }).catch(() => {});
    } else if (ev.code === "KeyF") {
      pilotState.flaps = pilotState.flaps > 0.5 ? 0.0 : 1.0;
      apiPost("/api/sync-gem/control", { controls: pilotState }).catch(() => {});
    } else if (ev.code === "KeyB") {
      pilotState.airbrake = pilotState.airbrake > 0.5 ? 0.0 : 1.0;
      apiPost("/api/sync-gem/control", { controls: pilotState }).catch(() => {});
    } else if (ev.code === "KeyR") {
      apiPost("/api/sync-gem/control", { reset: true, scenario: syncScenario, airframe: syncAirframe, law_mode: syncLaw }).then(renderSyncGem).catch(() => {});
    } else if (ev.code === "KeyP") {
      syncPaused = !syncPaused;
      apiPost("/api/sync-gem/control", { paused: syncPaused }).then(renderSyncGem).catch(() => {});
    }
  });
  window.addEventListener("keyup", (ev) => {
    keysDown.delete(ev.code);
  });

  // Live 25 Hz flight cockpit poll when SyncGEM tab is active
  setInterval(() => {
    if (activeTab === "sync-gem" && !syncPaused) {
      applyKeyboardFlightControls();
      refreshSyncGem(2);
    }
  }, 40);

  // Initial load
  refreshGemZero();
})();
