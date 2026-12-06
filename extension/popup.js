const STORAGE_SCANS_KEY = "scansByTab";

let activeTabId = null;

function formatPercent(value) {
  if (typeof value !== "number" || Number.isNaN(value)) {
    return "—";
  }
  return `${(value * 100).toFixed(1)}%`;
}

function formatTime(isoString) {
  if (!isoString) {
    return "—";
  }
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) {
    return "—";
  }
  return parsed.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatFeatureName(name) {
  if (!name) return "";
  if (name.startsWith("embedding_")) {
    return `Visual signal #${name.slice("embedding_".length)}`;
  }
  return name.replaceAll("_", " ");
}

function appendReasonRow(listEl, labelText, badgeText, badgeClass) {
  const li = document.createElement("li");
  const nameSpan = document.createElement("span");
  nameSpan.className = "signal-name";
  nameSpan.textContent = labelText;

  const badgeSpan = document.createElement("span");
  badgeSpan.className = `signal-badge ${badgeClass}`;
  badgeSpan.textContent = badgeText;

  li.appendChild(nameSpan);
  li.appendChild(badgeSpan);
  listEl.appendChild(li);
}

function renderBreakdown(breakdown) {
  const card = document.getElementById("breakdown-card");
  const grid = document.getElementById("breakdown-grid");
  if (!card || !grid) return;
  if (!breakdown) {
    card.classList.add("hidden");
    return;
  }
  grid.innerHTML = "";
  const items = [
    ["URL", breakdown.url],
    ["DOM", breakdown.dom],
    ["Visual", breakdown.visual],
    ["Brand", breakdown.brand],
    ["Behavior", breakdown.behavior],
    ["Credential", breakdown.credential],
  ];
  for (const [label, val] of items) {
    const pct = Math.round((typeof val === "number" ? val : 0) * 100);
    const cell = document.createElement("div");
    cell.className = "breakdown-item";

    const head = document.createElement("div");
    head.className = "breakdown-head";
    const nameSpan = document.createElement("span");
    nameSpan.textContent = label;
    const pctSpan = document.createElement("strong");
    pctSpan.textContent = `${pct}%`;
    head.appendChild(nameSpan);
    head.appendChild(pctSpan);

    const bar = document.createElement("div");
    bar.className = "breakdown-track";
    const fill = document.createElement("div");
    fill.className = `breakdown-fill ${pct >= 65 ? "fill-danger" : pct >= 35 ? "fill-warning" : "fill-safe"}`;
    fill.style.width = `${Math.max(4, pct)}%`;
    bar.appendChild(fill);

    cell.appendChild(head);
    cell.appendChild(bar);
    grid.appendChild(cell);
  }
  card.classList.remove("hidden");
}

function renderState(state) {
  const statusBadge = document.getElementById("status-badge");
  const monitorPill = document.getElementById("monitor-pill");
  const siteTitle = document.getElementById("site-title");
  const siteUrl = document.getElementById("site-url");
  const brandRow = document.getElementById("brand-row");
  const brandPill = document.getElementById("brand-pill");
  const visualSimPill = document.getElementById("visual-sim-pill");
  const verdictCard = document.getElementById("verdict-card");
  const predictionLabel = document.getElementById("prediction-label");
  const confidenceValue = document.getElementById("confidence-value");
  const riskScoreValue = document.getElementById("risk-score-value");
  const riskFill = document.getElementById("risk-fill");
  const riskTrack = document.querySelector(".risk-track");
  const verdictNote = document.getElementById("verdict-note");
  const lastScanTime = document.getElementById("last-scan-time");
  const scanCountValue = document.getElementById("scan-count-value");
  const statForms = document.getElementById("stat-forms");
  const statLinks = document.getElementById("stat-links");
  const statScripts = document.getElementById("stat-scripts");
  const statImages = document.getElementById("stat-images");
  const signalsCard = document.getElementById("signals-card");
  const signalsList = document.getElementById("signals-list");
  const rescanBtn = document.getElementById("rescan-btn");

  verdictCard.className = "card verdict-card";
  statusBadge.className = "status-pill";
  riskFill.className = "risk-fill";

  if (!state) {
    siteTitle.textContent = "Waiting for scan…";
    siteUrl.textContent = "—";
    brandRow.classList.add("hidden");
    predictionLabel.textContent = "Initializing";
    confidenceValue.textContent = "—";
    riskScoreValue.textContent = "—";
    riskFill.style.width = "0%";
    lastScanTime.textContent = "—";
    scanCountValue.textContent = "0";
    monitorPill.textContent = "Observer Ready";
    statusBadge.textContent = "Ready";
    statusBadge.classList.add("status-neutral");
    signalsCard.classList.add("hidden");
    renderBreakdown(null);
    return;
  }

  siteTitle.textContent = state.title || state.hostname || "Current Tab";
  siteUrl.textContent = state.url || "—";
  siteUrl.title = state.url || "";
  lastScanTime.textContent = formatTime(state.last_scan_time);
  const latencyLabel =
    typeof state.latency_ms === "number" && state.latency_ms > 0
      ? ` · ${Math.round(state.latency_ms)}ms`
      : "";
  scanCountValue.textContent = `${state.scan_count ?? 0}${latencyLabel}`;

  if (state.detected_brand || (state.visual_similarity_score ?? 0) > 0) {
    brandRow.classList.remove("hidden");
    brandPill.textContent = state.detected_brand
      ? `Brand: ${state.detected_brand}${state.brand_impersonation ? " (Mismatch)" : " (Verified)"}`
      : "Brand: None";
    brandPill.className = `brand-pill ${state.brand_impersonation ? "brand-danger" : "brand-neutral"}`;
    const simPct = Math.round((state.visual_similarity_score || 0) * 100);
    visualSimPill.textContent = `Visual Sim: ${simPct}%`;
  } else {
    brandRow.classList.add("hidden");
  }

  if (state.status === "unsupported") {
    monitorPill.textContent = "Internal Page";
  } else if (state.cache_hit) {
    monitorPill.textContent = "Cached · Live AI";
  } else if (state.monitoring_active) {
    monitorPill.textContent = "Live AI Guard";
  } else {
    monitorPill.textContent = "Observer Active";
  }

  const stats = state.page_stats || {};
  statForms.textContent = stats.forms ?? "—";
  statLinks.textContent = stats.links ?? "—";
  statScripts.textContent = stats.scripts_count ?? "—";
  statImages.textContent = stats.images_count ?? "—";

  if (state.status === "scanning" || state.status === "pending") {
    statusBadge.textContent = "Scanning";
    statusBadge.classList.add("status-scanning");
    predictionLabel.textContent = "Analyzing…";
    confidenceValue.textContent = "—";
    riskScoreValue.textContent = "—";
    riskFill.style.width = "15%";
    verdictNote.textContent =
      state.trigger_reason && state.trigger_reason !== "initial_load"
        ? `Re-scanning after ${state.trigger_reason.replaceAll("_", " ")}…`
        : "Running URL, DOM, OpenCLIP, OCR, behavior, and SHAP fusion.";
    rescanBtn.disabled = true;
    signalsCard.classList.add("hidden");
    renderBreakdown(null);
    return;
  }

  rescanBtn.disabled = state.status === "unsupported";

  if (state.status === "unsupported") {
    statusBadge.textContent = "Skipped";
    statusBadge.classList.add("status-neutral");
    predictionLabel.textContent = "Browser Page";
    confidenceValue.textContent = "—";
    riskScoreValue.textContent = "—";
    riskFill.style.width = "0%";
    verdictNote.textContent = "Internal browser pages are not scanned.";
    signalsCard.classList.add("hidden");
    renderBreakdown(null);
    return;
  }

  if (state.status === "offline" || state.status === "error") {
    const errorMessage =
      state.error ||
      (state.status === "offline"
        ? "Could not reach PhishSense backend (:80 or :8000)."
        : "Unknown scan error");
    console.error("[PhishSense][Popup] Tab scan failed:", {
      tabId: activeTabId,
      status: state.status,
      url: state.url,
      error: errorMessage,
      error_detail: state.error_detail,
    });
    statusBadge.textContent = state.status === "offline" ? "Offline" : "Error";
    statusBadge.classList.add("status-offline");
    verdictCard.classList.add("verdict-offline");
    predictionLabel.textContent =
      state.status === "offline" ? "Backend Offline" : "Scan Error";
    confidenceValue.textContent = "—";
    riskScoreValue.textContent = "—";
    riskFill.style.width = "0%";
    verdictNote.textContent =
      state.status === "offline"
        ? `Offline — ${errorMessage}`
        : `Error: ${errorMessage}`;
    signalsCard.classList.add("hidden");
    renderBreakdown(null);
    return;
  }

  const verdict = state.prediction || "safe";
  const riskPct = Math.round((state.risk_score || 0) * 100);
  confidenceValue.textContent = formatPercent(state.confidence);
  riskScoreValue.textContent = `${riskPct}%`;
  riskFill.style.width = `${Math.max(4, riskPct)}%`;
  riskTrack.setAttribute("aria-valuenow", String(riskPct));

  if (verdict === "phishing") {
    statusBadge.textContent = "Phishing";
    statusBadge.classList.add("status-danger");
    verdictCard.classList.add("verdict-danger");
    riskFill.classList.add("fill-danger");
    predictionLabel.textContent = "Phishing";
    verdictNote.textContent =
      (state.reasons || [])[0] || "Critical phishing threat detected across AI modalities.";
  } else if (verdict === "suspicious") {
    statusBadge.textContent = "Suspicious";
    statusBadge.classList.add("status-warning");
    verdictCard.classList.add("verdict-warning");
    riskFill.classList.add("fill-warning");
    predictionLabel.textContent = "Suspicious";
    verdictNote.textContent =
      (state.reasons || [])[0] || "Suspicious risk signals detected. Inspect this page carefully.";
  } else {
    statusBadge.textContent = "Safe";
    statusBadge.classList.add("status-safe");
    verdictCard.classList.add("verdict-safe");
    riskFill.classList.add("fill-safe");
    predictionLabel.textContent = "Safe";
    verdictNote.textContent = "Multi-modal AI monitoring active — no threats detected.";
  }

  renderBreakdown(state.score_breakdown);

  signalsList.innerHTML = "";
  const shown = new Set();
  const explicitReasons = (state.reasons || []).slice(0, 4);
  for (const reason of explicitReasons) {
    if (!reason || shown.has(reason)) continue;
    shown.add(reason);
    const isShapDetail = /\([+-]\d+\.\d+\)$/.test(reason);
    if (!isShapDetail) {
      appendReasonRow(signalsList, reason, "AI Signal", "sig-risk");
    }
  }

  const contributions = (state.top_feature_contributions || []).slice(0, 4);
  for (const item of contributions) {
    const towardRisk = item.direction === "toward_phishing";
    const sign = item.shap_value >= 0 ? "+" : "";
    appendReasonRow(
      signalsList,
      formatFeatureName(item.feature),
      `${towardRisk ? "Risk" : "Safe"} (${sign}${item.shap_value.toFixed(2)})`,
      towardRisk ? "sig-risk" : "sig-safe"
    );
  }

  if (signalsList.children.length > 0) {
    signalsCard.classList.remove("hidden");
  } else {
    signalsCard.classList.add("hidden");
  }
}

function renderTimeline(events) {
  const listEl = document.getElementById("timeline-list");
  if (globalThis.PhishSenseTimeline) {
    globalThis.PhishSenseTimeline.renderTimelineList(listEl, events);
  }
}

async function triggerRescan(tabId) {
  try {
    console.info("[PhishSense][Popup] Requesting immediate rescan for tab", tabId);
    await chrome.runtime.sendMessage({
      type: "RESCAN_ACTIVE_TAB",
      tabId,
    });
  } catch (err) {
    console.error("[PhishSense][Popup] Failed to trigger rescan:", err);
    renderState({
      status: "error",
      url: "",
      title: "Extension Communication Error",
      error: err instanceof Error ? err.message : String(err),
      last_scan_time: new Date().toISOString(),
    });
  }
}

async function loadActiveTabState() {
  try {
    const requestedTabId = Number(
      new URLSearchParams(window.location.search).get("tabId") || ""
    );
    let activeTab = null;
    if (Number.isInteger(requestedTabId) && requestedTabId > 0) {
      activeTab = await chrome.tabs.get(requestedTabId);
    } else {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      activeTab = tabs[0] || null;
    }
    if (!activeTab || typeof activeTab.id !== "number") {
      throw new Error("No active browser tab found");
    }
    activeTabId = activeTab.id;

    const timelineKey =
      globalThis.PhishSenseTimeline?.STORAGE_TIMELINE_KEY || "timelineByTab";
    const result = await chrome.storage.local.get([STORAGE_SCANS_KEY, timelineKey]);
    const scans = result[STORAGE_SCANS_KEY] || {};
    const timelines = result[timelineKey] || {};
    const state = scans[String(activeTabId)];
    renderTimeline(timelines[String(activeTabId)] || []);

    console.info("[PhishSense][Popup] Loaded active tab state", {
      tabId: activeTabId,
      url: activeTab.url,
      status: state?.status,
      error: state?.error,
    });

    if (!state) {
      renderState({
        status: "scanning",
        url: activeTab.url || "",
        title: activeTab.title || "",
        hostname: "",
        scan_count: 0,
        monitoring_active: true,
      });
      await triggerRescan(activeTabId);
    } else {
      renderState(state);
    }
  } catch (err) {
    console.error("[PhishSense][Popup] Failed to load active tab state:", err);
    renderState({
      status: "error",
      url: "",
      title: "Popup Initialization Error",
      error: err instanceof Error ? err.message : String(err),
      last_scan_time: new Date().toISOString(),
    });
  }
}

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local" || activeTabId == null) {
    return;
  }
  if (changes[STORAGE_SCANS_KEY]) {
    const updatedMap = changes[STORAGE_SCANS_KEY].newValue || {};
    if (updatedMap[String(activeTabId)]) {
      renderState(updatedMap[String(activeTabId)]);
    }
  }
  const timelineKey =
    globalThis.PhishSenseTimeline?.STORAGE_TIMELINE_KEY || "timelineByTab";
  if (changes[timelineKey]) {
    const updatedTimelines = changes[timelineKey].newValue || {};
    renderTimeline(updatedTimelines[String(activeTabId)] || []);
  }
});

chrome.runtime.onMessage.addListener((message) => {
  if (!message || message.tabId !== activeTabId) {
    return;
  }
  if (message.type === "SCAN_UPDATED" && message.state) {
    renderState(message.state);
  } else if (message.type === "TIMELINE_UPDATED" && message.events) {
    renderTimeline(message.events);
  }
});

document.addEventListener("DOMContentLoaded", () => {
  void loadActiveTabState();

  document.getElementById("rescan-btn").addEventListener("click", () => {
    if (activeTabId == null) return;
    void triggerRescan(activeTabId);
  });
});
