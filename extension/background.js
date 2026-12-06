importScripts("timeline.js");

const DEFAULT_API_CANDIDATES = [
  "http://127.0.0.1/api/v1",
  "http://127.0.0.1:8000/api/v1",
];
const STORAGE_SCANS_KEY = "scansByTab";
const SCAN_DEBOUNCE_MS = 2000;
const REQUEST_TIMEOUT_MS = 45000;
const MAX_CONCURRENT_SCANS = 2;
const RETRY_DELAY_MS = 900;
const RECONNECT_POLL_MS = 15000;

const lastScanByTab = new Map();
const scanCountByTab = new Map();
const activeControllersByTab = new Map();
const queuedScans = [];
const activeTabs = new Set();

let reconnectTimer = null;
let preferredApiBaseUrl = null;
const sessionId = `ext-${Date.now().toString(36)}`;

function isSupportedHttpUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function getHostname(rawUrl) {
  try {
    return new URL(rawUrl).hostname;
  } catch {
    return "";
  }
}

function hashFingerprint(url, pageData) {
  const html = pageData.html || "";
  const snippet = `${url}|${html.length}|${html.slice(0, 1024)}|${html.slice(-1024)}|${pageData.forms ?? 0}|${pageData.scripts_count ?? 0}`;
  let hash = 2166136261;
  for (let i = 0; i < snippet.length; i += 1) {
    hash ^= snippet.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16);
}

function formatTriggerLabel(triggerReason) {
  if (!triggerReason) return "DOM Changed";
  const map = {
    initial_load: "Page Loaded",
    dom_changed: "DOM Changed",
    login_form_injected: "Login Form Detected",
    script_injection: "Script Injection",
    iframe_injected: "Iframe Injected",
    hidden_element_revealed: "Hidden Element Revealed",
    dom_replacement: "Large DOM Change",
    spa_navigation: "SPA Navigation",
    manual: "Manual Rescan",
  };
  return map[triggerReason] || triggerReason.replaceAll("_", " ");
}

function formatVerdictLabel(verdict) {
  if (verdict === "phishing") return "Phishing";
  if (verdict === "suspicious") return "Suspicious";
  return "Safe";
}

async function getScanMap() {
  const result = await chrome.storage.local.get(STORAGE_SCANS_KEY);
  return result[STORAGE_SCANS_KEY] || {};
}

async function saveTabScanState(tabId, state) {
  const scans = await getScanMap();
  scans[String(tabId)] = state;
  await chrome.storage.local.set({ [STORAGE_SCANS_KEY]: scans });
  chrome.runtime.sendMessage({ type: "SCAN_UPDATED", tabId, state }).catch(() => {
    // Popup is not open; state is persisted in chrome.storage.local.
  });
}

async function removeTabScanState(tabId) {
  const scans = await getScanMap();
  if (Object.prototype.hasOwnProperty.call(scans, String(tabId))) {
    delete scans[String(tabId)];
    await chrome.storage.local.set({ [STORAGE_SCANS_KEY]: scans });
  }
  await globalThis.PhishSenseTimeline.removeTabTimeline(tabId);
}

async function appendAndBroadcastTimeline(tabId, entry) {
  const events = await globalThis.PhishSenseTimeline.appendTimelineEvent(tabId, entry);
  chrome.runtime
    .sendMessage({ type: "TIMELINE_UPDATED", tabId, events })
    .catch(() => {
      // Popup is not open; timeline is persisted in chrome.storage.local.
    });
  return events;
}

async function setBadge(tabId, status, verdict) {
  let text = "";
  let color = "#4268ec";

  if (status === "scanning") {
    text = "...";
    color = "#4268ec";
  } else if (status === "offline") {
    text = "OFF";
    color = "#64748b";
  } else if (status === "error") {
    text = "ERR";
    color = "#d84f61";
  } else if (status === "complete") {
    if (verdict === "phishing") {
      text = "PHSH";
      color = "#d84f61";
    } else if (verdict === "suspicious") {
      text = "WARN";
      color = "#d97706";
    } else {
      text = "OK";
      color = "#15976b";
    }
  }

  try {
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
  } catch (err) {
    console.warn("[PhishSense][Badge] Unable to update badge:", tabId, err?.message);
  }
}

async function collectPageDataFromTab(tabId, triggerReason) {
  try {
    const response = await chrome.tabs.sendMessage(tabId, {
      type: "COLLECT_PAGE_DATA",
      trigger_reason: triggerReason,
    });
    if (response && response.ok && response.data) {
      return response.data;
    }
    if (response && response.error) {
      throw new Error(response.error);
    }
  } catch (firstErr) {
    console.info(
      "[PhishSense][Content] Content script not yet active on tab",
      tabId,
      "injecting scripts:",
      firstErr?.message || firstErr
    );
  }

  await chrome.scripting.executeScript({
    target: { tabId },
    files: ["dom_monitor.js", "warning_overlay.js", "content.js"],
  });

  const retryResponse = await chrome.tabs.sendMessage(tabId, {
    type: "COLLECT_PAGE_DATA",
    trigger_reason: triggerReason,
  });
  if (!retryResponse || !retryResponse.ok || !retryResponse.data) {
    throw new Error(retryResponse?.error || "Could not extract webpage DOM");
  }
  return retryResponse.data;
}

async function captureTabScreenshot(windowId) {
  try {
    return await chrome.tabs.captureVisibleTab(windowId, { format: "png" });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.includes("MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND")) {
      console.warn("[PhishSense][Capture] Screenshot quota hit, retrying after 600ms");
      await new Promise((resolve) => setTimeout(resolve, 600));
      return await chrome.tabs.captureVisibleTab(windowId, { format: "png" });
    }
    throw new Error(`Screenshot capture failed: ${message}`);
  }
}

function getOrderedApiCandidates() {
  if (preferredApiBaseUrl && DEFAULT_API_CANDIDATES.includes(preferredApiBaseUrl)) {
    return [
      preferredApiBaseUrl,
      ...DEFAULT_API_CANDIDATES.filter((c) => c !== preferredApiBaseUrl),
    ];
  }
  return [...DEFAULT_API_CANDIDATES];
}

async function fetchWithTimeoutAndAbort(url, fetchOptions, externalSignal) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort("timeout"), REQUEST_TIMEOUT_MS);

  const onExternalAbort = () => controller.abort(externalSignal?.reason || "superseded");
  if (externalSignal) {
    if (externalSignal.aborted) {
      clearTimeout(timer);
      throw new DOMException("Aborted", "AbortError");
    }
    externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  }

  try {
    return await fetch(url, { ...fetchOptions, signal: controller.signal });
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
  }
}

function scheduleReconnectCheck() {
  if (reconnectTimer) {
    return;
  }
  reconnectTimer = setInterval(async () => {
    const candidates = getOrderedApiCandidates();
    for (const baseUrl of candidates) {
      try {
        const res = await fetchWithTimeoutAndAbort(`${baseUrl}/health/ready`, {
          method: "GET",
          headers: { Accept: "application/json" },
        });
        if (res.ok) {
          preferredApiBaseUrl = baseUrl;
          clearInterval(reconnectTimer);
          reconnectTimer = null;
          console.info("[PhishSense][Network] Backend reconnected:", baseUrl);
          const [activeTab] = await chrome.tabs.query({
            active: true,
            currentWindow: true,
          });
          if (activeTab && typeof activeTab.id === "number" && isSupportedHttpUrl(activeTab.url)) {
            void appendAndBroadcastTimeline(activeTab.id, {
              event_type: "Backend Reconnected",
              prediction: "monitoring",
              url: activeTab.url,
            });
            enqueueTabScan(activeTab.id, {
              force: true,
              priority: "immediate",
              triggerReason: "reconnected",
            });
          }
          return;
        }
      } catch (err) {
        console.debug("[PhishSense][Network] Reconnect probe failed:", baseUrl, err?.message);
      }
    }
  }, RECONNECT_POLL_MS);
}

async function sendToRealtimeBackend(payload, externalSignal) {
  const candidates = getOrderedApiCandidates();
  let lastNetworkError = null;

  for (const baseUrl of candidates) {
    const endpoint = `${baseUrl}/realtime/scan`;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (externalSignal?.aborted) {
        throw new DOMException("Aborted", "AbortError");
      }
      try {
        console.info("[PhishSense][Network] Outgoing POST", endpoint, {
          tab_id: payload.tab_id,
          url: payload.url,
          trigger_reason: payload.trigger_reason,
          html_length: payload.html.length,
          screenshot_length: payload.screenshot.length,
          attempt: attempt + 1,
        });

        const response = await fetchWithTimeoutAndAbort(
          endpoint,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Accept: "application/json",
            },
            body: JSON.stringify(payload),
          },
          externalSignal
        );

        console.info("[PhishSense][Network] Response received", {
          endpoint,
          status: response.status,
          ok: response.ok,
        });

        if (response.status === 429 || response.status >= 500) {
          if (attempt === 0) {
            const retryHeader = Number(response.headers.get("Retry-After") || "0");
            const waitMs = retryHeader > 0 ? Math.min(retryHeader * 1000, 2500) : RETRY_DELAY_MS;
            console.warn(
              `[PhishSense][Network] Transient HTTP ${response.status}; retrying in ${waitMs}ms`
            );
            await new Promise((resolve) => setTimeout(resolve, waitMs));
            continue;
          }
        }

        if (!response.ok) {
          let message = `Backend returned HTTP ${response.status}`;
          try {
            const errJson = await response.json();
            console.error("[PhishSense][API] Backend error JSON:", errJson);
            if (errJson?.error?.message) {
              message = errJson.error.message;
            } else if (errJson?.detail) {
              message =
                typeof errJson.detail === "string"
                  ? errJson.detail
                  : JSON.stringify(errJson.detail);
            }
          } catch {
            // Keep HTTP status fallback message.
          }
          const err = new Error(message);
          err.httpStatus = response.status;
          throw err;
        }

        const data = await response.json();
        preferredApiBaseUrl = baseUrl;
        if (reconnectTimer) {
          clearInterval(reconnectTimer);
          reconnectTimer = null;
        }
        console.info("[PhishSense][API] Scan response JSON", {
          url: data.url,
          prediction: data.prediction,
          risk_score: data.risk_score,
          confidence: data.confidence,
          cache_hit: data.cache_hit,
          scan_number: data.scan_number,
        });
        return { data, baseUrl };
      } catch (err) {
        if (err?.name === "AbortError" && externalSignal?.aborted) {
          throw err;
        }
        if (err && typeof err.httpStatus === "number") {
          throw err;
        }
        lastNetworkError = err;
        console.warn("[PhishSense][Network] Candidate failed", {
          endpoint,
          attempt: attempt + 1,
          error: err instanceof Error ? err.message : String(err),
        });
        // Move immediately to the next candidate on connection failure rather than sleeping.
        break;
      }
    }
  }

  scheduleReconnectCheck();
  const detail = lastNetworkError instanceof Error ? lastNetworkError.message : String(lastNetworkError);
  const offlineError = new Error(`Backend Offline (${detail})`);
  offlineError.isOffline = true;
  offlineError.cause = lastNetworkError;
  throw offlineError;
}

async function runTabScanJob(job) {
  const { tabId, force, triggerReason, telemetry } = job;

  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch (err) {
    console.debug("[PhishSense][Tab] Tab no longer exists:", tabId, err?.message);
    return;
  }

  if (!tab || !isSupportedHttpUrl(tab.url)) {
    await saveTabScanState(tabId, {
      status: "unsupported",
      url: tab?.url || "",
      title: tab?.title || "Browser Page",
      hostname: getHostname(tab?.url || ""),
    });
    await setBadge(tabId, "unsupported", null);
    return;
  }

  if (!tab.active) {
    await saveTabScanState(tabId, {
      status: "pending",
      url: tab.url,
      title: tab.title || tab.url,
      hostname: getHostname(tab.url),
      scan_count: scanCountByTab.get(tabId) || 0,
    });
    return;
  }

  const controller = new AbortController();
  const priorController = activeControllersByTab.get(tabId);
  if (priorController) {
    priorController.abort("superseded");
  }
  activeControllersByTab.set(tabId, controller);

  try {
    console.info("[PhishSense][Scan] Starting tab scan", {
      tabId,
      url: tab.url,
      triggerReason,
      force,
    });

    const pageData = await collectPageDataFromTab(tabId, triggerReason);
    const activeUrl = pageData.url || tab.url;
    const fingerprint = hashFingerprint(activeUrl, pageData);
    const now = Date.now();
    const previous = lastScanByTab.get(tabId);

    const hasHighTelemetry =
      telemetry && (telemetry.severity === "high" || telemetry.severity === "critical");

    if (
      !force &&
      !hasHighTelemetry &&
      previous &&
      previous.url === activeUrl &&
      previous.fingerprint === fingerprint &&
      now - previous.at < SCAN_DEBOUNCE_MS
    ) {
      console.debug("[PhishSense][Scan] Suppressing duplicate unchanged scan", {
        tabId,
        url: activeUrl,
      });
      return;
    }

    if (triggerReason !== "initial_load" && triggerReason !== "manual") {
      await appendAndBroadcastTimeline(tabId, {
        event_type: formatTriggerLabel(triggerReason),
        prediction: "monitoring",
        trigger_reason: triggerReason,
        reasons: telemetry?.alerts || [],
        url: activeUrl,
      });
    }

    await setBadge(tabId, "scanning", null);
    const existingScans = await getScanMap();
    const priorState = existingScans[String(tabId)] || {};

    await saveTabScanState(tabId, {
      ...priorState,
      status: "scanning",
      url: activeUrl,
      title: pageData.title || tab.title || activeUrl,
      hostname: pageData.hostname || getHostname(activeUrl),
      last_scan_time: new Date().toISOString(),
      scan_count: scanCountByTab.get(tabId) || priorState.scan_count || 0,
      monitoring_active: true,
      trigger_reason: triggerReason,
    });

    if (triggerReason !== "initial_load") {
      await appendAndBroadcastTimeline(tabId, {
        event_type: "Rescanned",
        prediction: "monitoring",
        trigger_reason: triggerReason,
        url: activeUrl,
      });
    }

    const screenshot = await captureTabScreenshot(tab.windowId);
    const effectiveTelemetry = telemetry || pageData.dom_telemetry || null;
    const payload = {
      url: activeUrl,
      html: pageData.html || "",
      title: pageData.title || tab.title || "",
      timestamp: pageData.timestamp || new Date().toISOString(),
      screenshot,
      hostname: pageData.hostname || getHostname(activeUrl),
      meta_tags: pageData.meta_tags || [],
      forms: pageData.forms ?? 0,
      links: pageData.links ?? 0,
      images_count: pageData.images_count ?? 0,
      scripts_count: pageData.scripts_count ?? 0,
      favicon: pageData.favicon || null,
      tab_id: String(tabId),
      session_id: sessionId,
      trigger_reason: triggerReason,
      force_rescan: force,
      dom_telemetry: effectiveTelemetry,
    };

    const { data, baseUrl } = await sendToRealtimeBackend(payload, controller.signal);

    lastScanByTab.set(tabId, { url: activeUrl, fingerprint, at: Date.now() });
    const nextCount = (scanCountByTab.get(tabId) || 0) + 1;
    scanCountByTab.set(tabId, nextCount);

    await setBadge(tabId, "complete", data.prediction);

    const state = {
      status: "complete",
      url: data.url,
      title: data.title || payload.title || data.url,
      hostname: payload.hostname,
      prediction: data.prediction,
      raw_label: data.raw_label,
      confidence: data.confidence,
      risk_score: data.risk_score,
      class_probabilities: data.class_probabilities,
      top_feature_contributions: data.top_feature_contributions || [],
      reasons: data.reasons || [],
      alerts: data.alerts || effectiveTelemetry?.alerts || [],
      detected_brand: data.detected_brand || null,
      visual_similarity_score: data.visual_similarity_score ?? 0,
      brand_impersonation: Boolean(data.brand_impersonation),
      ocr_text_excerpt: data.ocr_text_excerpt || "",
      ocr_keywords: data.ocr_keywords || [],
      latency_ms: data.latency_ms ?? 0,
      threat_level: data.threat_level || "low",
      score_breakdown: data.score_breakdown || null,
      cache_hit: Boolean(data.cache_hit),
      trigger_reason: data.trigger_reason || triggerReason,
      scan_count: Math.max(nextCount, data.scan_number || 1),
      monitoring_active: true,
      last_scan_time: data.scanned_at || new Date().toISOString(),
      api_base_url: baseUrl,
      page_stats: {
        forms: payload.forms,
        links: payload.links,
        images_count: payload.images_count,
        scripts_count: payload.scripts_count,
      },
    };

    const previousRisk = typeof priorState.risk_score === "number" ? priorState.risk_score : null;
    if (nextCount === 1) {
      await appendAndBroadcastTimeline(tabId, {
        event_type: "Website Opened",
        prediction: "monitoring",
        url: data.url,
        timestamp: state.last_scan_time,
      });
    }
    if (state.detected_brand) {
      await appendAndBroadcastTimeline(tabId, {
        event_type: `Brand = ${state.detected_brand}`,
        prediction: state.brand_impersonation ? "suspicious" : "safe",
        url: data.url,
        timestamp: state.last_scan_time,
      });
    }
    if (state.brand_impersonation) {
      await appendAndBroadcastTimeline(tabId, {
        event_type: "Unknown Domain",
        prediction: "suspicious",
        url: data.url,
        timestamp: state.last_scan_time,
      });
    }
    if ((state.score_breakdown?.behavior || 0) >= 0.25) {
      await appendAndBroadcastTimeline(tabId, {
        event_type: "JavaScript Obfuscation",
        prediction: "suspicious",
        url: data.url,
        timestamp: state.last_scan_time,
      });
    }
    if (previousRisk !== null && data.risk_score - previousRisk >= 0.1) {
      await appendAndBroadcastTimeline(tabId, {
        event_type: "Risk Increased",
        prediction: data.prediction,
        risk_score: data.risk_score,
        url: data.url,
        timestamp: state.last_scan_time,
      });
    }
    if (data.prediction === "suspicious" || data.prediction === "phishing") {
      await appendAndBroadcastTimeline(tabId, {
        event_type: "Warning Displayed",
        prediction: data.prediction,
        url: data.url,
        timestamp: state.last_scan_time,
      });
    }

    await saveTabScanState(tabId, state);
    await appendAndBroadcastTimeline(tabId, {
      event_type: formatVerdictLabel(data.prediction),
      prediction: data.prediction,
      risk_score: data.risk_score,
      confidence: data.confidence,
      trigger_reason: state.trigger_reason,
      reasons: state.reasons,
      url: data.url,
      timestamp: state.last_scan_time,
    });

    chrome.tabs
      .sendMessage(tabId, {
        type: "RENDER_WARNING_BANNER",
        state,
      })
      .catch((err) => {
        console.warn("[PhishSense][Overlay] Failed to send banner message:", err?.message);
      });
  } catch (err) {
    if (err?.name === "AbortError" && controller.signal.aborted) {
      console.info("[PhishSense][Scan] Aborted superseded scan for tab", tabId);
      return;
    }

    const isOffline = Boolean(err?.isOffline);
    const errorMessage = err instanceof Error ? err.message : String(err);
    console.error("[PhishSense][Scan] Tab scan failed", {
      tabId,
      url: tab.url,
      isOffline,
      error: errorMessage,
      stack: err instanceof Error ? err.stack : undefined,
    });

    await setBadge(tabId, isOffline ? "offline" : "error", null);
    await saveTabScanState(tabId, {
      status: isOffline ? "offline" : "error",
      url: tab.url,
      title: tab.title || tab.url,
      hostname: getHostname(tab.url),
      scan_count: scanCountByTab.get(tabId) || 0,
      monitoring_active: true,
      error: errorMessage,
      error_detail: err instanceof Error ? err.stack : errorMessage,
      last_scan_time: new Date().toISOString(),
    });
    await appendAndBroadcastTimeline(tabId, {
      event_type: isOffline ? "Backend Offline" : `Error: ${errorMessage}`,
      prediction: isOffline ? "offline" : "error",
      url: tab.url,
    });
  } finally {
    if (activeControllersByTab.get(tabId) === controller) {
      activeControllersByTab.delete(tabId);
    }
  }
}

function drainScanQueue() {
  while (activeTabs.size < MAX_CONCURRENT_SCANS && queuedScans.length > 0) {
    const nextJob = queuedScans.shift();
    if (!nextJob || activeTabs.has(nextJob.tabId)) {
      continue;
    }
    activeTabs.add(nextJob.tabId);
    void runTabScanJob(nextJob).finally(() => {
      activeTabs.delete(nextJob.tabId);
      drainScanQueue();
    });
  }
}

function enqueueTabScan(tabId, options = {}) {
  const force = Boolean(options.force);
  const priority = options.priority || (force ? "immediate" : "normal");
  const triggerReason = options.triggerReason || "initial_load";
  const telemetry = options.telemetry || null;

  if (priority === "immediate" && activeControllersByTab.has(tabId)) {
    activeControllersByTab.get(tabId).abort("superseded");
  }

  const existingIndex = queuedScans.findIndex((item) => item.tabId === tabId);
  const job = { tabId, force, priority, triggerReason, telemetry };

  if (existingIndex !== -1) {
    const existing = queuedScans[existingIndex];
    queuedScans[existingIndex] = {
      tabId,
      force: existing.force || force,
      priority: existing.priority === "immediate" || priority === "immediate" ? "immediate" : "normal",
      triggerReason,
      telemetry: telemetry || existing.telemetry,
    };
  } else if (priority === "immediate") {
    queuedScans.unshift(job);
  } else {
    queuedScans.push(job);
  }

  drainScanQueue();
}

async function scanCurrentlyActiveTab(triggerReason = "startup") {
  try {
    const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const tab = tabs[0];
    if (tab && typeof tab.id === "number" && isSupportedHttpUrl(tab.url)) {
      enqueueTabScan(tab.id, { force: true, priority: "immediate", triggerReason });
    }
  } catch (err) {
    console.warn("[PhishSense][Startup] Unable to query active tab:", err?.message);
  }
}

chrome.runtime.onInstalled.addListener(() => {
  console.info("[PhishSense] Extension installed/reloaded; scanning active tab");
  void scanCurrentlyActiveTab("extension_loaded");
});

chrome.runtime.onStartup.addListener(() => {
  console.info("[PhishSense] Browser startup; scanning active tab");
  void scanCurrentlyActiveTab("browser_startup");
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (!isSupportedHttpUrl(tab.url)) {
    return;
  }
  if (changeInfo.status === "complete" || (changeInfo.url && tab.status === "complete")) {
    enqueueTabScan(tabId, {
      triggerReason: changeInfo.url ? "spa_navigation" : "initial_load",
      priority: changeInfo.url ? "immediate" : "normal",
    });
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const scans = await getScanMap();
  const existing = scans[String(tabId)];
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return;
  }
  if (!isSupportedHttpUrl(tab.url)) {
    return;
  }
  if (
    !existing ||
    existing.status === "pending" ||
    existing.status === "error" ||
    existing.url !== tab.url
  ) {
    enqueueTabScan(tabId, { triggerReason: "initial_load" });
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  if (activeControllersByTab.has(tabId)) {
    activeControllersByTab.get(tabId).abort("tab_closed");
    activeControllersByTab.delete(tabId);
  }
  const idx = queuedScans.findIndex((item) => item.tabId === tabId);
  if (idx !== -1) {
    queuedScans.splice(idx, 1);
  }
  lastScanByTab.delete(tabId);
  scanCountByTab.delete(tabId);
  void removeTabScanState(tabId);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || !message.type) {
    return false;
  }

  if (message.type === "SPA_URL_CHANGED" && sender.tab?.id != null) {
    enqueueTabScan(sender.tab.id, {
      priority: "immediate",
      triggerReason: "spa_navigation",
      telemetry: message.telemetry || null,
    });
    return false;
  }

  if (message.type === "DOM_MUTATION_SCAN" && sender.tab?.id != null) {
    const telemetry = message.telemetry || {};
    enqueueTabScan(sender.tab.id, {
      force: telemetry.priority === "immediate",
      priority: telemetry.priority || "normal",
      triggerReason: telemetry.trigger_reason || "dom_changed",
      telemetry,
    });
    return false;
  }

  if (message.type === "USER_PROCEED_ANYWAY" && sender.tab?.id != null) {
    void appendAndBroadcastTimeline(sender.tab.id, {
      event_type: "Proceed Anyway",
      prediction: "monitoring",
      url: message.url || sender.tab.url || "",
    });
    return false;
  }

  if (message.type === "RESCAN_ACTIVE_TAB" && typeof message.tabId === "number") {
    enqueueTabScan(message.tabId, {
      force: true,
      priority: "immediate",
      triggerReason: "manual",
    });
    sendResponse({ ok: true });
    return true;
  }

  return false;
});
