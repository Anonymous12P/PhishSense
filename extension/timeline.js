(() => {
  const STORAGE_TIMELINE_KEY = "timelineByTab";
  const MAX_EVENTS_PER_TAB = 60;

  function formatClockTime(isoString) {
    if (!isoString) return "—";
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) return "—";
    return parsed.toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function classifyTone(eventType, prediction) {
    const label = String(prediction || eventType || "").toLowerCase();
    const typeText = String(eventType || "").toLowerCase();
    if (label.includes("phishing") || typeText.includes("phishing")) return "danger";
    if (
      label.includes("suspicious") ||
      typeText.includes("dom") ||
      typeText.includes("script") ||
      typeText.includes("login") ||
      typeText.includes("password") ||
      typeText.includes("iframe") ||
      typeText.includes("unknown domain") ||
      typeText.includes("obfuscation") ||
      typeText.includes("risk increased") ||
      typeText.includes("warning") ||
      typeText.includes("rescan")
    ) {
      return "warning";
    }
    if (label.includes("safe") || typeText.includes("safe")) return "safe";
    return "neutral";
  }

  async function getAllTimelines() {
    if (!globalThis.chrome?.storage?.local) return {};
    const result = await chrome.storage.local.get(STORAGE_TIMELINE_KEY);
    return result[STORAGE_TIMELINE_KEY] || {};
  }

  async function appendTimelineEvent(tabId, event) {
    if (!globalThis.chrome?.storage?.local || tabId == null) return [];
    const key = String(tabId);
    const map = await getAllTimelines();
    const list = Array.isArray(map[key]) ? map[key] : [];
    const entry = {
      timestamp: event.timestamp || new Date().toISOString(),
      event_type: event.event_type || "Scan",
      prediction: event.prediction || "monitoring",
      risk_score: typeof event.risk_score === "number" ? event.risk_score : null,
      confidence: typeof event.confidence === "number" ? event.confidence : null,
      trigger_reason: event.trigger_reason || null,
      reasons: Array.isArray(event.reasons) ? event.reasons : [],
      url: event.url || "",
    };
    const next = [...list, entry].slice(-MAX_EVENTS_PER_TAB);
    map[key] = next;
    await chrome.storage.local.set({ [STORAGE_TIMELINE_KEY]: map });
    return next;
  }

  async function getTabTimeline(tabId) {
    if (tabId == null) return [];
    const map = await getAllTimelines();
    return Array.isArray(map[String(tabId)]) ? map[String(tabId)] : [];
  }

  async function removeTabTimeline(tabId) {
    if (!globalThis.chrome?.storage?.local || tabId == null) return;
    const map = await getAllTimelines();
    if (Object.prototype.hasOwnProperty.call(map, String(tabId))) {
      delete map[String(tabId)];
      await chrome.storage.local.set({ [STORAGE_TIMELINE_KEY]: map });
    }
  }

  function renderTimelineList(containerEl, events) {
    if (!containerEl) return;
    containerEl.innerHTML = "";
    const recent = (Array.isArray(events) ? events : []).slice(-10).reverse();

    if (recent.length === 0) {
      const empty = document.createElement("li");
      empty.className = "timeline-empty";
      empty.textContent = "Monitoring started — waiting for events.";
      containerEl.appendChild(empty);
      return;
    }

    for (const item of recent) {
      const li = document.createElement("li");
      li.className = "timeline-item";

      const tone = classifyTone(item.event_type, item.prediction);
      const dot = document.createElement("span");
      dot.className = `timeline-dot dot-${tone}`;

      const timeEl = document.createElement("span");
      timeEl.className = "timeline-time";
      timeEl.textContent = formatClockTime(item.timestamp);

      const labelEl = document.createElement("span");
      labelEl.className = "timeline-label";
      const riskText =
        typeof item.risk_score === "number"
          ? ` (${Math.round(item.risk_score * 100)}%)`
          : "";
      labelEl.textContent = `${item.event_type}${riskText}`;

      li.appendChild(dot);
      li.appendChild(timeEl);
      li.appendChild(labelEl);
      containerEl.appendChild(li);
    }
  }

  globalThis.PhishSenseTimeline = {
    STORAGE_TIMELINE_KEY,
    formatClockTime,
    appendTimelineEvent,
    getTabTimeline,
    removeTabTimeline,
    renderTimelineList,
  };
})();
