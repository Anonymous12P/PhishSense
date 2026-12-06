(() => {
  if (globalThis.PhishSenseWarningOverlay) {
    return;
  }

  const HOST_ID = "phishsense-warning-host";
  let dismissedForUrl = null;
  let autoHideTimer = null;
  let lastRenderedVerdict = null;

  const THEME_STYLES = `
    :host {
      all: initial;
      position: fixed;
      top: 14px;
      right: 16px;
      left: 16px;
      z-index: 2147483647;
      display: flex;
      justify-content: center;
      pointer-events: none;
      font-family: "DM Sans", "Segoe UI", system-ui, -apple-system, sans-serif;
    }
    .banner {
      pointer-events: auto;
      width: min(760px, 100%);
      border-radius: 12px;
      padding: 14px 16px;
      box-shadow: 0 18px 42px rgba(15, 23, 42, 0.28);
      border: 1px solid transparent;
      display: grid;
      gap: 10px;
      color: #17233c;
      animation: slideDown 0.18s ease-out;
    }
    @keyframes slideDown {
      from { opacity: 0; transform: translateY(-10px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .banner-safe {
      background: #ecfdf5;
      border-color: #10b981;
      color: #064e3b;
    }
    .banner-suspicious {
      background: #fffbeb;
      border-color: #f59e0b;
      color: #78350f;
    }
    .banner-phishing {
      background: #fef2f2;
      border-color: #ef4444;
      color: #7f1d1d;
    }
    .top-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }
    .title-group {
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .badge {
      font-size: 11px;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: 0.6px;
      padding: 3px 8px;
      border-radius: 999px;
      color: #ffffff;
    }
    .banner-safe .badge { background: #10b981; }
    .banner-suspicious .badge { background: #d97706; }
    .banner-phishing .badge { background: #dc2626; }
    .heading {
      margin: 0;
      font-size: 15px;
      font-weight: 800;
    }
    .metrics {
      display: flex;
      align-items: center;
      gap: 14px;
      font-size: 12px;
      font-weight: 700;
    }
    .reasons-list {
      margin: 0;
      padding-left: 18px;
      font-size: 12px;
      line-height: 1.45;
      display: grid;
      gap: 2px;
    }
    .actions {
      display: flex;
      justify-content: flex-end;
      gap: 8px;
      flex-wrap: wrap;
    }
    button {
      border: 1px solid rgba(15, 23, 42, 0.16);
      border-radius: 7px;
      padding: 6px 12px;
      font-size: 12px;
      font-weight: 700;
      cursor: pointer;
      background: #ffffff;
      color: #1e293b;
    }
    button:hover {
      background: #f8fafc;
    }
    .btn-proceed {
      background: transparent;
      border-color: currentColor;
      color: inherit;
    }
  `;

  function removeExisting() {
    if (autoHideTimer) {
      clearTimeout(autoHideTimer);
      autoHideTimer = null;
    }
    const existing = document.getElementById(HOST_ID);
    if (existing) {
      existing.remove();
    }
  }

  function formatPercent(value) {
    if (typeof value !== "number" || Number.isNaN(value)) {
      return "—";
    }
    return `${Math.round(value * 100)}%`;
  }

  function render(state, callbacks = {}) {
    if (!state || !state.prediction) {
      return;
    }

    const verdict = state.prediction;
    const currentUrl = state.url || window.location.href;

    if (dismissedForUrl === currentUrl && verdict !== "phishing") {
      return;
    }
    if (dismissedForUrl && dismissedForUrl !== currentUrl) {
      dismissedForUrl = null;
    }

    // Only show green recovery banner when recovering from warning or explicitly requested.
    if (verdict === "safe") {
      const recovered =
        lastRenderedVerdict === "suspicious" || lastRenderedVerdict === "phishing";
      lastRenderedVerdict = verdict;
      if (!recovered && !callbacks.forceShowSafe) {
        removeExisting();
        return;
      }
    } else {
      lastRenderedVerdict = verdict;
    }

    removeExisting();

    const mountPoint = document.body || document.documentElement;
    if (!mountPoint) {
      return;
    }

    const host = document.createElement("div");
    host.id = HOST_ID;
    const shadow = host.attachShadow({ mode: "open" });

    const styleEl = document.createElement("style");
    styleEl.textContent = THEME_STYLES;
    shadow.appendChild(styleEl);

    const banner = document.createElement("div");
    const themeClass =
      verdict === "phishing"
        ? "banner-phishing"
        : verdict === "suspicious"
          ? "banner-suspicious"
          : "banner-safe";
    banner.className = `banner ${themeClass}`;
    banner.setAttribute("role", "alert");

    const topRow = document.createElement("div");
    topRow.className = "top-row";

    const titleGroup = document.createElement("div");
    titleGroup.className = "title-group";

    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = state.detected_brand
      ? `PhishSense · ${state.detected_brand}${state.brand_impersonation ? " Impersonation" : ""}`
      : "PhishSense Guard";

    const heading = document.createElement("h2");
    heading.className = "heading";
    heading.textContent =
      verdict === "phishing"
        ? "⚠ Phishing Website Detected"
        : verdict === "suspicious"
          ? "⚠ Suspicious Website"
          : "✓ Website Verified Safe";

    titleGroup.appendChild(badge);
    titleGroup.appendChild(heading);

    const metrics = document.createElement("div");
    metrics.className = "metrics";
    const confSpan = document.createElement("span");
    confSpan.textContent = `Confidence: ${formatPercent(state.confidence)}`;
    const riskSpan = document.createElement("span");
    riskSpan.textContent = `Risk: ${formatPercent(state.risk_score)}`;
    metrics.appendChild(confSpan);
    metrics.appendChild(riskSpan);

    topRow.appendChild(titleGroup);
    topRow.appendChild(metrics);
    banner.appendChild(topRow);

    const reasons = Array.isArray(state.reasons) && state.reasons.length > 0
      ? state.reasons.slice(0, 4)
      : (state.alerts || []).slice(0, 4);

    if (reasons.length > 0) {
      const list = document.createElement("ul");
      list.className = "reasons-list";
      for (const reason of reasons) {
        const li = document.createElement("li");
        li.textContent = String(reason);
        list.appendChild(li);
      }
      banner.appendChild(list);
    }

    const actions = document.createElement("div");
    actions.className = "actions";

    if (verdict !== "safe") {
      const proceedBtn = document.createElement("button");
      proceedBtn.type = "button";
      proceedBtn.className = "btn-proceed";
      proceedBtn.textContent = "Proceed Anyway";
      proceedBtn.addEventListener("click", () => {
        dismissedForUrl = currentUrl;
        removeExisting();
        if (typeof callbacks.onProceedAnyway === "function") {
          callbacks.onProceedAnyway(currentUrl);
        }
      });
      actions.appendChild(proceedBtn);
    }

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.textContent = "Close";
    closeBtn.addEventListener("click", () => {
      dismissedForUrl = currentUrl;
      removeExisting();
    });
    actions.appendChild(closeBtn);

    banner.appendChild(actions);
    shadow.appendChild(banner);
    mountPoint.appendChild(host);

    if (verdict === "safe") {
      autoHideTimer = setTimeout(() => {
        removeExisting();
      }, 6000);
    }
  }

  globalThis.PhishSenseWarningOverlay = {
    render,
    hide: removeExisting,
    resetDismissed: () => {
      dismissedForUrl = null;
    },
  };
})();
