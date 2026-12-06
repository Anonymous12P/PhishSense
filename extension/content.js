(() => {
  if (window.__phishsenseContentLoaded) {
    return;
  }
  window.__phishsenseContentLoaded = true;

  let latestTelemetry = null;
  console.info("[PhishSense][Content] Content script initialized on", window.location.href);

  function getFaviconUrl() {
    const iconLink = document.querySelector(
      'link[rel~="icon"], link[rel="shortcut icon"]'
    );
    return iconLink && iconLink.href ? iconLink.href : null;
  }

  function getMetaTags() {
    const metas = Array.from(document.querySelectorAll("meta")).slice(0, 50);
    return metas.map((meta) => ({
      name: meta.getAttribute("name") || "",
      property: meta.getAttribute("property") || "",
      http_equiv: meta.getAttribute("http-equiv") || "",
      content: (meta.getAttribute("content") || "").slice(0, 500),
    }));
  }

  function collectPageData(triggerReason = "manual") {
    const domMonitor = globalThis.PhishSenseDomMonitor;
    const telemetry =
      latestTelemetry ||
      (domMonitor
        ? domMonitor.getCurrentTelemetry(triggerReason)
        : {
            trigger_reason: triggerReason,
            severity: "low",
            priority: "normal",
            alerts: [],
          });

    const rawHtml = document.documentElement
      ? document.documentElement.outerHTML.replace(
          /<div id="phishsense-warning-host"><\/div>/g,
          ""
        )
      : "";
    const html = rawHtml.length > 4500000 ? rawHtml.slice(0, 4500000) : rawHtml;

    const payload = {
      url: window.location.href,
      title: document.title || "",
      hostname: window.location.hostname || "",
      timestamp: new Date().toISOString(),
      html,
      meta_tags: getMetaTags(),
      forms: document.forms ? document.forms.length : 0,
      links: document.links ? document.links.length : 0,
      images_count: document.images ? document.images.length : 0,
      scripts_count: document.scripts ? document.scripts.length : 0,
      favicon: getFaviconUrl(),
      dom_telemetry: telemetry,
    };

    console.info("[PhishSense][Content] Collected page DOM snapshot", {
      url: payload.url,
      title: payload.title,
      forms: payload.forms,
      links: payload.links,
      scripts_count: payload.scripts_count,
      htmlLength: payload.html.length,
      trigger_reason: telemetry.trigger_reason,
    });
    return payload;
  }

  if (globalThis.PhishSenseDomMonitor) {
    globalThis.PhishSenseDomMonitor.start((telemetry) => {
      latestTelemetry = telemetry;
      const messageType =
        telemetry.trigger_reason === "spa_navigation"
          ? "SPA_URL_CHANGED"
          : "DOM_MUTATION_SCAN";

      console.info("[PhishSense][Content] Triggering scan from observer", {
        messageType,
        url: window.location.href,
        trigger_reason: telemetry.trigger_reason,
        severity: telemetry.severity,
        alerts: telemetry.alerts,
      });

      chrome.runtime
        .sendMessage({
          type: messageType,
          url: window.location.href,
          title: document.title || "",
          telemetry,
        })
        .catch((err) => {
          console.warn("[PhishSense][Content] Failed to send observer message:", err);
        });
    });
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || !message.type) {
      return false;
    }

    if (message.type === "COLLECT_PAGE_DATA") {
      try {
        const data = collectPageData(message.trigger_reason || "manual");
        latestTelemetry = null;
        sendResponse({ ok: true, data });
      } catch (err) {
        console.error("[PhishSense][Content] DOM collection failed:", err);
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Failed to collect DOM",
        });
      }
      return true;
    }

    if (message.type === "RENDER_WARNING_BANNER" && message.state) {
      console.info("[PhishSense][Content] Rendering warning overlay", {
        url: message.state.url,
        prediction: message.state.prediction,
        risk_score: message.state.risk_score,
      });
      if (globalThis.PhishSenseWarningOverlay) {
        globalThis.PhishSenseWarningOverlay.render(message.state, {
          onProceedAnyway: (url) => {
            chrome.runtime
              .sendMessage({
                type: "USER_PROCEED_ANYWAY",
                url,
              })
              .catch((err) => {
                console.warn("[PhishSense][Content] Failed to send override event:", err);
              });
          },
        });
      }
      sendResponse({ ok: true });
      return true;
    }

    if (message.type === "HIDE_WARNING_BANNER") {
      if (globalThis.PhishSenseWarningOverlay) {
        globalThis.PhishSenseWarningOverlay.hide();
      }
      sendResponse({ ok: true });
      return true;
    }

    return false;
  });
})();
