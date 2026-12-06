(() => {
  if (globalThis.PhishSenseDomMonitor) {
    return;
  }

  const OVERLAY_HOST_ID = "phishsense-warning-host";
  const MODERATE_DEBOUNCE_MS = 2000;
  const IMMEDIATE_COALESCE_MS = 180;
  const LARGE_NODE_THRESHOLD = 12;

  const CREDENTIAL_PATTERNS = {
    password: /\b(pass(word|wd|code)?|pwd|pin)\b/i,
    username: /\b(user(name|id)?|login|account|handle)\b/i,
    email: /\b(e[-_ ]?mail)\b/i,
    otp: /\b(otp|2fa|mfa|totp|one[-_ ]?time|verification[-_ ]?code|auth[-_ ]?code)\b/i,
    credit_card: /\b(card[-_ ]?(num|number)|credit[-_ ]?card|cc[-_ ]?num(ber)?|pan|iban)\b/i,
    cvv: /\b(cvv|cvc|csc|cc[-_ ]?csc|security[-_ ]?code)\b/i,
  };

  function isOwnOverlayNode(node) {
    if (!node) return false;
    if (node.id === OVERLAY_HOST_ID) return true;
    if (typeof node.closest === "function" && node.closest(`#${OVERLAY_HOST_ID}`)) {
      return true;
    }
    const root = typeof node.getRootNode === "function" ? node.getRootNode() : null;
    return Boolean(root && root.host && root.host.id === OVERLAY_HOST_ID);
  }

  function isElementVisible(el) {
    if (!el || el.nodeType !== Node.ELEMENT_NODE) return false;
    if (el.hidden || el.getAttribute("aria-hidden") === "true") return false;
    try {
      const style = window.getComputedStyle(el);
      if (
        style.display === "none" ||
        style.visibility === "hidden" ||
        parseFloat(style.opacity || "1") === 0
      ) {
        return false;
      }
    } catch {
      return true;
    }
    return true;
  }

  function inspectInputCategories(rootEl) {
    const categories = new Set();
    if (!rootEl || typeof rootEl.querySelectorAll !== "function") {
      return categories;
    }
    const inputs = rootEl.matches && rootEl.matches("input, textarea, select")
      ? [rootEl]
      : Array.from(rootEl.querySelectorAll("input, textarea, select"));

    for (const input of inputs.slice(0, 80)) {
      const inputType = (input.getAttribute("type") || input.type || "").toLowerCase();
      if (inputType === "password") {
        categories.add("password");
      }
      if (inputType === "email") {
        categories.add("email");
      }
      const descriptor = [
        inputType,
        input.getAttribute("name") || "",
        input.getAttribute("id") || "",
        input.getAttribute("placeholder") || "",
        input.getAttribute("autocomplete") || "",
        input.getAttribute("aria-label") || "",
      ].join(" ");

      for (const [key, pattern] of Object.entries(CREDENTIAL_PATTERNS)) {
        if (pattern.test(descriptor)) {
          categories.add(key);
        }
      }
    }
    return categories;
  }

  function isIpHostname(hostname) {
    return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.startsWith("[");
  }

  function analyzeScriptElement(scriptEl) {
    const flags = [];
    const src = (scriptEl.getAttribute("src") || "").trim();
    const scriptType = (scriptEl.getAttribute("type") || "").trim().toLowerCase();
    const isExecutableType =
      !scriptType ||
      scriptType.includes("javascript") ||
      scriptType.includes("ecmascript") ||
      scriptType === "module";
    const text = isExecutableType ? (scriptEl.textContent || "").slice(0, 20000) : "";

    if (src) {
      try {
        const parsed = new URL(src, window.location.href);
        if (parsed.protocol === "data:" && /base64/i.test(src)) {
          flags.push("Base64 data-URI script injected");
        } else if (parsed.protocol === "javascript:") {
          flags.push("Inline javascript: script URI injected");
        } else if (window.location.protocol === "https:" && parsed.protocol === "http:") {
          flags.push(`Insecure HTTP script loaded (${parsed.hostname})`);
        } else if (isIpHostname(parsed.hostname)) {
          flags.push(`IP-hosted dynamic script loaded (${parsed.hostname})`);
        }
      } catch {
        flags.push("Malformed dynamic script URL");
      }
    }

    if (!text) {
      return flags;
    }

    if (/\beval\s*\(/.test(text)) {
      flags.push("Dynamic script uses eval()");
    }
    if (/\b(?:new\s+)?Function\s*\(/.test(text)) {
      flags.push("Dynamic script uses Function() constructor");
    }
    if (
      /\batob\s*\(/.test(text) &&
      /(?:eval\s*\(|new\s+Function|document\.write|createElement\s*\(\s*['"]script['"]\s*\))/i.test(text)
    ) {
      flags.push("Encoded Base64 execution detected inside dynamic script");
    }
    if (/(?:\\x[0-9a-f]{2}){6,}|(?:\\u[0-9a-f]{4}){6,}|_0x[a-f0-9]{4,}/i.test(text)) {
      flags.push("Obfuscated JavaScript pattern detected");
    }
    if (/setTimeout\s*\([^)]*(?:location|replace|assign)/i.test(text)) {
      flags.push("Delayed setTimeout() redirect detected");
    }
    if (/(?:type\s*===?\s*['"]password['"]|password[^;\n]{0,60}addEventListener)/i.test(text)) {
      flags.push("Credential listener inside dynamic script");
    }

    return flags;
  }

  function collectBehaviorFlags() {
    const flags = [];
    const scripts = Array.from(document.querySelectorAll("script"));
    for (const scriptEl of scripts.slice(0, 40)) {
      if (scriptEl.src) continue;
      const scriptType = (scriptEl.getAttribute("type") || "").trim().toLowerCase();
      if (
        scriptType &&
        !scriptType.includes("javascript") &&
        !scriptType.includes("ecmascript") &&
        scriptType !== "module"
      ) {
        continue;
      }
      const body = (scriptEl.textContent || "").slice(0, 15000);
      if (/\beval\s*\(\s*atob\s*\(/i.test(body)) flags.push("obfuscated eval(atob())");
      if (/password[^;\n]{0,60}addEventListener/i.test(body)) flags.push("password listener");
    }
    const hiddenIframes = Array.from(document.querySelectorAll("iframe")).filter((frame) => {
      if (isElementVisible(frame)) return false;
      const src = (frame.getAttribute("src") || "").trim().toLowerCase();
      return Boolean(src) && src !== "about:blank";
    }).length;
    return {
      flags: Array.from(new Set(flags)).slice(0, 12),
      hiddenIframes,
    };
  }

  function collectDomTelemetrySnapshot(extra = {}) {
    const allInputs = inspectInputCategories(document.documentElement);
    const passwordFields = document.querySelectorAll('input[type="password"]').length;
    const iframesCount = document.querySelectorAll("iframe").length;
    const credentialInputs = ["password", "username", "email", "otp"].filter((k) =>
      allInputs.has(k)
    ).length;
    const paymentInputs = ["credit_card", "cvv"].filter((k) => allInputs.has(k)).length;
    const behavior = collectBehaviorFlags();

    return {
      trigger_reason: extra.trigger_reason || "initial_load",
      severity: extra.severity || "low",
      priority: extra.priority || "normal",
      alerts: Array.isArray(extra.alerts) ? extra.alerts.slice(0, 12) : [],
      behavior_flags: behavior.flags,
      password_fields: passwordFields,
      credential_inputs: credentialInputs,
      payment_inputs: paymentInputs,
      iframes_count: iframesCount,
      hidden_iframes: behavior.hiddenIframes,
      dynamic_scripts_count: extra.dynamic_scripts_count || 0,
      suspicious_scripts_count: extra.suspicious_scripts_count || 0,
      revealed_hidden_count: extra.revealed_hidden_count || 0,
    };
  }

  class DomMonitoringEngine {
    constructor() {
      this._observer = null;
      this._onTrigger = null;
      this._debounceTimer = null;
      this._pendingPayload = null;
      this._lastUrl = window.location.href;
      this._dynamicScriptsSeen = 0;
      this._suspiciousScriptsSeen = 0;
      this._revealedHiddenSeen = 0;
      this._spaHooksInstalled = false;
    }

    start(onTrigger) {
      this._onTrigger = onTrigger;
      this._installMutationObserver();
      this._installSpaListeners();
    }

    stop() {
      if (this._observer) {
        this._observer.disconnect();
        this._observer = null;
      }
      if (this._debounceTimer) {
        clearTimeout(this._debounceTimer);
        this._debounceTimer = null;
      }
    }

    getCurrentTelemetry(triggerReason = "manual", extra = {}) {
      return collectDomTelemetrySnapshot({
        trigger_reason: triggerReason,
        dynamic_scripts_count: this._dynamicScriptsSeen,
        suspicious_scripts_count: this._suspiciousScriptsSeen,
        revealed_hidden_count: this._revealedHiddenSeen,
        ...extra,
      });
    }

    _installMutationObserver() {
      if (this._observer || typeof MutationObserver === "undefined") {
        return;
      }
      const target = document.documentElement || document;
      this._observer = new MutationObserver((mutations) => {
        this._handleMutations(mutations);
      });
      this._observer.observe(target, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeOldValue: true,
        attributeFilter: ["style", "class", "hidden", "type", "src", "action"],
      });
    }

    _installSpaListeners() {
      if (this._spaHooksInstalled) {
        return;
      }
      this._spaHooksInstalled = true;

      const handlePossibleRouteChange = (source) => {
        const currentUrl = window.location.href;
        if (currentUrl === this._lastUrl) {
          return;
        }
        this._lastUrl = currentUrl;
        this._queueScan({
          trigger_reason: "spa_navigation",
          severity: "medium",
          priority: "immediate",
          alerts: [`SPA navigation detected (${source})`],
        });
      };

      const originalPushState = history.pushState;
      history.pushState = (...args) => {
        originalPushState.apply(history, args);
        setTimeout(() => handlePossibleRouteChange("pushState"), 220);
      };

      const originalReplaceState = history.replaceState;
      history.replaceState = (...args) => {
        originalReplaceState.apply(history, args);
        setTimeout(() => handlePossibleRouteChange("replaceState"), 220);
      };

      window.addEventListener("popstate", () => {
        setTimeout(() => handlePossibleRouteChange("popstate"), 220);
      });

      window.addEventListener("hashchange", () => {
        setTimeout(() => handlePossibleRouteChange("hashchange"), 180);
      });

      if (globalThis.navigation && typeof globalThis.navigation.addEventListener === "function") {
        globalThis.navigation.addEventListener("navigate", () => {
          setTimeout(() => handlePossibleRouteChange("navigation-api"), 220);
        });
      }
    }

    _handleMutations(mutations) {
      let addedElements = 0;
      let removedElements = 0;
      const alerts = [];
      let triggerReason = "dom_changed";
      let severity = "low";
      let priority = "normal";

      const elevate = (nextReason, nextSeverity, nextPriority) => {
        const rank = { low: 1, medium: 2, high: 3, critical: 4 };
        if (rank[nextSeverity] >= rank[severity]) {
          severity = nextSeverity;
          triggerReason = nextReason;
        }
        if (nextPriority === "immediate") {
          priority = "immediate";
        }
      };

      for (const mutation of mutations) {
        if (isOwnOverlayNode(mutation.target)) {
          continue;
        }

        if (mutation.type === "childList") {
          for (const node of mutation.addedNodes) {
            if (isOwnOverlayNode(node) || node.nodeType !== Node.ELEMENT_NODE) {
              continue;
            }
            addedElements += 1;

            const el = node;
            const hasForm =
              el.tagName === "FORM" || Boolean(el.querySelector && el.querySelector("form"));
            const categories = inspectInputCategories(el);
            const hasSensitiveCreds =
              categories.has("password") ||
              categories.has("otp") ||
              categories.has("credit_card") ||
              categories.has("cvv");

            if (hasSensitiveCreds) {
              const fields = Array.from(categories).join(", ");
              alerts.push(`Dynamic credential/payment form injected (${fields})`);
              elevate("login_form_injected", "critical", "immediate");
            } else if (hasForm && categories.has("email")) {
              const formEl = el.tagName === "FORM" ? el : el.querySelector("form");
              const formDescriptor = [
                (formEl && formEl.getAttribute("action")) || "",
                (formEl && formEl.className) || "",
                (formEl && formEl.id) || "",
              ].join(" ");
              if (!/search|query|filter|cart|subscribe|newsletter/i.test(formDescriptor)) {
                alerts.push("Dynamic login/email form injected (email)");
                elevate("dom_changed", "medium", "normal");
              }
            } else if (categories.size > 0 && !categories.has("email") && !categories.has("username")) {
              alerts.push(`Dynamic input fields inserted (${Array.from(categories).join(", ")})`);
              elevate("dom_changed", "medium", "normal");
            }

            const iframes = el.tagName === "IFRAME"
              ? [el]
              : Array.from(el.querySelectorAll ? el.querySelectorAll("iframe") : []);
            if (iframes.length > 0) {
              const suspiciousIframes = iframes.filter((frame) => {
                const src = (frame.getAttribute("src") || "").trim();
                if (!src || src.toLowerCase() === "about:blank") return false;
                if (/^(?:data|javascript):/i.test(src)) return true;
                try {
                  const parsed = new URL(src, window.location.href);
                  if (window.location.protocol === "https:" && parsed.protocol === "http:") return true;
                  if (isIpHostname(parsed.hostname)) return true;
                } catch {
                  return true;
                }
                return !isElementVisible(frame) && iframes.length >= 2;
              });
              if (suspiciousIframes.length > 0) {
                alerts.push(`${suspiciousIframes.length} suspicious dynamic iframe(s) injected`);
                elevate("iframe_injected", "high", "immediate");
              }
            }

            const scripts = el.tagName === "SCRIPT"
              ? [el]
              : Array.from(el.querySelectorAll ? el.querySelectorAll("script") : []);
            for (const scriptEl of scripts) {
              this._dynamicScriptsSeen += 1;
              const scriptFlags = analyzeScriptElement(scriptEl);
              if (scriptFlags.length > 0) {
                this._suspiciousScriptsSeen += 1;
                alerts.push(...scriptFlags);
                elevate("script_injection", "critical", "immediate");
              }
            }
          }

          for (const removed of mutation.removedNodes) {
            if (!isOwnOverlayNode(removed) && removed.nodeType === Node.ELEMENT_NODE) {
              removedElements += 1;
            }
          }
        } else if (mutation.type === "attributes" && mutation.target.nodeType === Node.ELEMENT_NODE) {
          const el = mutation.target;
          const attr = mutation.attributeName || "";
          if (attr === "type" && el.tagName === "INPUT" && (el.type || "").toLowerCase() === "password") {
            alerts.push("Input dynamically switched to password field");
            elevate("login_form_injected", "critical", "immediate");
          } else if (attr === "src" && el.tagName === "SCRIPT") {
            this._dynamicScriptsSeen += 1;
            const scriptFlags = analyzeScriptElement(el);
            if (scriptFlags.length > 0) {
              this._suspiciousScriptsSeen += 1;
              alerts.push(...scriptFlags);
              elevate("script_injection", "high", "immediate");
            }
          } else if (attr === "action" && el.tagName === "FORM") {
            alerts.push("Form submission action attribute modified");
            elevate("login_form_injected", "high", "immediate");
          } else if ((attr === "style" || attr === "class" || attr === "hidden") && isElementVisible(el)) {
            const oldVal = mutation.oldValue;
            const wasHidden =
              (attr === "hidden" && oldVal !== null) ||
              (attr === "style" &&
                typeof oldVal === "string" &&
                /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\D|$)/i.test(oldVal)) ||
              (attr === "class" &&
                typeof oldVal === "string" &&
                /\b(hidden|d-none|invisible|hide|collapsed)\b/i.test(oldVal));
            if (wasHidden) {
              const categories = inspectInputCategories(el);
              if (
                categories.has("password") ||
                categories.has("otp") ||
                categories.has("credit_card") ||
                categories.has("cvv")
              ) {
                this._revealedHiddenSeen += 1;
                alerts.push("Previously hidden credential element became visible");
                elevate("hidden_element_revealed", "high", "immediate");
              }
            }
          }
        }
      }

      if (addedElements + removedElements >= 60 && severity === "low") {
        alerts.push(`Large DOM update detected (+${addedElements}/-${removedElements} nodes)`);
        elevate("dom_replacement", "medium", "normal");
      }

      if (addedElements === 0 && removedElements === 0 && alerts.length === 0) {
        return;
      }

      if (alerts.length === 0 && addedElements + removedElements < 5) {
        return;
      }

      if (alerts.length === 0) {
        alerts.push("Dynamic webpage DOM change detected");
        elevate("dom_changed", "low", "normal");
      }

      this._queueScan({
        trigger_reason: triggerReason,
        severity,
        priority,
        alerts: Array.from(new Set(alerts)),
      });
    }

    _queueScan(eventInfo) {
      if (typeof this._onTrigger !== "function") {
        return;
      }

      const rank = { low: 1, medium: 2, high: 3, critical: 4 };
      const prev = this._pendingPayload;
      const mergedAlerts = Array.from(
        new Set([...(prev?.alerts || []), ...(eventInfo.alerts || [])])
      );
      const useNextReason =
        !prev || rank[eventInfo.severity] >= rank[prev.severity];

      this._pendingPayload = {
        trigger_reason: useNextReason ? eventInfo.trigger_reason : prev.trigger_reason,
        severity: useNextReason ? eventInfo.severity : prev.severity,
        priority:
          eventInfo.priority === "immediate" || prev?.priority === "immediate"
            ? "immediate"
            : "normal",
        alerts: mergedAlerts,
      };

      const delayMs =
        this._pendingPayload.priority === "immediate"
          ? IMMEDIATE_COALESCE_MS
          : MODERATE_DEBOUNCE_MS;

      if (this._debounceTimer) {
        clearTimeout(this._debounceTimer);
      }

      this._debounceTimer = setTimeout(() => {
        const snapshot = this._pendingPayload;
        this._pendingPayload = null;
        this._debounceTimer = null;
        if (!snapshot) return;
        this._onTrigger(this.getCurrentTelemetry(snapshot.trigger_reason, snapshot));
      }, delayMs);
    }
  }

  globalThis.PhishSenseDomMonitor = new DomMonitoringEngine();
})();
