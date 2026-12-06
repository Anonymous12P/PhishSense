import { Component, useCallback, useEffect, useMemo, useState } from "react";
import type { ErrorInfo, FormEvent, ReactNode } from "react";
import {
  ApiError,
  api,
  type DailyActivity,
  type Prediction,
  type ScanAnalytics,
  type ScanHistoryEntry,
  type UserProfile,
} from "./api";
import { LiveMonitorView } from "./LiveMonitorView";

type Section = "scan" | "monitor" | "history" | "analytics";
type AuthMode = "login" | "register";
type VerdictFilter = "all" | "phishing" | "legitimate";
const TOKEN_KEY = "phishsense.access_token";

const SECTION_TO_PATH: Record<Section, string> = {
  scan: "/",
  monitor: "/monitor",
  history: "/history",
  analytics: "/analytics",
};

function parseRouteLocation(pathname: string): {
  section: Section;
  authMode: AuthMode;
} {
  const normalized = pathname.replace(/\/+$/, "").toLowerCase() || "/";
  if (normalized === "/register" || normalized === "/signup") {
    return { section: "scan", authMode: "register" };
  }
  if (normalized === "/monitor" || normalized === "/realtime") {
    return { section: "monitor", authMode: "login" };
  }
  if (normalized === "/history") {
    return { section: "history", authMode: "login" };
  }
  if (normalized === "/analytics") {
    return { section: "analytics", authMode: "login" };
  }
  return { section: "scan", authMode: "login" };
}

class DashboardErrorBoundary extends Component<
  { children: ReactNode },
  { hasError: boolean; message: string }
> {
  constructor(props: { children: ReactNode }) {
    super(props);
    this.state = { hasError: false, message: "" };
  }

  static getDerivedStateFromError(error: Error) {
    return {
      hasError: true,
      message: error.message || "Unexpected rendering error.",
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("PhishSense UI render error:", error, info.componentStack);
  }

  render() {
    if (this.state.hasError) {
      return (
        <main className="loading-screen">
          <div className="panel error-boundary-card">
            <p className="eyebrow">RECOVERY MODE</p>
            <h2>Something went wrong rendering the dashboard</h2>
            <p className="page-subtitle">{this.state.message}</p>
            <button
              type="button"
              className="button button-primary"
              onClick={() => window.location.assign("/")}
            >
              Reload Dashboard
            </button>
          </div>
        </main>
      );
    }
    return this.props.children;
  }
}

const FEATURE_LABELS: Record<string, string> = {
  url_length: "URL length",
  domain_length: "Domain length",
  path_length: "URL path length",
  query_length: "Query string length",
  fragment_length: "URL fragment length",
  num_dots: "Dot count in URL",
  num_hyphens: "Hyphen count in URL",
  num_underscores: "Underscore count in URL",
  num_slashes: "Slash count in URL",
  num_digits: "Digit count in URL",
  num_special_chars: "Special characters in URL",
  has_https: "Uses HTTPS",
  has_ip_address: "Uses raw IP host",
  num_subdomains: "Subdomain count",
  has_port: "Explicit port in URL",
  has_query: "Contains query string",
  has_fragment: "Contains URL fragment",
  domain_entropy: "Domain randomness (entropy)",
  url_entropy: "URL randomness (entropy)",
  suspicious_keywords: "Suspicious URL keywords",
  form_count: "HTML form count",
  login_forms: "Login form count",
  password_fields: "Password input fields",
  hidden_inputs: "Hidden form inputs",
  empty_action_forms: "Forms with empty action",
  external_action_forms: "Forms posting externally",
  total_links: "Total page links",
  external_links: "External links",
  internal_links: "Internal links",
  ip_links: "Links using IP hosts",
  suspicious_link_text: "Suspicious link text",
  script_count: "Script tag count",
  external_scripts: "External scripts",
  inline_scripts: "Inline scripts",
  obfuscated_js: "Obfuscated JavaScript",
  iframe_count: "Iframe count",
  hidden_iframes: "Hidden iframes",
  meta_refresh: "Meta refresh redirect",
  favicon_present: "Favicon present",
  image_count: "Image count",
  external_images: "External images",
  mixed_content: "Mixed HTTP/HTTPS content",
  suspicious_js_events: "Inline JS event handlers",
};

function formatFeatureLabel(feature: string): { label: string; hint: string } {
  if (feature.startsWith("embedding_")) {
    const idx = feature.slice("embedding_".length);
    return {
      label: `Visual signal #${idx}`,
      hint: `OpenCLIP visual embedding dimension ${idx}`,
    };
  }
  return {
    label: FEATURE_LABELS[feature] ?? feature.replaceAll("_", " "),
    hint: feature,
  };
}

function formatPercent(value: number | null | undefined): string {
  return value == null ? "—" : `${(value * 100).toFixed(1)}%`;
}

function formatDate(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return "—";
  }
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(parsed);
}

function App() {
  const initialRoute = useMemo(
    () => parseRouteLocation(window.location.pathname),
    [],
  );
  const [token, setToken] = useState<string | null>(() =>
    sessionStorage.getItem(TOKEN_KEY),
  );
  const [user, setUser] = useState<UserProfile | null>(null);
  const [section, setSection] = useState<Section>(initialRoute.section);
  const [authMode, setAuthMode] = useState<AuthMode>(initialRoute.authMode);
  const [authError, setAuthError] = useState("");
  const [isAuthenticating, setIsAuthenticating] = useState(false);
  const [isInitializing, setIsInitializing] = useState(Boolean(token));
  const [url, setUrl] = useState("");
  const [prediction, setPrediction] = useState<Prediction | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState("");
  const [history, setHistory] = useState<ScanHistoryEntry[]>([]);
  const [historyError, setHistoryError] = useState("");
  const [historyLoading, setHistoryLoading] = useState(false);
  const [deletingScanId, setDeletingScanId] = useState<number | null>(null);
  const [analytics, setAnalytics] = useState<ScanAnalytics | null>(null);
  const [analyticsError, setAnalyticsError] = useState("");
  const [analyticsLoading, setAnalyticsLoading] = useState(false);

  const navigateToSection = useCallback((nextSection: Section) => {
    setSection(nextSection);
    const nextPath = SECTION_TO_PATH[nextSection];
    if (window.location.pathname !== nextPath) {
      window.history.pushState({ section: nextSection }, "", nextPath);
    }
  }, []);

  useEffect(() => {
    const onPopState = () => {
      const parsed = parseRouteLocation(window.location.pathname);
      setSection(parsed.section);
      setAuthMode(parsed.authMode);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const signOut = useCallback((reason?: string) => {
    sessionStorage.removeItem(TOKEN_KEY);
    setToken(null);
    setUser(null);
    setPrediction(null);
    setHistory([]);
    setAnalytics(null);
    setScanError("");
    setHistoryError("");
    setAnalyticsError("");
    setSection("scan");
    if (window.location.pathname !== "/") {
      window.history.replaceState(null, "", "/");
    }
    if (reason) {
      setAuthError(reason);
    }
  }, []);

  const handleAuthFailure = useCallback((error: unknown): boolean => {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      signOut(
        error.status === 401
          ? "Your session has expired. Please sign in again."
          : error.message,
      );
      return true;
    }
    return false;
  }, [signOut]);

  const loadHistory = useCallback(async (accessToken: string) => {
    setHistoryLoading(true);
    setHistoryError("");
    try {
      setHistory(await api.history(accessToken));
    } catch (error) {
      if (!handleAuthFailure(error)) {
        setHistoryError(
          error instanceof Error ? error.message : "Could not load scan history.",
        );
      }
    } finally {
      setHistoryLoading(false);
    }
  }, [handleAuthFailure]);

  const loadAnalytics = useCallback(async (accessToken: string) => {
    setAnalyticsLoading(true);
    setAnalyticsError("");
    try {
      setAnalytics(await api.analytics(accessToken));
    } catch (error) {
      if (!handleAuthFailure(error)) {
        setAnalyticsError(
          error instanceof Error ? error.message : "Could not load analytics.",
        );
      }
    } finally {
      setAnalyticsLoading(false);
    }
  }, [handleAuthFailure]);

  useEffect(() => {
    if (!token) {
      setIsInitializing(false);
      return;
    }
    if (user) {
      setIsInitializing(false);
      return;
    }
    let active = true;
    void api.currentUser(token)
      .then((profile) => {
        if (!active) return;
        setUser(profile);
        void loadHistory(token);
        void loadAnalytics(token);
      })
      .catch((error) => {
        if (!active) return;
        if (!handleAuthFailure(error)) {
          signOut(
            error instanceof Error
              ? error.message
              : "Could not restore your session.",
          );
        }
      })
      .finally(() => {
        if (active) setIsInitializing(false);
      });
    return () => {
      active = false;
    };
  }, [handleAuthFailure, loadAnalytics, loadHistory, signOut, token, user]);

  const handleAuthenticate = async (form: FormData) => {
    const username = String(form.get("username") ?? "").trim();
    const password = String(form.get("password") ?? "");
    setAuthError("");
    setIsAuthenticating(true);
    try {
      if (authMode === "register") {
        await api.register({
          username,
          email: String(form.get("email") ?? "").trim(),
          full_name: String(form.get("full_name") ?? "").trim(),
          password,
        });
      }
      const login = await api.login(username, password);
      const profile = await api.currentUser(login.access_token);
      sessionStorage.setItem(TOKEN_KEY, login.access_token);
      setUser(profile);
      setToken(login.access_token);
      setAuthMode("login");
      const currentTarget = parseRouteLocation(window.location.pathname);
      if (window.location.pathname === "/login" || window.location.pathname === "/register") {
        window.history.replaceState(null, "", SECTION_TO_PATH[currentTarget.section]);
      }
      void loadHistory(login.access_token);
      void loadAnalytics(login.access_token);
    } catch (error) {
      setAuthError(
        error instanceof Error ? error.message : "Authentication failed.",
      );
    } finally {
      setIsAuthenticating(false);
    }
  };

  const handleScan = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!token) return;
    setIsScanning(true);
    setScanError("");
    setPrediction(null);
    try {
      const result = await api.predict(url.trim(), token);
      setPrediction(result);
      void loadHistory(token);
      void loadAnalytics(token);
    } catch (error) {
      if (!handleAuthFailure(error)) {
        setScanError(
          error instanceof Error ? error.message : "The URL could not be analyzed.",
        );
      }
    } finally {
      setIsScanning(false);
    }
  };

  const handleDeleteScan = async (scanId: number) => {
    if (!token) return;
    setDeletingScanId(scanId);
    setHistoryError("");
    try {
      await api.deleteScan(scanId, token);
      setHistory((prev) => prev.filter((item) => item.scan_id !== scanId));
      void loadAnalytics(token);
    } catch (error) {
      if (!handleAuthFailure(error)) {
        setHistoryError(
          error instanceof Error ? error.message : "Could not delete scan.",
        );
      }
    } finally {
      setDeletingScanId(null);
    }
  };

  const pageHeading = useMemo(() => {
    if (section === "monitor") {
      return {
        eyebrow: "REAL-TIME AI INTELLIGENCE",
        title: "Live threat monitor",
        subtitle: "Monitor active tabs with multi-modal AI fusion, brand detection, OCR, and timelines.",
      };
    }
    if (section === "history") {
      return {
        eyebrow: "YOUR ACTIVITY",
        title: "Scan history",
        subtitle: "Review the websites you have analyzed.",
      };
    }
    if (section === "analytics") {
      return {
        eyebrow: "INSIGHTS",
        title: "Analytics",
        subtitle: "A clear view of your recent detection activity.",
      };
    }
    return {
      eyebrow: "THREAT ANALYSIS",
      title: "Scan a website",
      subtitle: "Analyze a URL and understand what influenced the result.",
    };
  }, [section]);

  if (isInitializing) {
    return (
      <DashboardErrorBoundary>
        <LoadingScreen />
      </DashboardErrorBoundary>
    );
  }
  if (!user || !token) {
    return (
      <DashboardErrorBoundary>
        <AuthScreen
          mode={authMode}
          error={authError}
          busy={isAuthenticating}
          onSubmit={handleAuthenticate}
          onModeChange={(mode) => {
            setAuthMode(mode);
            setAuthError("");
          }}
        />
      </DashboardErrorBoundary>
    );
  }

  return (
    <DashboardErrorBoundary>
      <div className="app-shell">
        <aside className="sidebar">
          <Brand />
          <div className="workspace-label">WORKSPACE</div>
          <nav className="side-nav" aria-label="Main navigation">
            <NavButton
              active={section === "scan"}
              label="New scan"
              marker="＋"
              onClick={() => navigateToSection("scan")}
            />
            <NavButton
              active={section === "monitor"}
              label="Live monitor"
              marker="◉"
              onClick={() => navigateToSection("monitor")}
            />
            <NavButton
              active={section === "history"}
              label="Scan history"
              marker="◷"
              onClick={() => navigateToSection("history")}
            />
            <NavButton
              active={section === "analytics"}
              label="Analytics"
              marker="▥"
              onClick={() => navigateToSection("analytics")}
            />
          </nav>
        <div className="sidebar-bottom">
          <div className="sidebar-note">
            <span className="online-dot" />
            <div>
              <strong>Protection active</strong>
              <span>PhishSense is ready</span>
            </div>
          </div>
          <button type="button" className="profile-button" onClick={() => signOut()}>
            <span className="avatar">{user.full_name.charAt(0).toUpperCase()}</span>
            <span className="profile-copy">
              <strong>{user.full_name}</strong>
              <span>Sign out</span>
            </span>
            <span className="profile-more">↗</span>
          </button>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">
            <span>PhishSense</span>
            <span className="breadcrumb-separator">/</span>
            <strong>{pageHeading.title}</strong>
          </div>
          <div className="topbar-status">
            <span className="online-dot" />
            Session active
          </div>
        </header>

        <div className="page-content">
          <section className="page-heading">
            <div>
              <p className="eyebrow">{pageHeading.eyebrow}</p>
              <h1>{pageHeading.title}</h1>
              <p className="page-subtitle">{pageHeading.subtitle}</p>
            </div>
            <div className="secure-chip"><span>◆</span> MULTI-LAYER ANALYSIS</div>
          </section>

          {section === "scan" && (
            <ScanView
              url={url}
              onUrlChange={setUrl}
              onSubmit={handleScan}
              result={prediction}
              loading={isScanning}
              error={scanError}
            />
          )}
          {section === "monitor" && <LiveMonitorView />}
          {section === "history" && (
            <HistoryView
              history={history}
              loading={historyLoading}
              deletingId={deletingScanId}
              error={historyError}
              onRefresh={() => void loadHistory(token)}
              onDelete={(scanId) => void handleDeleteScan(scanId)}
            />
          )}
          {section === "analytics" && (
            <AnalyticsView
              analytics={analytics}
              loading={analyticsLoading}
              error={analyticsError}
              onRefresh={() => void loadAnalytics(token)}
            />
          )}
          <footer className="page-footer">
            <span>PhishSense uses URL, page structure, and visual signals.</span>
            <span>Keep your account credentials private.</span>
          </footer>
        </div>
      </main>
      </div>
    </DashboardErrorBoundary>
  );
}

function LoadingScreen() {
  return (
    <div className="loading-screen">
      <div className="brand-mark"><BrandGlyph /></div>
      <span className="loading-spinner" />
      <p>Connecting to PhishSense</p>
    </div>
  );
}

function BrandGlyph() {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true">
      <path d="M16 3 27 7v8c0 7.1-4.6 12-11 14C9.6 27 5 22.1 5 15V7l11-4Z" />
      <path d="m11.5 15.5 3 3 6-6" />
    </svg>
  );
}

function Brand() {
  return (
    <div className="brand">
      <div className="brand-mark"><BrandGlyph /></div>
      <div className="brand-wordmark">Phish<span>Sense</span><small>THREAT INTELLIGENCE</small></div>
    </div>
  );
}

function NavButton({
  active,
  label,
  marker,
  onClick,
}: {
  active: boolean;
  label: string;
  marker: string;
  onClick: () => void;
}) {
  return (
    <button
      className={`nav-button${active ? " active" : ""}`}
      aria-current={active ? "page" : undefined}
      onClick={onClick}
    >
      <span className="nav-marker" aria-hidden="true">{marker}</span>
      {label}
      {active && <span className="nav-active-indicator" />}
    </button>
  );
}

function AuthScreen({
  mode,
  error,
  busy,
  onSubmit,
  onModeChange,
}: {
  mode: AuthMode;
  error: string;
  busy: boolean;
  onSubmit: (data: FormData) => void;
  onModeChange: (mode: AuthMode) => void;
}) {
  const isRegister = mode === "register";
  return (
    <main className="auth-page">
      <div className="auth-background-grid" />
      <div className="auth-card">
        <div className="auth-brand"><Brand /></div>
        <p className="eyebrow">{isRegister ? "GET STARTED" : "SECURE ACCESS"}</p>
        <h1>{isRegister ? "Create your account" : "Welcome back"}</h1>
        <p className="auth-subtitle">
          {isRegister
            ? "Set up your workspace to start analyzing suspicious websites."
            : "Sign in to review scans and protect your workspace."}
        </p>
        <form
          className="auth-form"
          onSubmit={(event) => {
            event.preventDefault();
            void onSubmit(new FormData(event.currentTarget));
          }}
        >
          {isRegister && (
            <>
              <label>
                Full name
                <input name="full_name" autoComplete="name" required maxLength={100} />
              </label>
              <label>
                Email address
                <input name="email" type="email" autoComplete="email" required />
              </label>
            </>
          )}
          <label>
            Username
            <input name="username" autoComplete="username" minLength={3} maxLength={50} required />
          </label>
          <label>
            Password
            <input
              name="password"
              type="password"
              autoComplete={isRegister ? "new-password" : "current-password"}
              minLength={isRegister ? 8 : 1}
              required
            />
          </label>
          {error && <ErrorBanner message={error} />}
          <button className="button button-primary auth-submit" disabled={busy}>
            {busy ? "Please wait…" : isRegister ? "Create account" : "Sign in"}
            {!busy && <span aria-hidden="true">→</span>}
          </button>
        </form>
        <p className="auth-switch">
          {isRegister ? "Already have an account?" : "New to PhishSense?"}{" "}
          <button
            type="button"
            onClick={() => onModeChange(isRegister ? "login" : "register")}
          >
            {isRegister ? "Sign in" : "Create account"}
          </button>
        </p>
        <div className="auth-security"><span>◆</span> Your session is stored only in this browser tab.</div>
      </div>
      <div className="auth-aside">
        <div className="auth-aside-content">
          <span className="aside-kicker">INTELLIGENCE THAT PROTECTS</span>
          <h2>See the signals.<br /><span>Stop the threat.</span></h2>
          <p>Analyze suspicious destinations with URL, webpage, and visual indicators in one place.</p>
          <div className="signal-stack">
            <div><span className="signal-icon">01</span><span><strong>URL intelligence</strong><small>Inspect structure and domain signals</small></span><i>✓</i></div>
            <div><span className="signal-icon">02</span><span><strong>Page analysis</strong><small>Review content and visual patterns</small></span><i>✓</i></div>
            <div><span className="signal-icon">03</span><span><strong>Explainable results</strong><small>Understand the factors behind a scan</small></span><i>✓</i></div>
          </div>
        </div>
      </div>
    </main>
  );
}

function ScanView({
  url,
  onUrlChange,
  onSubmit,
  result,
  loading,
  error,
}: {
  url: string;
  onUrlChange: (value: string) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  result: Prediction | null;
  loading: boolean;
  error: string;
}) {
  return (
    <div className="scan-layout">
      <section className="panel scan-panel">
        <div className="panel-heading">
          <div className="panel-icon">⌕</div>
          <div><h2>Website URL</h2><p>Enter the complete address you want to check.</p></div>
        </div>
        <form className="scan-form" onSubmit={onSubmit}>
          <label htmlFor="website-url">URL to analyze</label>
          <div className="url-input-wrap">
            <span className="url-prefix" aria-hidden="true">↗</span>
            <input
              id="website-url"
              type="url"
              placeholder="https://portal.organization.tld/login"
              value={url}
              onChange={(event) => onUrlChange(event.target.value)}
              required
            />
            {url && (
              <button
                type="button"
                className="clear-input"
                aria-label="Clear URL"
                onClick={() => onUrlChange("")}
              >×</button>
            )}
          </div>
          <p className="input-hint">Only scan websites you are authorized to analyze.</p>
          {error && <ErrorBanner message={error} />}
          <button className="button button-primary scan-submit" disabled={loading || !url.trim()}>
            {loading ? <><span className="button-spinner" /> Analyzing website…</> : <>Analyze URL <span aria-hidden="true">→</span></>}
          </button>
        </form>
        <div className="analysis-flow">
          <div><span className="flow-number">01</span><span><strong>Capture</strong><small>Page and screenshot</small></span></div>
          <span className="flow-line" />
          <div><span className="flow-number">02</span><span><strong>Analyze</strong><small>URL, DOM, visuals</small></span></div>
          <span className="flow-line" />
          <div><span className="flow-number">03</span><span><strong>Explain</strong><small>Prediction signals</small></span></div>
        </div>
      </section>

      {result ? (
        <PredictionCard result={result} />
      ) : (
        <section className="result-placeholder">
          <div className="placeholder-art">
            <div className="placeholder-orbit orbit-one" />
            <div className="placeholder-orbit orbit-two" />
            <div className="placeholder-shield"><BrandGlyph /></div>
            <span className="orbit-dot dot-one" /><span className="orbit-dot dot-two" />
          </div>
          <p className="eyebrow">YOUR RESULTS</p>
          <h2>Ready when you are</h2>
          <p>Submit a website URL to see its detection result, confidence, and the strongest contributing signals.</p>
          <div className="placeholder-tags"><span>URL signals</span><span>DOM analysis</span><span>Visual context</span></div>
        </section>
      )}
    </div>
  );
}

function PredictionCard({ result }: { result: Prediction }) {
  const [showAllSignals, setShowAllSignals] = useState(false);
  const isPhishing = result.label === "phishing";
  const contributions = showAllSignals
    ? result.top_feature_contributions
    : result.top_feature_contributions.slice(0, 5);
  const maxAbsShap = Math.max(
    0.001,
    ...contributions.map((item) => Math.abs(item.shap_value)),
  );
  return (
    <section className={`prediction-card${isPhishing ? " danger" : " safe"}`} aria-live="polite">
      <div className="result-topline">
        <span className={`result-state ${isPhishing ? "state-danger" : "state-safe"}`}>
          <span className="state-dot" /> {isPhishing ? "THREAT DETECTED" : "NO THREAT DETECTED"}
        </span>
        <span className="result-id">SCAN #{result.scan_id}</span>
      </div>
      <div className="result-verdict">
        <div className={`verdict-symbol ${isPhishing ? "verdict-danger" : "verdict-safe"}`}>
          {isPhishing ? "!" : <span aria-hidden="true">✓</span>}
        </div>
        <div>
          <p className="eyebrow">CLASSIFICATION</p>
          <h2>{isPhishing ? "Likely phishing" : "Likely legitimate"}</h2>
          <p className="verdict-copy">
            {isPhishing
              ? "This website has signals commonly associated with phishing."
              : "No strong phishing indicators were found in this analysis."}
          </p>
        </div>
      </div>
      <div className="confidence-block">
        <div className="confidence-label"><span>Model confidence</span><strong>{formatPercent(result.confidence)}</strong></div>
        <div className="confidence-track"><span style={{ width: formatPercent(result.confidence) }} /></div>
        <div className="probability-row">
          <span><i className="probability-dot phishing-dot" />Phishing <strong>{formatPercent(result.class_probabilities.phishing)}</strong></span>
          <span><i className="probability-dot legitimate-dot" />Legitimate <strong>{formatPercent(result.class_probabilities.legitimate)}</strong></span>
        </div>
      </div>
      <div className="explanation-block">
        <div className="explanation-heading">
          <div><h3>Why this result?</h3><p>Top contributing model signals</p></div>
          <div className="explanation-actions">
            {result.top_feature_contributions.length > 5 && (
              <button
                type="button"
                className="explain-toggle"
                onClick={() => setShowAllSignals((prev) => !prev)}
              >
                {showAllSignals ? "Top 5" : `All ${result.top_feature_contributions.length}`}
              </button>
            )}
            <span className="explain-badge">SHAP</span>
          </div>
        </div>
        {contributions.length ? (
          <div className="contribution-list">
            {contributions.map((item, idx) => (
              <ContributionRow
                key={`${idx}-${item.feature}`}
                item={item}
                maxAbsShap={maxAbsShap}
              />
            ))}
          </div>
        ) : (
          <p className="empty-inline">No feature contributions were provided for this scan.</p>
        )}
      </div>
    </section>
  );
}

function ContributionRow({
  item,
  maxAbsShap,
}: {
  item: import("./api").FeatureContribution;
  maxAbsShap: number;
}) {
  const towardPhishing = item.direction === "toward_phishing";
  const { label, hint } = formatFeatureLabel(item.feature);
  const barPercent = Math.min(100, Math.max(6, (Math.abs(item.shap_value) / maxAbsShap) * 100));
  return (
    <div className="contribution-row">
      <span className={`contribution-icon ${towardPhishing ? "contribution-risk" : "contribution-safe"}`}>
        {towardPhishing ? "↑" : "↓"}
      </span>
      <div className="contribution-main">
        <span className="contribution-name" title={hint}>{label}</span>
        <div className="contribution-bar-track" aria-hidden="true">
          <span
            className={`contribution-bar-fill ${towardPhishing ? "bar-risk" : "bar-safe"}`}
            style={{ width: `${barPercent.toFixed(1)}%` }}
          />
        </div>
      </div>
      <span className="contribution-value" title="Observed feature value">
        x: {item.value.toLocaleString(undefined, { maximumFractionDigits: 3 })}
      </span>
      <span className="contribution-shap" title="SHAP contribution">
        {item.shap_value > 0 ? "+" : ""}
        {item.shap_value.toFixed(3)}
      </span>
      <span className={`contribution-direction ${towardPhishing ? "text-danger" : "text-safe"}`}>
        {towardPhishing ? "Risk" : "Safe"}
      </span>
    </div>
  );
}

function HistoryView({
  history,
  loading,
  deletingId,
  error,
  onRefresh,
  onDelete,
}: {
  history: ScanHistoryEntry[];
  loading: boolean;
  deletingId: number | null;
  error: string;
  onRefresh: () => void;
  onDelete: (scanId: number) => void;
}) {
  const [query, setQuery] = useState("");
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>("all");
  const [expandedScanId, setExpandedScanId] = useState<number | null>(null);

  const filteredHistory = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    return history.filter((scan) => {
      if (verdictFilter !== "all" && scan.prediction !== verdictFilter) {
        return false;
      }
      if (normalizedQuery && !scan.url.toLowerCase().includes(normalizedQuery)) {
        return false;
      }
      return true;
    });
  }, [history, query, verdictFilter]);

  return (
    <section className="panel data-panel">
      <div className="panel-toolbar">
        <div><h2>Recent scans</h2><p>Select a scan to inspect its SHAP signals, or remove old entries.</p></div>
        <button type="button" className="button button-secondary" onClick={onRefresh} disabled={loading}>
          <span className={loading ? "refresh-icon spinning" : "refresh-icon"}>↻</span>
          {loading ? "Refreshing" : "Refresh"}
        </button>
      </div>
      {history.length > 0 && (
        <div className="history-controls">
          <input
            type="search"
            className="history-search"
            placeholder="Filter by URL…"
            aria-label="Filter scan history by URL"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
          <div className="history-filter-pills" role="group" aria-label="Filter by verdict">
            {(["all", "phishing", "legitimate"] as const).map((filterOption) => (
              <button
                key={filterOption}
                type="button"
                className={`filter-pill${verdictFilter === filterOption ? " active" : ""}`}
                onClick={() => setVerdictFilter(filterOption)}
              >
                {filterOption === "all" ? "All" : filterOption === "phishing" ? "Phishing" : "Legitimate"}
              </button>
            ))}
          </div>
        </div>
      )}
      {error && <ErrorBanner message={error} />}
      {loading && history.length === 0 ? (
        <LoadingInline label="Loading your scans…" />
      ) : history.length === 0 ? (
        <EmptyState title="No scans yet" message="Your analyzed URLs will appear here after your first scan." />
      ) : filteredHistory.length === 0 ? (
        <EmptyState title="No matching scans" message="Try clearing your search query or verdict filter." />
      ) : (
        <div className="table-scroll">
          <table>
            <thead><tr><th>WEBSITE</th><th>RESULT</th><th>CONFIDENCE</th><th>SCANNED</th><th>ACTIONS</th></tr></thead>
            <tbody>
              {filteredHistory.map((scan) => {
                const expanded = expandedScanId === scan.scan_id;
                const maxAbs = Math.max(
                  0.001,
                  ...scan.explanation_summary.slice(0, 5).map((c) => Math.abs(c.shap_value)),
                );
                return (
                  <FragmentRow
                    key={scan.scan_id}
                    scan={scan}
                    expanded={expanded}
                    deleting={deletingId === scan.scan_id}
                    maxAbsShap={maxAbs}
                    onToggle={() => setExpandedScanId(expanded ? null : scan.scan_id)}
                    onDelete={() => onDelete(scan.scan_id)}
                  />
                );
              })}
            </tbody>
          </table>
          <div className="table-caption">
            Showing {filteredHistory.length} of {history.length} recent {history.length === 1 ? "scan" : "scans"}.
          </div>
        </div>
      )}
    </section>
  );
}

function FragmentRow({
  scan,
  expanded,
  deleting,
  maxAbsShap,
  onToggle,
  onDelete,
}: {
  scan: ScanHistoryEntry;
  expanded: boolean;
  deleting: boolean;
  maxAbsShap: number;
  onToggle: () => void;
  onDelete: () => void;
}) {
  return (
    <>
      <tr className={expanded ? "history-row-active" : undefined}>
        <td>
          <span className="table-url-icon">↗</span>
          <button
            type="button"
            className="table-url-button"
            title={scan.url}
            aria-expanded={expanded}
            onClick={onToggle}
          >
            {scan.url}
          </button>
        </td>
        <td><ResultPill label={scan.prediction} /></td>
        <td><span className="table-confidence">{formatPercent(scan.confidence)}</span></td>
        <td className="table-date">{formatDate(scan.timestamp)}</td>
        <td className="table-actions">
          <button type="button" className="table-action-link" onClick={onToggle}>
            {expanded ? "Hide" : "Details"}
          </button>
          <button
            type="button"
            className="table-action-delete"
            disabled={deleting}
            onClick={onDelete}
          >
            {deleting ? "…" : "Delete"}
          </button>
        </td>
      </tr>
      {expanded && (
        <tr className="history-detail-row">
          <td colSpan={5}>
            <div className="history-detail-card">
              {scan.class_probabilities && (
                <div className="history-detail-probs">
                  <span>Phishing: <strong>{formatPercent(scan.class_probabilities.phishing)}</strong></span>
                  <span>Legitimate: <strong>{formatPercent(scan.class_probabilities.legitimate)}</strong></span>
                  <span>Scan #{scan.scan_id}</span>
                </div>
              )}
              {scan.explanation_summary.length ? (
                <div className="contribution-list">
                  {scan.explanation_summary.slice(0, 5).map((item, idx) => (
                    <ContributionRow
                      key={`${scan.scan_id}-${idx}-${item.feature}`}
                      item={item}
                      maxAbsShap={maxAbsShap}
                    />
                  ))}
                </div>
              ) : (
                <p className="empty-inline">No SHAP feature contributions stored for this scan.</p>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function ResultPill({ label }: { label: "phishing" | "legitimate" }) {
  const safe = label === "legitimate";
  return <span className={`result-pill ${safe ? "pill-safe" : "pill-danger"}`}><i />{safe ? "Legitimate" : "Phishing"}</span>;
}

function AnalyticsView({
  analytics,
  loading,
  error,
  onRefresh,
}: {
  analytics: ScanAnalytics | null;
  loading: boolean;
  error: string;
  onRefresh: () => void;
}) {
  const average = analytics?.confidence.average ?? null;
  const maximumActivity = Math.max(
    1,
    ...(analytics?.recent_activity.map((day) => day.total_scans) ?? []),
  );
  return (
    <div className="analytics-content">
      <div className="analytics-toolbar">
        <span className="analytics-range"><span>◷</span> Last 7 days</span>
        <button className="button button-secondary" onClick={onRefresh} disabled={loading}>
          <span className={loading ? "refresh-icon spinning" : "refresh-icon"}>↻</span>
          {loading ? "Refreshing" : "Refresh"}
        </button>
      </div>
      {error && <ErrorBanner message={error} />}
      {loading && !analytics ? (
        <LoadingInline label="Loading your analytics…" />
      ) : analytics ? (
        <>
          <div className="stats-grid">
            <StatCard label="Total scans" value={String(analytics.total_scans)} footnote="All-time in your account" accent="blue" marker="Σ" />
            <StatCard label="Phishing detected" value={String(analytics.phishing_scans)} footnote="Threats identified" accent="red" marker="!" />
            <StatCard label="Legitimate" value={String(analytics.legitimate_scans)} footnote="No threat detected" accent="green" marker="✓" />
            <StatCard label="Average confidence" value={formatPercent(average)} footnote="Across all your scans" accent="violet" marker="◌" />
          </div>
          <section className="panel activity-panel">
            <div className="panel-toolbar">
              <div><h2>Scan activity</h2><p>Daily scan volume over the last seven days.</p></div>
              <div className="chart-legend"><span><i className="legend-total" />Total</span><span><i className="legend-phishing" />Phishing</span></div>
            </div>
            <ActivityChart days={analytics.recent_activity} maximum={maximumActivity} />
          </section>
          <div className="analytics-bottom">
            <section className="panel confidence-panel">
              <div><h2>Confidence range</h2><p>Prediction confidence distribution.</p></div>
              <div className="confidence-stat-row">
                <span>Minimum<strong>{formatPercent(analytics.confidence.minimum)}</strong></span>
                <span>Average<strong>{formatPercent(average)}</strong></span>
                <span>Maximum<strong>{formatPercent(analytics.confidence.maximum)}</strong></span>
              </div>
            </section>
            <section className="insight-card">
              <span className="insight-mark">i</span>
              <div><strong>About these metrics</strong><p>Statistics include scans saved to your account. Activity is grouped by UTC calendar day.</p></div>
            </section>
          </div>
        </>
      ) : (
        <EmptyState title="Analytics unavailable" message="We could not load your scan metrics. Try refreshing." />
      )}
    </div>
  );
}

function StatCard({
  label,
  value,
  footnote,
  accent,
  marker,
}: {
  label: string;
  value: string;
  footnote: string;
  accent: "blue" | "red" | "green" | "violet";
  marker: string;
}) {
  return (
    <section className="panel stat-card">
      <div className={`stat-marker marker-${accent}`}>{marker}</div>
      <p>{label}</p>
      <strong className="stat-value">{value}</strong>
      <span className="stat-footnote">{footnote}</span>
    </section>
  );
}

function ActivityChart({
  days,
  maximum,
}: {
  days: DailyActivity[];
  maximum: number;
}) {
  return (
    <div className="activity-chart" role="img" aria-label="Daily scan activity chart">
      <div className="chart-guides"><span /><span /><span /><span /></div>
      <div className="chart-columns">
        {days.map((day) => {
          const height = day.total_scans === 0
            ? 2
            : Math.max(9, (day.total_scans / maximum) * 100);
          const phishingHeight = day.total_scans === 0
            ? 0
            : Math.min(100, (day.phishing_scans / day.total_scans) * 100);
          return (
            <div
              className="chart-day"
              key={day.date}
              title={`${day.date}: ${day.total_scans} total (${day.phishing_scans} phishing, ${day.legitimate_scans} legitimate)`}
            >
              <div className="chart-bar-wrap">
                <div className="chart-bar" style={{ height: `${height}%` }}>
                  {phishingHeight > 0 && <span className="chart-bar-phishing" style={{ height: `${phishingHeight}%` }} />}
                </div>
              </div>
              <span className="chart-day-label">
                {(() => {
                  const d = new Date(`${day.date}T12:00:00Z`);
                  return Number.isNaN(d.getTime())
                    ? day.date
                    : new Intl.DateTimeFormat(undefined, { weekday: "short" }).format(d);
                })()}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function EmptyState({ title, message }: { title: string; message: string }) {
  return (
    <div className="empty-state">
      <div className="empty-state-icon">⌕</div>
      <h3>{title}</h3>
      <p>{message}</p>
    </div>
  );
}

function LoadingInline({ label }: { label: string }) {
  return <div className="loading-inline"><span className="loading-spinner" />{label}</div>;
}

function ErrorBanner({ message }: { message: string }) {
  return <div className="error-banner" role="alert"><span>!</span><p>{message}</p></div>;
}

export default App;
