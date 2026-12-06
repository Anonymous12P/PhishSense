export interface UserProfile {
  id: number;
  username: string;
  email: string;
  full_name: string;
}

export interface FeatureContribution {
  feature: string;
  value: number;
  shap_value: number;
  direction: "toward_phishing" | "toward_legitimate";
}

export interface ClassProbabilities {
  phishing: number;
  legitimate: number;
}

export interface Prediction {
  scan_id: number;
  label: "phishing" | "legitimate";
  confidence: number;
  class_probabilities: ClassProbabilities;
  top_feature_contributions: FeatureContribution[];
}

export interface ScanHistoryEntry {
  scan_id: number;
  url: string;
  prediction: "phishing" | "legitimate";
  confidence: number;
  class_probabilities: ClassProbabilities | null;
  explanation_summary: FeatureContribution[];
  timestamp: string;
}

export interface DailyActivity {
  date: string;
  total_scans: number;
  phishing_scans: number;
  legitimate_scans: number;
}

export interface ScanAnalytics {
  total_scans: number;
  phishing_scans: number;
  legitimate_scans: number;
  confidence: {
    average: number | null;
    minimum: number | null;
    maximum: number | null;
  };
  recent_activity: DailyActivity[];
}

export interface ScoreBreakdown {
  url: number;
  dom: number;
  visual: number;
  brand: number;
  behavior: number;
  credential: number;
}

export interface TimelineEventRead {
  id?: number | null;
  tab_id: string;
  url: string;
  title: string;
  event_type: string;
  prediction: string;
  confidence?: number | null;
  risk_score?: number | null;
  trigger_reason?: string | null;
  cache_hit: boolean;
  reasons: string[];
  timestamp: string;
}

export interface TabTimelineResponse {
  tab_id: string;
  url: string;
  title: string;
  scan_count: number;
  latest_prediction: string | null;
  latest_risk_score: number | null;
  latest_confidence: number | null;
  latest_threat_level: string | null;
  detected_brand: string | null;
  visual_similarity_score: number;
  brand_impersonation: boolean;
  ocr_text_excerpt: string;
  ocr_keywords: string[];
  latency_ms: number;
  score_breakdown: ScoreBreakdown | null;
  reasons: string[];
  top_feature_contributions: FeatureContribution[];
  screenshot_preview: string | null;
  last_scan_at: string | null;
  events: TimelineEventRead[];
}

export interface RealtimeStatsResponse {
  visual_hits: number;
  visual_misses: number;
  dom_hits: number;
  dom_misses: number;
  response_hits: number;
  response_misses: number;
  throttled_requests: number;
  tracked_tabs: number;
  total_scans: number;
}

export interface RealtimeScanResponse {
  url: string;
  title: string;
  prediction: "safe" | "suspicious" | "phishing";
  raw_label: "legitimate" | "phishing";
  confidence: number;
  risk_score: number;
  detected_brand: string | null;
  visual_similarity_score: number;
  brand_impersonation: boolean;
  latency_ms: number;
  threat_level: string;
  score_breakdown: ScoreBreakdown;
  reasons: string[];
  top_feature_contributions: FeatureContribution[];
  scanned_at: string;
}

const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || "/api/v1"
).replace(/\/+$/, "");

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function request<T>(
  path: string,
  options: {
    token?: string | null;
    method?: "GET" | "POST" | "DELETE";
    body?: unknown;
  } = {},
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method: options.method ?? "GET",
      headers: {
        Accept: "application/json",
        ...(options.body === undefined
          ? {}
          : { "Content-Type": "application/json" }),
        ...(options.token
          ? { Authorization: `Bearer ${options.token}` }
          : {}),
      },
      ...(options.body === undefined
        ? {}
        : { body: JSON.stringify(options.body) }),
    });
  } catch {
    throw new ApiError(
      "Could not reach the PhishSense API. Check that the backend is running.",
      0,
    );
  }

  if (!response.ok) {
    let message = `Request failed (${response.status}).`;
    try {
      const payload: unknown = await response.json();
      if (typeof payload === "object" && payload !== null) {
        const detail = "detail" in payload ? payload.detail : undefined;
        const error = "error" in payload ? payload.error : undefined;
        if (typeof detail === "string") {
          message = detail;
        } else if (Array.isArray(detail)) {
          const formatted = detail
            .map((entry) =>
              typeof entry === "object" && entry !== null && "msg" in entry && typeof entry.msg === "string"
                ? entry.msg
                : null,
            )
            .filter((msg): msg is string => Boolean(msg))
            .join(" ");
          if (formatted) {
            message = formatted;
          }
        } else if (
          typeof error === "object" &&
          error !== null &&
          "message" in error &&
          typeof error.message === "string"
        ) {
          message = error.message;
        }
      }
    } catch {
      // Keep the HTTP status message when the server does not return JSON.
    }
    throw new ApiError(message, response.status);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export const api = {
  login: (username: string, password: string) =>
    request<{ access_token: string }>("/auth/login", {
      method: "POST",
      body: { username, password },
    }),

  register: (input: {
    username: string;
    email: string;
    full_name: string;
    password: string;
  }) =>
    request<UserProfile>("/auth/register", {
      method: "POST",
      body: input,
    }),

  currentUser: (token: string) =>
    request<UserProfile>("/auth/me", { token }),

  predict: (url: string, token: string) =>
    request<Prediction>("/predict", {
      method: "POST",
      token,
      body: { url },
    }),

  history: (token: string) =>
    request<ScanHistoryEntry[]>("/scans?skip=0&limit=50", { token }),

  deleteScan: (scanId: number, token: string) =>
    request<void>(`/scans/${scanId}`, {
      method: "DELETE",
      token,
    }),

  analytics: (token: string) =>
    request<ScanAnalytics>("/analytics", { token }),

  realtimeTimelines: () =>
    request<TabTimelineResponse[]>("/timeline"),

  realtimeStats: () =>
    request<RealtimeStatsResponse>("/realtime/stats"),

  realtimeScan: (payload: Record<string, unknown>) =>
    request<RealtimeScanResponse>("/realtime/scan", {
      method: "POST",
      body: payload,
    }),

  clearTimeline: (tabId: string) =>
    request<void>(`/timeline/${encodeURIComponent(tabId)}`, {
      method: "DELETE",
    }),
};
