# PhishSense Security Architecture

## Overview

Because PhishSense fetches and renders untrusted external URLs while persisting user-owned scan history, security controls span input validation, SSRF mitigation, authentication/authorization, rate limiting, and safe error handling.

## Design Decisions & Threat Controls

1. **SSRF & Redirect Defense (`validate_public_target` + `WebsiteCaptureService`):**
   - Rejects non-`http`/`https` schemes, embedded credentials (`user:pass@`), `localhost`, `.localhost`, `.local`, `.internal`, and any hostname resolving to non-global IP addresses (`is_global == False`).
   - Intercepts navigation requests inside Playwright via `route.fetch(max_redirects=0)` and re-validates `Location` redirect targets before Chromium follows 30x redirects, preventing internal network/metadata-service pivoting.
2. **Authentication & Account Enforcement:**
   - Bcrypt password hashing via `passlib`.
   - HS256 JWTs requiring `exp` (`options={"require_exp": True}`).
   - `User.is_active` enforced at both `POST /api/v1/auth/login` and `_resolve_user_from_token` (`403 Forbidden`).
   - Missing `SECRET_KEY` raises `RuntimeError` (never masked as `401`) and fails fast at startup when `ENVIRONMENT=production`.
3. **Authorization:** `ScanService.get_scan` and `delete_scan` verify `scan.user_id == current_user.id` (`403 Forbidden` otherwise).
4. **Abuse & Resource Exhaustion Controls:**
   - Per-client sliding-window rate limits on `/api/v1/auth/register`, `/api/v1/auth/login`, and `/api/v1/predict` (`429 Too Many Requests` + `Retry-After`).
   - Bounded concurrency (`asyncio.Semaphore`) around `/api/v1/predict`.
5. **Security Headers:** Production Nginx config sets `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, and `Strict-Transport-Security` (TLS).

## Diagrams

```mermaid
flowchart TD
    REQ["POST /api/v1/predict"] --> RL{"Rate Limit OK?"}
    RL -->|"No"| R429["429 Too Many Requests"]
    RL -->|"Yes"| SSRF1{"Initial Host Public?"}
    SSRF1 -->|"No"| R422["422 Unprocessable Content"]
    SSRF1 -->|"Yes"| SEM["Acquire Predict Semaphore"]
    SEM --> NAV["Playwright route.fetch(max_redirects=0)"]
    NAV --> SSRF2{"Redirect Hop Public?"}
    SSRF2 -->|"No"| ABORT["Abort Route -> 502"]
    SSRF2 -->|"Yes"| INF["Extract + Predict + Unlink Screenshot"]
```

> **[Diagram Placeholder]:** Insert threat-model / trust-boundary diagram (`security-threat-model.png`) if needed for security review.

## Configuration

- `SECRET_KEY`: Mandatory >= 32 random characters in production (`Settings.validate_startup()`).
- `RATE_LIMIT_ENABLED`, `PREDICT_RATE_LIMIT_PER_MINUTE`, `PREDICT_MAX_CONCURRENCY`, `AUTH_RATE_LIMIT_PER_MINUTE`.
- `CORS_ORIGINS`: Explicit allowlist of frontend origins.

## Limitations

- DNS resolution in `validate_public_target` occurs separately from Chromium's socket connection; third-party subresources (images/scripts) loaded by an allowed page are not individually DNS-pinned.
- Rate limiting is per-process in-memory (`SlidingWindowRateLimiter`).

## Future Improvements

- Enforce DNS-pinned proxy/egress filtering at the container network level (e.g. egress firewall or dedicated Squid/CoreDNS policy blocking RFC1918/link-local ranges).
- Add refresh-token rotation and account lockout backoff.
