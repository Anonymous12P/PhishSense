# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Built-in Security Controls

- **Authentication & Authorization:** Passwords hashed with bcrypt (`passlib`); stateless HS256 JWT tokens with mandatory `exp` validation; inactive accounts (`is_active=false`) blocked with `403 Forbidden`; per-user ownership checks on scan history.
- **SSRF Protection:** `validate_public_target` rejects non-HTTP(S) schemes, embedded URL credentials, localhost/internal domains, and non-global IP addresses both before launch and on HTTP 30x redirect `Location` hops inside Playwright.
- **Abuse Mitigation:** Sliding-window per-client rate limiting on `/api/v1/auth/*` and `/api/v1/predict` (`429 Too Many Requests` + `Retry-After`) and bounded concurrency via `asyncio.Semaphore`.
- **Safe Error Handling:** Global exception handlers emit a consistent JSON error envelope without exposing stack traces, secrets, or database internals.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities. Please report potential vulnerabilities privately to the repository maintainers with:
- A clear description of the vulnerability and potential impact
- Steps to reproduce or proof-of-concept details
- Any suggested remediation

Also avoid scanning unauthorized external websites or committing `.env` files containing `SECRET_KEY` or database credentials.
