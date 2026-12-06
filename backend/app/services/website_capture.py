"""Load webpages with Chromium and collect artifacts for scan analysis."""

import asyncio
from collections.abc import Callable
import logging
import time
from pathlib import Path
from typing import TypedDict
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

from playwright.async_api import (
    Browser,
    Error as PlaywrightError,
    Playwright,
    Route,
    TimeoutError as PlaywrightTimeoutError,
    async_playwright,
)

from app.core.logger import LOGGER_NAME


logger = logging.getLogger(LOGGER_NAME)


class WebsiteCaptureResult(TypedDict):
    """Collected page metadata and artifacts returned by a capture."""

    final_url: str
    title: str
    html: str
    status_code: int | None
    response_headers: dict[str, str]
    favicon_url: str | None
    page_load_time: float
    screenshot_path: str


class WebsiteCaptureError(RuntimeError):
    """Raised when Chromium cannot capture a requested website."""


_DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
_DEFAULT_VIEWPORT = {"width": 1280, "height": 720}
_SETTLE_WAIT_MS = 2_500


class WebsiteCaptureService:
    """Capture webpage metadata and a screenshot using Chromium."""

    def __init__(
        self,
        timeout_ms: int = 15_000,
        screenshot_dir: Path | None = None,
        keep_browser_alive: bool = False,
    ) -> None:
        if timeout_ms <= 0:
            raise ValueError("timeout_ms must be greater than zero")

        self.timeout_ms = timeout_ms
        self.screenshot_dir = screenshot_dir or (
            Path(__file__).resolve().parents[2] / "storage" / "screenshots"
        )
        self.keep_browser_alive = keep_browser_alive
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._lifecycle_lock: asyncio.Lock | None = None

    def _get_lock(self) -> asyncio.Lock:
        """Lazily create an asyncio lock bound to the active event loop."""
        if self._lifecycle_lock is None:
            self._lifecycle_lock = asyncio.Lock()
        return self._lifecycle_lock

    async def start(self) -> None:
        """Launch Chromium once for reuse across concurrent captures."""
        async with self._get_lock():
            if self._browser is not None and self._browser.is_connected():
                return

            try:
                self._playwright = await async_playwright().start()
                self._browser = await self._playwright.chromium.launch(
                    args=["--disable-blink-features=AutomationControlled"],
                )
                logger.info("Started shared Chromium browser for website capture.")
            except PlaywrightError as exc:
                await self._close_unlocked()
                raise WebsiteCaptureError(
                    "Could not launch Chromium for website capture"
                ) from exc

    async def close(self) -> None:
        """Close the shared browser and Playwright driver if they are running."""
        async with self._get_lock():
            await self._close_unlocked()

    async def _close_unlocked(self) -> None:
        """Release browser and Playwright driver while caller holds the lock."""
        browser = self._browser
        playwright = self._playwright
        self._browser = None
        self._playwright = None
        try:
            if browser is not None:
                await browser.close()
        finally:
            if playwright is not None:
                await playwright.stop()

    async def capture(
        self,
        url: str,
        *,
        navigation_validator: Callable[[str], None] | None = None,
    ) -> WebsiteCaptureResult:
        """Navigate to a valid HTTP(S) URL and return its page artifacts."""
        self._validate_url(url)
        owns_browser = (
            not self.keep_browser_alive
            and (self._browser is None or not self._browser.is_connected())
        )
        if self._browser is None or not self._browser.is_connected():
            await self.start()

        browser = self._browser
        if browser is None:
            raise WebsiteCaptureError("Chromium browser is not available")

        context = None
        blocked_navigation_reason: str | None = None
        try:
            context = await browser.new_context(
                ignore_https_errors=True,
                user_agent=_DEFAULT_USER_AGENT,
                viewport=_DEFAULT_VIEWPORT,
                locale="en-US",
                extra_http_headers={"Accept-Language": "en-US,en;q=0.9"},
            )
            page = await context.new_page()
            page.set_default_timeout(self.timeout_ms)
            page.set_default_navigation_timeout(self.timeout_ms)

            if navigation_validator is not None:
                async def _validate_navigation_route(route: Route) -> None:
                    nonlocal blocked_navigation_reason
                    if not route.request.is_navigation_request():
                        await route.continue_()
                        return

                    try:
                        await asyncio.to_thread(
                            navigation_validator,
                            route.request.url,
                        )
                    except ValueError as exc:
                        blocked_navigation_reason = str(exc)
                        logger.warning(
                            "Blocked non-public navigation target %s: %s",
                            route.request.url,
                            exc,
                        )
                        await route.abort("blockedbyclient")
                        return

                    try:
                        api_response = await route.fetch(max_redirects=0)
                    except PlaywrightError as exc:
                        logger.warning(
                            "Navigation fetch failed for %s: %s",
                            route.request.url,
                            exc,
                        )
                        await route.abort("failed")
                        return

                    if 300 <= api_response.status < 400:
                        location = api_response.headers.get("location")
                        if location:
                            redirect_target = urljoin(route.request.url, location)
                            try:
                                await asyncio.to_thread(
                                    navigation_validator,
                                    redirect_target,
                                )
                            except ValueError as exc:
                                blocked_navigation_reason = str(exc)
                                logger.warning(
                                    "Blocked non-public redirect to %s: %s",
                                    redirect_target,
                                    exc,
                                )
                                await route.abort("blockedbyclient")
                                return

                    await route.fulfill(response=api_response)

                await page.route("**/*", _validate_navigation_route)

            started_at = time.perf_counter()
            try:
                response = await page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=self.timeout_ms,
                )
            except PlaywrightTimeoutError as exc:
                raise TimeoutError(
                    f"Navigation timed out after {self.timeout_ms} ms"
                ) from exc
            except PlaywrightError as exc:
                if blocked_navigation_reason is not None:
                    raise WebsiteCaptureError(blocked_navigation_reason) from exc
                raise self._navigation_error(exc) from exc

            if blocked_navigation_reason is not None:
                raise WebsiteCaptureError(blocked_navigation_reason)

            status_code = response.status if response is not None else None
            if status_code is not None and status_code >= 400:
                raise WebsiteCaptureError(f"HTTP error {status_code}")

            # Allow brief client-side redirects/scripts to settle without failing slow pages.
            try:
                await page.wait_for_load_state("load", timeout=_SETTLE_WAIT_MS)
            except PlaywrightTimeoutError:
                pass

            if blocked_navigation_reason is not None:
                raise WebsiteCaptureError(blocked_navigation_reason)
            if navigation_validator is not None:
                try:
                    await asyncio.to_thread(navigation_validator, page.url)
                except ValueError as exc:
                    raise WebsiteCaptureError(str(exc)) from exc

            page_load_time = time.perf_counter() - started_at
            html = await self._read_content(page)
            if not html.strip():
                raise WebsiteCaptureError("Captured webpage returned empty HTML")

            final_url = page.url
            title = await self._read_title(page)
            response_headers = dict(response.headers) if response is not None else {}
            favicon_url = await self._read_favicon_url(page, final_url)

            self.screenshot_dir.mkdir(parents=True, exist_ok=True)
            screenshot_path = self.screenshot_dir / f"{uuid4().hex}.png"
            await self._capture_screenshot(page, screenshot_path)
            if not screenshot_path.is_file() or screenshot_path.stat().st_size == 0:
                raise WebsiteCaptureError("Captured screenshot file is empty")

            return WebsiteCaptureResult(
                final_url=final_url,
                title=title,
                html=html,
                status_code=status_code,
                response_headers=response_headers,
                favicon_url=favicon_url,
                page_load_time=page_load_time,
                screenshot_path=str(screenshot_path),
            )
        finally:
            try:
                if context is not None:
                    await context.close()
            finally:
                if owns_browser:
                    await self.close()

    async def _read_content(self, page: object) -> str:
        """Read page HTML, retrying once if a client redirect was in progress."""
        for attempt in range(2):
            try:
                return await page.content()  # type: ignore[attr-defined]
            except PlaywrightError as exc:
                lowered = str(exc).lower()
                if attempt == 0 and (
                    "navigating" in lowered
                    or "unable to retrieve content" in lowered
                ):
                    try:
                        await page.wait_for_load_state(  # type: ignore[attr-defined]
                            "domcontentloaded",
                            timeout=_SETTLE_WAIT_MS,
                        )
                    except PlaywrightTimeoutError:
                        pass
                    continue
                raise WebsiteCaptureError(f"Could not read page HTML: {exc}") from exc
        raise WebsiteCaptureError("Could not read page HTML")

    @staticmethod
    async def _read_title(page: object) -> str:
        """Read page title safely across transient redirect timing."""
        try:
            return await page.title()  # type: ignore[attr-defined]
        except PlaywrightError:
            return ""

    @staticmethod
    async def _read_favicon_url(page: object, final_url: str) -> str | None:
        """Extract the document icon href safely."""
        try:
            favicon_href = await page.evaluate(  # type: ignore[attr-defined]
                """() => {
                    const icon = document.querySelector(
                        'link[rel~="icon"], link[rel="shortcut icon"]'
                    );
                    return icon ? icon.href : null;
                }"""
            )
        except PlaywrightError:
            return None
        return urljoin(final_url, favicon_href) if favicon_href else None

    @staticmethod
    async def _capture_screenshot(page: object, screenshot_path: Path) -> None:
        """Capture a full-page screenshot, falling back to viewport on timeout."""
        try:
            await page.screenshot(  # type: ignore[attr-defined]
                path=str(screenshot_path),
                full_page=True,
                animations="disabled",
            )
        except PlaywrightTimeoutError:
            await page.screenshot(  # type: ignore[attr-defined]
                path=str(screenshot_path),
                full_page=False,
                animations="disabled",
            )

    @staticmethod
    def _validate_url(url: str) -> None:
        """Reject malformed URLs and non-HTTP(S) schemes before launch."""
        try:
            parsed = urlsplit(url)
            valid = (
                parsed.scheme.lower() in {"http", "https"}
                and parsed.hostname is not None
            )
            if valid:
                parsed.port
        except ValueError as exc:
            raise ValueError("A valid HTTP or HTTPS URL is required") from exc

        if not valid:
            raise ValueError("A valid HTTP or HTTPS URL is required")

    @staticmethod
    def _navigation_error(error: PlaywrightError) -> WebsiteCaptureError:
        """Translate common Chromium network errors into clear capture errors."""
        message = str(error)
        normalized_message = message.lower()
        if any(
            marker in normalized_message
            for marker in ("name_not_resolved", "dns", "name resolution")
        ):
            return WebsiteCaptureError(f"DNS resolution failed: {message}")
        if any(
            marker in normalized_message
            for marker in ("cert_", "ssl", "certificate")
        ):
            return WebsiteCaptureError(f"SSL validation failed: {message}")
        return WebsiteCaptureError(f"Website navigation failed: {message}")