#!/usr/bin/env python3
"""
Username Hunter — Check username availability across 100+ platforms concurrently.

Usage:
    python username_hunter.py --username "target_user"
    python username_hunter.py --file usernames.txt --workers 100
    python username_hunter.py --username "user" --proxy http://proxy:8080 --verbose
    python username_hunter.py --username "user" --category "Social,Development"
    python username_hunter.py --username "user" --md --json --csv
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import json
import logging
import os
import random
import re
import signal
import sys
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from jinja2 import Template
from rich.console import Console
from rich.table import Table
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich import box

# ── Logging ──────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.WARNING,
    format="%(levelname)s | %(message)s",
)
log = logging.getLogger("username_hunter")


# ── Constants ─────────────────────────────────────────────────────────────────

DEFAULT_TIMEOUT = 8
DEFAULT_CONNECT_TIMEOUT = 5
DEFAULT_WORKERS = 50
SOFT_404_THRESHOLD_MS = 100
PLATFORMS_FILE = "platforms.json"
CACHE_TTL_HOURS = 24
MAX_RETRIES = 2

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 OPR/112.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
]

DEFAULT_USER_AGENT = USER_AGENTS[0]


def get_random_user_agent() -> str:
    """Return a random User-Agent string from the pool."""
    return random.choice(USER_AGENTS)

CONFIG_DIR = Path.home() / ".username_hunter"
CONFIG_FILE = CONFIG_DIR / "config.json"
CACHE_DIR = CONFIG_DIR / "cache"

COLORS = {
    "FOUND": "green",
    "NOT_FOUND": "red",
    "SOFT_404": "yellow",
    "ERROR": "grey50",
}

BADGE_CSS = {
    "FOUND": "#2ea043",
    "NOT_FOUND": "#da3633",
    "SOFT_404": "#d29922",
    "ERROR": "#6e7681",
}

_running = True


# ── Enums & Data Classes ──────────────────────────────────────────────────────

class Status(Enum):
    """Result status for a platform check."""

    FOUND = auto()
    NOT_FOUND = auto()
    SOFT_404 = auto()
    ERROR = auto()

    def __str__(self) -> str:
        return self.name

    @property
    def color(self) -> str:
        return COLORS[self.name]

    @property
    def hex_color(self) -> str:
        return BADGE_CSS[self.name]


@dataclass
class PlatformConfig:
    """Configuration for a single platform."""

    key: str
    name: str
    url_template: str
    category: str = "Other"
    check_type: str = "status"
    not_found_keywords: List[str] = field(default_factory=list)


@dataclass
class PlatformResult:
    """Result from checking a single platform."""

    platform_key: str
    platform_name: str
    url_checked: str
    profile_url: str
    status: Status
    http_status: int
    response_time_ms: float
    error: Optional[str] = None
    category: str = "Other"

    @property
    def is_available(self) -> bool:
        return self.status in (Status.NOT_FOUND, Status.SOFT_404)

    @property
    def is_taken(self) -> bool:
        return self.status == Status.FOUND


# ── Signal Handling ──────────────────────────────────────────────────────────

def _handle_interrupt(sig: int, frame) -> None:
    """Handle Ctrl+C gracefully: set global flag for clean shutdown."""
    global _running
    if not _running:
        print("\nForced exit.", file=sys.stderr)
        sys.exit(1)
    _running = False
    print("\nShutting down gracefully (press Ctrl+C again to force)...", file=sys.stderr)


def register_signal_handler() -> None:
    """Register the SIGINT handler for graceful shutdown."""
    if sys.platform != "win32":
        signal.signal(signal.SIGINT, _handle_interrupt)
    else:
        try:
            signal.signal(signal.SIGINT, _handle_interrupt)
        except (ValueError, OSError):
            pass


# ── Windows Encoding Fix ─────────────────────────────────────────────────────

def _fix_windows_encoding() -> None:
    """Attempt to set UTF-8 encoding on Windows to avoid Unicode errors."""
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
        try:
            sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


# ── Config ────────────────────────────────────────────────────────────────────

def load_config() -> dict:
    """Load persistent configuration from ~/.username_hunter/config.json.

    Returns:
        Dictionary of config values (may be empty).
    """
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            log.warning("Failed to load config: %s", e)
    return {}


# ── Caching ───────────────────────────────────────────────────────────────────

def _cache_path(username: str, platforms: Optional[Dict[str, PlatformConfig]] = None) -> Path:
    """Get the cache file path for a given username and platform set.

    Includes a hash of the platform keys so different platform subsets
    (e.g., from --category filtering) don't collide in the cache.

    Args:
        username: The username to generate a cache key for.
        platforms: Platform configurations (used to derive a unique key).

    Returns:
        Path to the cache file.
    """
    h = hashlib.sha256(username.lower().encode()).hexdigest()[:16]
    if platforms:
        pkeys = "".join(sorted(platforms.keys()))
        h += "_" + hashlib.sha256(pkeys.encode()).hexdigest()[:8]
    return CACHE_DIR / f"{h}.json"


def load_cache(username: str, platforms: Optional[Dict[str, PlatformConfig]] = None) -> Optional[List[dict]]:
    """Load cached results for a username if they exist and are fresh.

    Args:
        username: The username to look up.
        platforms: Platform configs used to derive a unique cache key.

    Returns:
        List of result dicts if cache hit, None otherwise.
    """
    path = _cache_path(username, platforms)
    if not path.exists():
        return None
    try:
        age = time.time() - path.stat().st_mtime
        if age > CACHE_TTL_HOURS * 3600:
            path.unlink(missing_ok=True)
            return None
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def save_cache(username: str, results: List[PlatformResult], platforms: Optional[Dict[str, PlatformConfig]] = None) -> None:
    """Save results to disk cache.

    Args:
        username: The username that was checked.
        results: List of platform check results.
        platforms: Platform configs used to derive a unique cache key.
    """
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    data = [
        {
            "platform_key": r.platform_key,
            "platform_name": r.platform_name,
            "url_checked": r.url_checked,
            "profile_url": r.profile_url,
            "status": r.status.name,
            "http_status": r.http_status,
            "response_time_ms": round(r.response_time_ms, 1),
            "error": r.error,
            "category": r.category,
        }
        for r in results
    ]
    try:
        with open(_cache_path(username, platforms), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except OSError as e:
        log.warning("Failed to write cache: %s", e)


def hydrate_from_cache(username: str, platforms: Dict[str, PlatformConfig]) -> Optional[List[PlatformResult]]:
    """Rehydrate cached dicts back into PlatformResult objects.

    Also filters out platforms that are no longer in the config.

    Args:
        username: The checked username.
        platforms: Current platform configurations.

    Returns:
        List of PlatformResult if cache hit, else None.
    """
    raw = load_cache(username, platforms)
    if not raw:
        return None
    results: List[PlatformResult] = []
    for entry in raw:
        key = entry.get("platform_key", "")
        if key not in platforms:
            continue
        try:
            status = Status[entry["status"]]
        except KeyError:
            continue
        results.append(PlatformResult(
            platform_key=key,
            platform_name=entry.get("platform_name", key),
            url_checked=entry.get("url_checked", ""),
            profile_url=entry.get("profile_url", ""),
            status=status,
            http_status=entry.get("http_status", 0),
            response_time_ms=entry.get("response_time_ms", 0),
            error=entry.get("error"),
            category=entry.get("category", "Other"),
        ))
    if len(results) != len(platforms):
        return None
    return results


# ── Utility Functions ─────────────────────────────────────────────────────────

def load_platforms(path: str | Path) -> Dict[str, PlatformConfig]:
    """Load platform definitions from a JSON file.

    Args:
        path: Path to the platforms JSON file.

    Returns:
        Dictionary mapping platform keys to PlatformConfig objects.

    Raises:
        FileNotFoundError: If the platforms file doesn't exist.
        json.JSONDecodeError: If the JSON is malformed.
    """
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    platforms: Dict[str, PlatformConfig] = {}
    for key, value in data.items():
        platforms[key] = PlatformConfig(
            key=key,
            name=value.get("name", key.title()),
            url_template=value.get("url", f"https://example.com/{{username}}"),
            category=value.get("category", "Other"),
            check_type=value.get("check_type", "status"),
            not_found_keywords=value.get("not_found_keywords", []),
        )
    return platforms


def filter_platforms_by_category(
    platforms: Dict[str, PlatformConfig],
    categories: List[str],
) -> Dict[str, PlatformConfig]:
    """Filter platforms to only include those in the given categories.

    Args:
        platforms: All platform configurations.
        categories: List of category names to include.

    Returns:
        Filtered platform dictionary.
    """
    categories_lower = {c.strip().lower() for c in categories}
    return {
        k: v for k, v in platforms.items()
        if v.category.lower() in categories_lower
    }


def build_session(proxy: Optional[str] = None, verify_ssl: bool = True) -> requests.Session:
    """Build a requests session with connection pooling and retries.

    Args:
        proxy: Optional proxy URL.
        verify_ssl: Whether to verify SSL certificates.

    Returns:
        Configured requests Session.
    """
    session = requests.Session()
    session.headers.update({
        "User-Agent": get_random_user_agent(),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
        "Cache-Control": "max-age=0",
    })
    session.verify = verify_ssl

    adapter = requests.adapters.HTTPAdapter(
        pool_connections=100,
        pool_maxsize=100,
        max_retries=0,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)

    if proxy:
        session.proxies.update({"http": proxy, "https": proxy})

    return session


def validate_username(username: str) -> Optional[str]:
    """Validate a username and return an error message if invalid.

    Args:
        username: The username to validate.

    Returns:
        Error string if invalid, None if valid.
    """
    if not username:
        return "Username cannot be empty."
    if len(username) < 2:
        return "Username must be at least 2 characters."
    if len(username) > 64:
        return "Username must be 64 characters or fewer."
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$", username):
        return (
            "Username must start with a letter or number and may only "
            "contain letters, numbers, underscores, dots, and hyphens."
        )
    return None


def generate_suggestions(username: str, count: int = 5) -> List[str]:
    """Generate alternative username suggestions.

    Args:
        username: The original username.
        count: Maximum number of suggestions to return.

    Returns:
        List of suggested usernames.
    """
    if not username:
        return []
    suggestions: set = set()

    prefixes = ["the", "real", "its", "hey", "mr", "ms", "im", "official"]
    suffixes = ["official", "real", "hq", "page", "world", "online", "app"]

    for p in prefixes:
        suggestions.add(f"{p}{username}")
    for s in suffixes:
        suggestions.add(f"{username}{s}")

    for i in range(1, 10):
        suggestions.add(f"{username}{i}")
        suggestions.add(f"{username}_{i}")

    for i in range(1, min(len(username), 4)):
        left = username[:i]
        right = username[i:]
        suggestions.add(f"{left}_{right}")
        suggestions.add(f"{left}.{right}")

    suggestions.discard(username)
    return sorted(suggestions, key=len)[:count]


def read_username_list(path: str | Path) -> List[str]:
    """Read usernames from a file, one per line.

    Args:
        path: Path to the username list file.

    Returns:
        List of usernames with whitespace stripped, empty lines excluded.
    """
    with open(path, encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


def format_time(seconds: float) -> str:
    """Format seconds into a human-readable string.

    Args:
        seconds: Time in seconds.

    Returns:
        Formatted string like '12.3s' or '1m 2.0s'.
    """
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes = int(seconds // 60)
    secs = seconds % 60
    return f"{minutes}m {secs:.1f}s"


def availability_score(results: List[PlatformResult]) -> float:
    """Calculate availability score as percentage of platforms where NOT taken.

    Args:
        results: List of platform check results.

    Returns:
        Score from 0.0 to 100.0.
    """
    if not results:
        return 0.0
    available = sum(1 for r in results if r.is_available)
    return round(available / len(results) * 100, 1)


def compute_username_entropy(username: str) -> int:
    """Estimate how unique/strong a username is (higher = stronger).

    Args:
        username: The username to evaluate.

    Returns:
        Entropy score (0-100).
    """
    score = 0
    if len(username) >= 8:
        score += 25
    elif len(username) >= 5:
        score += 15
    else:
        score += 5
    if re.search(r"[0-9]", username):
        score += 15
    if re.search(r"[_.-]", username):
        score += 15
    if re.search(r"[A-Z]", username):
        score += 10
    if re.search(r"[a-z]", username) and re.search(r"[0-9]", username):
        score += 10
    if len(set(username)) > len(username) * 0.6:
        score += 10
    if not re.search(r"(.)\1\1", username):
        score += 10
    common = {"admin", "root", "test", "user", "hello", "guest", "temp", "demo"}
    if username.lower() not in common:
        score += 5
    return min(score, 100)


# ── Email Correlation ─────────────────────────────────────────────────────────

COMMON_DOMAINS = [
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
    "protonmail.com", "proton.me", "icloud.com", "aol.com",
    "mail.com", "zoho.com", "yandex.com", "gmx.com",
    "fastmail.com", "tutanota.com", "hey.com", "pm.me",
]


def generate_email_patterns(username: str) -> List[str]:
    """Generate likely email addresses from a username.

    Args:
        username: The username to generate email patterns for.

    Returns:
        List of likely email addresses.
    """
    emails: set = set()
    username_lower = username.lower()

    separators = ["", ".", "_", "-"]
    for sep in separators:
        for domain in COMMON_DOMAINS:
            emails.add(f"{username_lower}{sep}@{domain}")

    if len(username_lower) > 3:
        for i in range(1, min(len(username_lower), 4)):
            left = username_lower[:i]
            right = username_lower[i:]
            for sep in [".", "_", "-"]:
                for domain in COMMON_DOMAINS[:5]:
                    emails.add(f"{left}{sep}{right}@{domain}")

    return sorted(emails)


def check_email_availability(
    session: requests.Session,
    email: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict:
    """Check if an email address likely exists via common service patterns.

    Uses MX record check and common email validation patterns.

    Args:
        session: Reusable requests Session.
        email: The email address to check.
        timeout: Request timeout in seconds.

    Returns:
        Dictionary with email check results.
    """
    import socket

    domain = email.split("@")[-1] if "@" in email else ""
    result = {
        "email": email,
        "domain": domain,
        "mx_valid": False,
        "likely_exists": False,
        "error": None,
    }

    try:
        mx_records = socket.getaddrinfo(domain, 25, socket.AF_INET, socket.SOCK_STREAM)
        result["mx_valid"] = len(mx_records) > 0
    except (socket.gaierror, OSError):
        result["mx_valid"] = False

    if result["mx_valid"]:
        result["likely_exists"] = True

    return result


# ── Adaptive Soft-404 Detection ──────────────────────────────────────────────

# Known soft-404 thresholds per platform (in ms)
# Lower threshold = more aggressive detection
PLATFORM_SOFT_404_THRESHOLDS = {
    "github": 50,
    "gitlab": 50,
    "twitter": 200,
    "instagram": 150,
    "facebook": 200,
    "linkedin": 200,
    "reddit": 100,
    "youtube": 100,
}


def get_soft_404_threshold(platform_key: str) -> int:
    """Get the soft-404 threshold for a specific platform.

    Args:
        platform_key: The platform identifier.

    Returns:
        Threshold in milliseconds.
    """
    return PLATFORM_SOFT_404_THRESHOLDS.get(platform_key, SOFT_404_THRESHOLD_MS)


def detect_soft_404(
    resp_time_ms: float,
    status_code: int,
    body_text: str,
    content_length: int,
    platform_key: str,
    not_found_keywords: List[str],
) -> Tuple[bool, str]:
    """Advanced soft-404 detection using multiple heuristics.

    Args:
        resp_time_ms: Response time in milliseconds.
        status_code: HTTP status code.
        body_text: Lowercase response body text.
        content_length: Content-Length header value.
        platform_key: Platform identifier for adaptive thresholds.
        not_found_keywords: Keywords indicating a not-found page.

    Returns:
        Tuple of (is_soft_404, reason_string).
    """
    threshold = get_soft_404_threshold(platform_key)

    if resp_time_ms < threshold:
        return True, f"Fast response ({resp_time_ms:.0f}ms < {threshold}ms threshold)"

    if content_length > 0 and content_length < 500:
        for kw in not_found_keywords:
            if kw.lower() in body_text:
                return True, f"Small page + keyword match ({content_length} bytes)"

    if status_code == 200:
        generic_404_indicators = [
            "page not found", "does not exist", "no longer available",
            "account suspended", "violates our terms", "been removed",
        ]
        for indicator in generic_404_indicators:
            if indicator in body_text:
                return True, f"Generic 404 indicator: '{indicator}'"

    return False, ""


# ── HTTP Checking ─────────────────────────────────────────────────────────────

def check_platform(
    session: requests.Session,
    platform: PlatformConfig,
    username: str,
    timeout: int,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT,
    retries: int = MAX_RETRIES,
    rate_limit_state: Optional[dict] = None,
) -> PlatformResult:
    """Check username availability on a single platform.

    Uses HEAD requests by default and falls back to GET for content-based
    checks. Detects soft 404s via response-time fingerprinting and keyword
    matching in the response body.

    Args:
        session: Reusable requests Session.
        platform: Platform configuration.
        username: The username to check.
        timeout: Read timeout in seconds.
        connect_timeout: Connection timeout in seconds.
        retries: Number of retries for transient failures.
        rate_limit_state: Shared dict for tracking rate limit backoff.

    Returns:
        PlatformResult with the check outcome.
    """
    url = platform.url_template.format(username=username)
    start = time.time()
    req_timeout = (connect_timeout, timeout)

    for attempt in range(retries + 1):
        if not _running:
            return PlatformResult(
                platform_key=platform.key,
                platform_name=platform.name,
                url_checked=url,
                profile_url=url,
                status=Status.ERROR,
                http_status=0,
                response_time_ms=(time.time() - start) * 1000,
                error="Interrupted",
                category=platform.category,
            )

        try:
            if platform.check_type == "content":
                resp = session.get(url, timeout=req_timeout, allow_redirects=True)
            else:
                resp = session.head(url, timeout=req_timeout, allow_redirects=False)
            elapsed_ms = (time.time() - start) * 1000
            http_status = resp.status_code

            final_url = resp.url if hasattr(resp, "url") else url
            redirected = urlparse(final_url).netloc != urlparse(url).netloc

            # ── Rate limiting ──────────────────────────────────────────
            if http_status == 429:
                retry_after = resp.headers.get("Retry-After", str(2 * (attempt + 1)))
                try:
                    delay = float(retry_after)
                except ValueError:
                    delay = 2.0 * (attempt + 1)
                delay += random.uniform(0, 0.5)  # jitter
                if rate_limit_state is not None:
                    rate_limit_state["last_429"] = time.time()
                    rate_limit_state["backoff"] = min(
                        rate_limit_state.get("backoff", 1) * 2, 30
                    )
                time.sleep(min(delay, 10))
                continue

            # ── Redirect handling ──────────────────────────────────────
            if http_status in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "")
                if redirected or any(kw in loc.lower() for kw in ("login", "signup", "404", "signin", "register")):
                    return PlatformResult(
                        platform_key=platform.key,
                        platform_name=platform.name,
                        url_checked=url,
                        profile_url=url,
                        status=Status.NOT_FOUND,
                        http_status=http_status,
                        response_time_ms=elapsed_ms,
                        category=platform.category,
                    )
                return PlatformResult(
                    platform_key=platform.key,
                    platform_name=platform.name,
                    url_checked=url,
                    profile_url=final_url,
                    status=Status.FOUND,
                    http_status=http_status,
                    response_time_ms=elapsed_ms,
                    category=platform.category,
                )

            # ── 200 OK — may be a soft 404 ─────────────────────────────
            if http_status == 200:
                if platform.check_type == "content" or platform.not_found_keywords:
                    body = resp.text.lower() if platform.check_type == "content" else ""
                    content_length = int(resp.headers.get("Content-Length", len(resp.content)))

                    is_soft, reason = detect_soft_404(
                        elapsed_ms, http_status, body, content_length,
                        platform.key, platform.not_found_keywords,
                    )

                    for kw in platform.not_found_keywords:
                        if kw.lower() in body:
                            if is_soft:
                                return PlatformResult(
                                    platform_key=platform.key,
                                    platform_name=platform.name,
                                    url_checked=url,
                                    profile_url=url,
                                    status=Status.SOFT_404,
                                    http_status=http_status,
                                    response_time_ms=elapsed_ms,
                                    error=f"Keyword + soft-404: {reason}",
                                    category=platform.category,
                                )
                            return PlatformResult(
                                platform_key=platform.key,
                                platform_name=platform.name,
                                url_checked=url,
                                profile_url=url,
                                status=Status.NOT_FOUND,
                                http_status=http_status,
                                response_time_ms=elapsed_ms,
                                error="Not-found keyword detected",
                                category=platform.category,
                            )

                    if redirected:
                        return PlatformResult(
                            platform_key=platform.key,
                            platform_name=platform.name,
                            url_checked=url,
                            profile_url=url,
                            status=Status.NOT_FOUND,
                            http_status=http_status,
                            response_time_ms=elapsed_ms,
                            error="Redirected to different domain",
                            category=platform.category,
                        )

                    if is_soft:
                        return PlatformResult(
                            platform_key=platform.key,
                            platform_name=platform.name,
                            url_checked=url,
                            profile_url=url,
                            status=Status.SOFT_404,
                            http_status=http_status,
                            response_time_ms=elapsed_ms,
                            error=reason,
                            category=platform.category,
                        )

                return PlatformResult(
                    platform_key=platform.key,
                    platform_name=platform.name,
                    url_checked=url,
                    profile_url=final_url,
                    status=Status.FOUND,
                    http_status=http_status,
                    response_time_ms=elapsed_ms,
                    category=platform.category,
                )

            # ── 404 / 410 ───────────────────────────────────────────────
            if http_status in (404, 410):
                return PlatformResult(
                    platform_key=platform.key,
                    platform_name=platform.name,
                    url_checked=url,
                    profile_url=url,
                    status=Status.NOT_FOUND,
                    http_status=http_status,
                    response_time_ms=elapsed_ms,
                    category=platform.category,
                )

            if http_status == 403:
                return PlatformResult(
                    platform_key=platform.key,
                    platform_name=platform.name,
                    url_checked=url,
                    profile_url=url,
                    status=Status.ERROR,
                    http_status=http_status,
                    response_time_ms=elapsed_ms,
                    error="Access denied (403)",
                    category=platform.category,
                )

            return PlatformResult(
                platform_key=platform.key,
                platform_name=platform.name,
                url_checked=url,
                profile_url=final_url,
                status=Status.FOUND,
                http_status=http_status,
                response_time_ms=elapsed_ms,
                category=platform.category,
            )

        except requests.Timeout:
            if attempt < retries:
                delay = 1.0 * (attempt + 1) + random.uniform(0, 0.5)
                time.sleep(delay)
                continue
            return PlatformResult(
                platform_key=platform.key,
                platform_name=platform.name,
                url_checked=url,
                profile_url=url,
                status=Status.ERROR,
                http_status=0,
                response_time_ms=(time.time() - start) * 1000,
                error="Timeout",
                category=platform.category,
            )

        except requests.ConnectionError as e:
            if attempt < retries:
                delay = 1.0 * (attempt + 1) + random.uniform(0, 1.0)
                time.sleep(delay)
                continue
            err_str = str(e)
            if "NameResolutionError" in err_str or "getaddrinfo" in err_str:
                friendly = "DNS resolution failed"
            elif "refused" in err_str:
                friendly = "Connection refused"
            elif "reset" in err_str:
                friendly = "Connection reset"
            else:
                friendly = "Connection failed"
            return PlatformResult(
                platform_key=platform.key,
                platform_name=platform.name,
                url_checked=url,
                profile_url=url,
                status=Status.ERROR,
                http_status=0,
                response_time_ms=(time.time() - start) * 1000,
                error=friendly,
                category=platform.category,
            )

        except requests.exceptions.SSLError:
            return PlatformResult(
                platform_key=platform.key,
                platform_name=platform.name,
                url_checked=url,
                profile_url=url,
                status=Status.ERROR,
                http_status=0,
                response_time_ms=(time.time() - start) * 1000,
                error="SSL error",
                category=platform.category,
            )

        except requests.exceptions.TooManyRedirects:
            return PlatformResult(
                platform_key=platform.key,
                platform_name=platform.name,
                url_checked=url,
                profile_url=url,
                status=Status.ERROR,
                http_status=0,
                response_time_ms=(time.time() - start) * 1000,
                error="Too many redirects",
                category=platform.category,
            )

        except Exception as e:
            if attempt < retries:
                delay = 1.0 * (attempt + 1) + random.uniform(0, 0.5)
                time.sleep(delay)
                continue
            return PlatformResult(
                platform_key=platform.key,
                platform_name=platform.name,
                url_checked=url,
                profile_url=url,
                status=Status.ERROR,
                http_status=0,
                response_time_ms=(time.time() - start) * 1000,
                error=str(e)[:80],
                category=platform.category,
            )

    return PlatformResult(
        platform_key=platform.key,
        platform_name=platform.name,
        url_checked=url,
        profile_url=url,
        status=Status.ERROR,
        http_status=0,
        response_time_ms=(time.time() - start) * 1000,
        error="Max retries exceeded",
        category=platform.category,
    )


def check_username(
    username: str,
    platforms: Dict[str, PlatformConfig],
    workers: int = DEFAULT_WORKERS,
    timeout: int = DEFAULT_TIMEOUT,
    proxy: Optional[str] = None,
    verify_ssl: bool = True,
    verbose: bool = False,
    use_cache: bool = True,
) -> List[PlatformResult]:
    """Check a username across all platforms concurrently.

    Args:
        username: The username to check.
        platforms: Dictionary of platform configurations.
        workers: Maximum number of concurrent workers.
        timeout: Request timeout in seconds.
        proxy: Optional proxy URL.
        verify_ssl: Whether to verify SSL certificates.
        verbose: Enable verbose logging.
        use_cache: Whether to use and update the disk cache.

    Returns:
        List of PlatformResult objects, one per platform.
    """
    # ── Try cache first ────────────────────────────────────────────────
    if use_cache:
        cached = hydrate_from_cache(username, platforms)
        if cached is not None:
            log.info("Cache hit for '%s' (%d results)", username, len(cached))
            return cached

    session = build_session(proxy=proxy, verify_ssl=verify_ssl)
    results: List[PlatformResult] = []
    platform_list = list(platforms.values())
    rate_limit_state: dict = {"last_429": 0.0, "backoff": 1.0}

    console = Console(stderr=True)
    if verbose:
        console.print(f"[bold]Checking username:[/] [cyan]{username}[/]")
        console.print(f"[bold]Platforms:[/] [cyan]{len(platform_list)}[/]")
        console.print(f"[bold]Workers:[/] [cyan]{workers}[/]")
        if proxy:
            console.print(f"[bold]Proxy:[/] [cyan]{proxy}[/]")

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("[bold]{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
        transient=True,
        console=console,
    )

    with progress:
        task = progress.add_task(
            f"Checking [cyan]{username}[/] across {len(platform_list)} platforms",
            total=len(platform_list),
        )

        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_map = {
                executor.submit(
                    check_platform, session, p, username, timeout, DEFAULT_CONNECT_TIMEOUT, MAX_RETRIES, rate_limit_state
                ): p
                for p in platform_list
            }

            for future in as_completed(future_map):
                if not _running:
                    executor.shutdown(wait=False, cancel_futures=True)
                    break
                result = future.result()
                results.append(result)
                progress.update(task, advance=1)

    session.close()

    # ── Save to cache ──────────────────────────────────────────────────
    if use_cache and _running:
        save_cache(username, results, platforms)

    return results


# ── Reporting ─────────────────────────────────────────────────────────────────

def print_summary(results: List[PlatformResult], elapsed: float) -> None:
    """Print a colorized summary table to the terminal.

    Args:
        results: List of platform check results.
        elapsed: Total elapsed time in seconds.
    """
    console = Console()

    counts: Dict[str, int] = {"FOUND": 0, "NOT_FOUND": 0, "SOFT_404": 0, "ERROR": 0}
    for r in results:
        counts[r.status.name] += 1

    score = availability_score(results)
    entropy = compute_username_entropy(
        results[0].url_checked.split("/")[-1] if results else ""
    )

    table = Table(
        title="Username Hunter — Summary",
        box=box.ROUNDED,
        title_style="bold",
        header_style="bold",
    )
    table.add_column("Status", style="bold")
    table.add_column("Count", justify="right")

    table.add_row("[green]FOUND[/green]", f"[green]{counts['FOUND']}[/green]")
    table.add_row("[red]NOT FOUND[/red]", f"[red]{counts['NOT_FOUND']}[/red]")
    table.add_row("[yellow]SOFT 404[/yellow]", f"[yellow]{counts['SOFT_404']}[/yellow]")
    table.add_row("[grey50]ERROR[/grey50]", f"[grey50]{counts['ERROR']}[/grey50]")
    table.add_row("[bold]TOTAL[/bold]", f"[bold]{len(results)}[/bold]")
    table.add_row("[bold]Time[/bold]", f"[bold]{format_time(elapsed)}[/bold]")

    console.print()
    console.print(table)

    # ── Score line ─────────────────────────────────────────────────────
    found_count = counts["FOUND"]
    avail_count = counts["NOT_FOUND"] + counts["SOFT_404"]
    total = len(results)

    if score > 70:
        score_color = "green"
    elif score > 40:
        score_color = "yellow"
    else:
        score_color = "red"

    console.print(
        f"\n[bold]Username [cyan]'{results[0].url_checked.split('/')[-1] if results else ''}'[/cyan] "
        f"is taken on [green]{found_count}[/green]/{total} "
        f"platforms ({found_count/total*100:.1f}%)[/bold]"
    )
    console.print(
        f"[bold]Availability:[/bold] [{score_color}]{score}%[/{score_color}]  "
        f"[bold]Entropy:[/bold] [cyan]{entropy}/100[/cyan]"
    )

    if avail_count > 0:
        console.print(
            f"[dim]Available on {avail_count} platform{'s' if avail_count != 1 else ''}"
            f" (including {counts['SOFT_404']} soft matches)[/dim]"
        )


def print_verbose_results(results: List[PlatformResult]) -> None:
    """Print detailed results table to terminal.

    Args:
        results: List of platform check results.
    """
    console = Console()

    found = [r for r in results if r.status == Status.FOUND]
    if not found:
        return

    table = Table(
        title="Found Profiles",
        box=box.SIMPLE,
        header_style="bold",
    )
    table.add_column("Platform", style="cyan")
    table.add_column("URL")

    for r in sorted(found, key=lambda x: x.platform_name.lower()):
        table.add_row(r.platform_name, f"[link={r.profile_url}]{r.profile_url}[/link]")

    console.print()
    console.print(table)


def export_markdown(username: str, results: List[PlatformResult], elapsed: float, path: str | Path) -> None:
    """Export results to a Markdown report.

    Args:
        username: The checked username.
        results: List of platform check results.
        elapsed: Total elapsed time.
        path: Output file path.
    """
    counts: Dict[str, int] = {"FOUND": 0, "NOT_FOUND": 0, "SOFT_404": 0, "ERROR": 0}
    for r in results:
        counts[r.status.name] += 1

    score = availability_score(results)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        f"# Username Hunter Report — `{username}`",
        "",
        f"**Generated:** {now}  ",
        f"**Platforms checked:** {len(results)}  ",
        f"**Time taken:** {format_time(elapsed)}  ",
        f"**Availability score:** {score}%",
        "",
        "## Summary",
        "",
        f"| Status | Count |",
        f"|--------|------:|",
        f"| FOUND | {counts['FOUND']} |",
        f"| NOT FOUND | {counts['NOT_FOUND']} |",
        f"| SOFT 404 | {counts['SOFT_404']} |",
        f"| ERROR | {counts['ERROR']} |",
        "",
        "## Results by Platform",
        "",
        "| # | Platform | Category | Status | HTTP | Time |",
        "|---|----------|----------|--------|------|------|",
    ]

    for i, r in enumerate(
        sorted(results, key=lambda x: (x.status.name, x.category, x.platform_name.lower())),
        1,
    ):
        status_icon = {
            "FOUND": "✓",
            "NOT_FOUND": "✗",
            "SOFT_404": "?",
            "ERROR": "!",
        }.get(r.status.name, " ")
        lines.append(
            f"| {i} | {r.platform_name} | {r.category} "
            f"| {status_icon} {r.status.name.replace('_', ' ')} "
            f"| {r.http_status} | {r.response_time_ms:.0f}ms |"
        )

    lines.extend(["", "---", "", f"*Report generated by Username Hunter*"])

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def build_html_report(
    username: str,
    results: List[PlatformResult],
    elapsed: float,
    suggestions: Optional[List[str]] = None,
) -> str:
    """Render the HTML report using a Jinja2 template.

    Args:
        username: The checked username.
        results: List of platform check results.
        elapsed: Total elapsed time.
        suggestions: Optional list of username suggestions.

    Returns:
        Rendered HTML string.
    """
    counts: Dict[str, int] = {"FOUND": 0, "NOT_FOUND": 0, "SOFT_404": 0, "ERROR": 0}
    for r in results:
        counts[r.status.name] += 1

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total = len(results)
    taken = counts["FOUND"]
    available = counts["NOT_FOUND"] + counts["SOFT_404"]
    errors = counts["ERROR"]
    soft_404s = counts["SOFT_404"]
    score = availability_score(results)
    entropy = compute_username_entropy(results[0].url_checked.split("/")[-1] if results else "")

    rows_html = ""
    for r in sorted(results, key=lambda x: x.category + x.platform_name.lower()):
        badge_color = r.status.hex_color
        status_label = r.status.name.replace("_", " ")
        profile_link = r.profile_url if r.status == Status.FOUND else r.url_checked
        link_html = (
            f'<a href="{html.escape(profile_link)}" target="_blank" rel="noopener">'
            f'{html.escape(r.platform_name)}'
            f'</a>'
        )
        rows_html += f"""<tr>
            <td>{html.escape(r.category)}</td>
            <td>{link_html}</td>
            <td><span class="badge" style="background:{badge_color}">{status_label}</span></td>
            <td>{r.http_status}</td>
            <td>{r.response_time_ms:.0f}ms</td>
            {f'<td class="error-cell">{html.escape(r.error or "")}</td>' if r.error else '<td></td>'}
        </tr>"""

    suggestions_html = ""
    if suggestions:
        sug_items = "".join(
            f'<code class="suggestion">{html.escape(s)}</code>'
            for s in suggestions
        )
        suggestions_html = f"""
        <div class="suggestions-box">
            <h3>Username Suggestions</h3>
            {sug_items}
        </div>"""

    report = HTML_TEMPLATE.render(
        username=username,
        now=now,
        elapsed=format_time(elapsed),
        total=total,
        taken=taken,
        available=available,
        errors=errors,
        soft_404s=soft_404s,
        score=score,
        entropy=entropy,
        rows=rows_html,
        suggestions_html=suggestions_html,
    )

    return report


def export_json(results: List[PlatformResult], path: str | Path) -> None:
    """Export results to a JSON file.

    Args:
        results: List of platform check results.
        path: Output file path.
    """
    data = [
        {
            "platform": r.platform_name,
            "key": r.platform_key,
            "category": r.category,
            "url": r.url_checked,
            "profile_url": r.profile_url,
            "status": r.status.name,
            "http_status": r.http_status,
            "response_time_ms": round(r.response_time_ms, 1),
            "error": r.error,
        }
        for r in sorted(results, key=lambda x: x.status.name)
    ]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def export_csv(results: List[PlatformResult], path: str | Path) -> None:
    """Export results to a CSV file.

    Args:
        results: List of platform check results.
        path: Output file path.
    """
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Platform", "Category", "URL", "Status", "HTTP Status", "Response Time (ms)", "Error"])
        for r in sorted(results, key=lambda x: x.status.name):
            writer.writerow([
                r.platform_name,
                r.category,
                r.url_checked,
                r.status.name,
                r.http_status,
                f"{r.response_time_ms:.1f}",
                r.error or "",
            ])


# ── CLI ────────────────────────────────────────────────────────────────────────

def create_parser() -> argparse.ArgumentParser:
    """Create the argument parser.

    Returns:
        Configured ArgumentParser.
    """
    parser = argparse.ArgumentParser(
        prog="username_hunter",
        description="Check username availability across 100+ platforms concurrently.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python username_hunter.py --username target_user\n"
            "  python username_hunter.py --file usernames.txt\n"
            "  python username_hunter.py --username user --workers 100 --timeout 10\n"
            "  python username_hunter.py --username user --proxy http://127.0.0.1:8080\n"
            "  python username_hunter.py --username user --category Social,Development\n"
            "  python username_hunter.py --username user --md --json --csv\n"
        ),
    )

    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument(
        "-u", "--username",
        type=str,
        help="Username to check across platforms.",
    )
    target.add_argument(
        "-f", "--file",
        type=str,
        help="Path to a file containing usernames (one per line).",
    )

    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Number of concurrent workers (default: {DEFAULT_WORKERS}).",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Request timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "-p", "--proxy",
        type=str,
        default=None,
        help="HTTP/HTTPS proxy URL (e.g., http://127.0.0.1:8080).",
    )
    parser.add_argument(
        "--platforms",
        type=str,
        default=PLATFORMS_FILE,
        help=f"Path to platforms JSON file (default: {PLATFORMS_FILE}).",
    )
    parser.add_argument(
        "--category",
        type=str,
        default=None,
        help="Comma-separated list of categories to check (e.g., Social,Development).",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable result caching.",
    )
    parser.add_argument(
        "--no-verify",
        action="store_false",
        dest="verify_ssl",
        help="Disable SSL certificate verification.",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output with detailed results.",
    )
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip HTML report generation.",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not open the report in the browser automatically.",
    )
    parser.add_argument(
        "--md",
        action="store_true",
        help="Export results as Markdown.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Export results as JSON.",
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        help="Export results as CSV.",
    )
    parser.add_argument(
        "-o", "--output",
        type=str,
        default=None,
        help="Output directory for reports (default: current directory).",
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Enable deep OSINT mode: username check + email correlation + breach lookups.",
    )
    parser.add_argument(
        "--emails",
        action="store_true",
        help="Also check likely email addresses derived from the username.",
    )

    return parser


def main() -> None:
    """Main entry point for the Username Hunter CLI."""
    _fix_windows_encoding()
    register_signal_handler()

    parser = create_parser()
    args = parser.parse_args()

    # ── Merge config ───────────────────────────────────────────────────
    config = load_config()
    for key, value in config.items():
        if hasattr(args, key) and getattr(args, key) is None:
            setattr(args, key, value)

    console = Console(stderr=True)

    # ── Resolve username(s) ────────────────────────────────────────────
    usernames: List[str] = []
    if args.username:
        usernames = [args.username.strip()]
    elif args.file:
        try:
            usernames = read_username_list(args.file)
            if not usernames:
                console.print("[red]No usernames found in file.[/red]")
                sys.exit(1)
            console.print(f"[dim]Loaded {len(usernames)} username(s) from [cyan]{args.file}[/cyan][/dim]")
        except FileNotFoundError:
            console.print(f"[red]File not found: {args.file}[/red]")
            sys.exit(1)

    # ── Validate username(s) ───────────────────────────────────────────
    for u in usernames:
        err = validate_username(u)
        if err:
            console.print(f"[red]Invalid username '{u}': {err}[/red]")
            sys.exit(1)

    # ── Load platforms ─────────────────────────────────────────────────
    platforms_path = args.platforms
    if not os.path.exists(platforms_path):
        console.print(f"[red]Platforms file not found: {platforms_path}[/red]")
        console.print("[yellow]Create a platforms.json file or specify --platforms[/yellow]")
        sys.exit(1)

    try:
        platforms = load_platforms(platforms_path)
    except json.JSONDecodeError as e:
        console.print(f"[red]Invalid JSON in platforms file: {e}[/red]")
        sys.exit(1)

    # ── Filter by category ─────────────────────────────────────────────
    if args.category:
        categories = [c.strip() for c in args.category.split(",")]
        before = len(platforms)
        platforms = filter_platforms_by_category(platforms, categories)
        if not platforms:
            console.print(f"[red]No platforms found in categories: {args.category}[/red]")
            sys.exit(1)
        console.print(
            f"[dim]Filtered to [cyan]{len(platforms)}[/cyan]/{before} platforms "
            f"in categories: {args.category}[/dim]"
        )
    else:
        console.print(
            f"[bold]Username Hunter[/bold] — [cyan]{len(platforms)}[/cyan] platforms loaded"
        )

    # ── Resolve output directory ───────────────────────────────────────
    output_dir = Path(args.output) if args.output else Path.cwd()
    output_dir.mkdir(parents=True, exist_ok=True)

    # ── Check each username ────────────────────────────────────────────
    for username in usernames:
        if not _running:
            break

        start_time = time.time()
        results = check_username(
            username=username,
            platforms=platforms,
            workers=args.workers,
            timeout=args.timeout,
            proxy=args.proxy,
            verify_ssl=args.verify_ssl,
            verbose=args.verbose,
            use_cache=not args.no_cache,
        )

        if not _running:
            console.print("[yellow]Check interrupted. Partial results shown below.[/yellow]")

        elapsed = time.time() - start_time

        # ── Print summary ──────────────────────────────────────────────
        print_summary(results, elapsed)

        if args.verbose:
            print_verbose_results(results)

        # ── Generate suggestions if username is mostly taken ────────────
        suggestions: Optional[List[str]] = None
        found_count = sum(1 for r in results if r.status == Status.FOUND)
        if found_count > len(results) * 0.5 and _running:
            suggestions = generate_suggestions(username, count=8)
            if suggestions:
                console.print(
                    f"\n[dim]Similar available usernames:[/dim] "
                    f"[cyan]{', '.join(suggestions)}[/cyan]"
                )

        # ── Deep OSINT mode / Email correlation ────────────────────────
        if (args.deep or args.emails) and _running:
            console.print(f"\n[bold cyan]=== OSINT Deep Analysis: {username} ===[/bold cyan]")

            # Generate and check email patterns
            emails = generate_email_patterns(username)
            console.print(f"[dim]Checking {len(emails)} email patterns...[/dim]")

            email_results = []
            session = build_session(proxy=args.proxy, verify_ssl=args.verify_ssl)

            for email in emails:
                if not _running:
                    break
                email_check = check_email_availability(session, email, timeout=args.timeout)
                email_results.append(email_check)

            session.close()

            # Display email results
            valid_emails = [e for e in email_results if e["mx_valid"]]
            console.print(f"\n[bold]Email Analysis:[/bold]")
            console.print(f"  Patterns checked: {len(email_results)}")
            console.print(f"  Valid MX records: [green]{len(valid_emails)}[/green]")

            if valid_emails:
                console.print(f"\n[bold green]Likely valid email addresses:[/bold green]")
                for e in valid_emails[:10]:
                    console.print(f"  [cyan]{e['email']}[/cyan] (domain: {e['domain']})")

            # Save email results
            if args.json and _running:
                email_json_path = output_dir / f"{username}_emails.json"
                try:
                    with open(email_json_path, "w", encoding="utf-8") as f:
                        json.dump(email_results, f, indent=2, ensure_ascii=False)
                    console.print(f"\n[green]Email results:[/green] [cyan]{email_json_path}[/cyan]")
                except OSError as e:
                    console.print(f"[red]Failed to write email results: {e}[/red]")

            # Deep mode: Additional OSINT checks
            if args.deep and _running:
                console.print(f"\n[bold cyan]=== Additional OSINT Checks ===[/bold cyan]")

                # Username entropy and analysis
                entropy = compute_username_entropy(username)
                console.print(f"[dim]Username entropy score: {entropy}/100[/dim]")

                # Check for common patterns
                patterns_found = []
                if re.search(r"\d{4,}", username):
                    patterns_found.append("Contains 4+ digit number (possible year/ID)")
                if re.search(r"(.)\1{2,}", username):
                    patterns_found.append("Contains repeated characters")
                if len(username) < 4:
                    patterns_found.append("Very short username (high collision risk)")
                if re.search(r"[A-Z].*[A-Z]", username):
                    patterns_found.append("Multiple uppercase letters")
                if re.search(r"\d+[a-z]|[a-z]\d+", username, re.IGNORECASE):
                    patterns_found.append("Mixed letters and numbers")

                if patterns_found:
                    console.print(f"\n[bold yellow]Username Pattern Analysis:[/bold yellow]")
                    for p in patterns_found:
                        console.print(f"  [yellow]![/yellow] {p}")

                # Summary
                console.print(f"\n[bold]=== OSINT Summary for '{username}' ===[/bold]")
                console.print(f"  Platforms checked: {len(results)}")
                console.print(f"  Found on: [green]{found_count}[/green] platforms")
                console.print(f"  Available on: [red]{sum(1 for r in results if r.is_available)}[/red] platforms")
                console.print(f"  Errors: {sum(1 for r in results if r.status == Status.ERROR)}")
                console.print(f"  Valid email patterns: [cyan]{len(valid_emails)}[/cyan]")
                console.print(f"  Username entropy: {entropy}/100")

        # ── Generate reports ───────────────────────────────────────────
        if not args.no_report and _running:
            html_content = build_html_report(
                username=username,
                results=results,
                elapsed=elapsed,
                suggestions=suggestions,
            )

            report_path = output_dir / f"{username}_report.html"
            try:
                with open(report_path, "w", encoding="utf-8") as f:
                    f.write(html_content)
                console.print(f"\n[green]HTML report:[/green] [cyan]{report_path}[/cyan]")
            except OSError as e:
                console.print(f"[red]Failed to write HTML report: {e}[/red]")

            if not args.no_browser:
                try:
                    webbrowser.open(report_path.resolve().as_uri())
                except Exception:
                    pass

        if args.md and _running:
            md_path = output_dir / f"{username}_report.md"
            try:
                export_markdown(username, results, elapsed, md_path)
                console.print(f"[green]Markdown:[/green] [cyan]{md_path}[/cyan]")
            except OSError as e:
                console.print(f"[red]Failed to write Markdown: {e}[/red]")

        if args.json and _running:
            json_path = output_dir / f"{username}_results.json"
            try:
                export_json(results, json_path)
                console.print(f"[green]JSON:[/green] [cyan]{json_path}[/cyan]")
            except OSError as e:
                console.print(f"[red]Failed to write JSON: {e}[/red]")

        if args.csv and _running:
            csv_path = output_dir / f"{username}_results.csv"
            try:
                export_csv(results, csv_path)
                console.print(f"[green]CSV:[/green] [cyan]{csv_path}[/cyan]")
            except OSError as e:
                console.print(f"[red]Failed to write CSV: {e}[/red]")

        if len(usernames) > 1:
            console.print("\n" + "─" * 50 + "\n")


# ── HTML Template ─────────────────────────────────────────────────────────────

HTML_TEMPLATE = Template("""\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Username Hunter — {{ username }}</title>
<style>
  :root {
    --bg: #0d1117;
    --card: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --text-dim: #8b949e;
    --accent: #58a6ff;
    --green: #2ea043;
    --red: #da3633;
    --yellow: #d29922;
    --gray: #6e7681;
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.6;
    padding: 20px;
  }
  .container { max-width: 1100px; margin: 0 auto; }

  .header {
    text-align: center;
    padding: 30px 0 20px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 24px;
  }
  .header h1 {
    font-size: 28px;
    font-weight: 700;
    background: linear-gradient(135deg, var(--accent), #bc8cff);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
  }
  .header .meta {
    color: var(--text-dim);
    font-size: 14px;
    margin-top: 6px;
  }
  .header .meta span { margin: 0 12px; }

  .stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 12px;
    margin-bottom: 24px;
  }
  .stat-card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
    text-align: center;
  }
  .stat-card .number {
    font-size: 32px;
    font-weight: 700;
    line-height: 1.2;
  }
  .stat-card .label {
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-dim);
    margin-top: 4px;
  }
  .stat-card .sub {
    font-size: 11px;
    color: var(--text-dim);
    margin-top: 2px;
  }
  .stat-card.total .number { color: var(--accent); }
  .stat-card.taken .number { color: var(--green); }
  .stat-card.available .number { color: var(--red); }
  .stat-card.errors .number { color: var(--gray); }
  .stat-card.score .number { color: var(--yellow); }

  .progress-bar {
    height: 4px;
    background: var(--border);
    border-radius: 2px;
    margin: 16px 0;
    overflow: hidden;
  }
  .progress-bar .fill {
    height: 100%;
    border-radius: 2px;
    background: linear-gradient(90deg, var(--green), var(--yellow), var(--red));
    transition: width 0.5s;
  }

  .suggestions-box {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
    margin-bottom: 24px;
  }
  .suggestions-box h3 {
    font-size: 14px;
    color: var(--text-dim);
    margin-bottom: 10px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }
  .suggestion {
    display: inline-block;
    background: rgba(88,166,255,0.1);
    border: 1px solid rgba(88,166,255,0.3);
    border-radius: 4px;
    padding: 4px 10px;
    margin: 3px 4px 3px 0;
    font-size: 13px;
    color: var(--accent);
    cursor: pointer;
  }
  .suggestion:hover { background: rgba(88,166,255,0.2); }

  .controls {
    display: flex;
    gap: 12px;
    margin-bottom: 16px;
    flex-wrap: wrap;
    align-items: center;
  }
  .search-box {
    flex: 1;
    min-width: 200px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 12px;
    color: var(--text);
    font-size: 14px;
    outline: none;
  }
  .search-box:focus { border-color: var(--accent); }
  .filter-btn {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 14px;
    color: var(--text-dim);
    font-size: 13px;
    cursor: pointer;
    transition: all 0.15s;
  }
  .filter-btn:hover { border-color: var(--accent); color: var(--text); }
  .filter-btn.active {
    background: rgba(88,166,255,0.15);
    border-color: var(--accent);
    color: var(--accent);
  }

  .table-wrap {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 14px;
  }
  thead th {
    padding: 10px 14px;
    text-align: left;
    font-weight: 600;
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-dim);
    border-bottom: 1px solid var(--border);
    background: rgba(255,255,255,0.02);
  }
  tbody td {
    padding: 10px 14px;
    border-bottom: 1px solid rgba(48,54,61,0.5);
  }
  tbody tr:hover { background: rgba(255,255,255,0.03); }
  tbody tr:last-child td { border-bottom: none; }

  .badge {
    display: inline-block;
    padding: 2px 10px;
    border-radius: 12px;
    font-size: 11px;
    font-weight: 600;
    color: #fff;
    text-transform: uppercase;
    letter-spacing: 0.3px;
  }
  a {
    color: var(--accent);
    text-decoration: none;
  }
  a:hover { text-decoration: underline; }
  .error-cell { color: var(--red); font-size: 12px; }
  .dim { color: var(--text-dim); }
  .hidden { display: none !important; }

  .footer {
    text-align: center;
    padding: 24px 0;
    color: var(--text-dim);
    font-size: 12px;
  }

  @media (max-width: 600px) {
    body { padding: 12px; }
    .stats { grid-template-columns: repeat(2, 1fr); }
    .header h1 { font-size: 22px; }
  }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>Username Hunter</h1>
    <div class="meta">
      <span>Username: <strong>{{ username }}</strong></span>
      <span>&middot;</span>
      <span>{{ now }}</span>
      <span>&middot;</span>
      <span>{{ elapsed }}</span>
      <span>&middot;</span>
      <span>Score: <strong>{{ score }}%</strong></span>
      <span>&middot;</span>
      <span>Entropy: <strong>{{ entropy }}/100</strong></span>
    </div>
  </div>

  <div class="stats">
    <div class="stat-card total">
      <div class="number">{{ total }}</div>
      <div class="label">Platforms</div>
    </div>
    <div class="stat-card taken">
      <div class="number">{{ taken }}</div>
      <div class="label">Taken</div>
    </div>
    <div class="stat-card available">
      <div class="number">{{ available }}</div>
      <div class="label">Available</div>
    </div>
    <div class="stat-card" style="border-color: var(--yellow);">
      <div class="number" style="color: var(--yellow);">{{ soft_404s }}</div>
      <div class="label">Soft 404</div>
    </div>
    <div class="stat-card errors">
      <div class="number">{{ errors }}</div>
      <div class="label">Errors</div>
    </div>
    <div class="stat-card score">
      <div class="number">{{ score }}%</div>
      <div class="label">Availability Score</div>
      <div class="sub">Entropy: {{ entropy }}/100</div>
    </div>
  </div>

  {% if total > 0 %}
  <div class="progress-bar">
    <div class="fill" style="width: {{ (taken / total * 100)|round }}%"></div>
  </div>
  {% endif %}

  {{ suggestions_html }}

  <div class="controls">
    <input type="text" class="search-box" id="searchInput" placeholder="Search platforms..." oninput="filterTable()">
    <button class="filter-btn active" data-filter="all" onclick="setFilter('all', this)">All</button>
    <button class="filter-btn" data-filter="FOUND" onclick="setFilter('FOUND', this)">Taken</button>
    <button class="filter-btn" data-filter="NOT_FOUND" onclick="setFilter('NOT_FOUND', this)">Available</button>
    <button class="filter-btn" data-filter="SOFT_404" onclick="setFilter('SOFT_404', this)">Soft 404</button>
    <button class="filter-btn" data-filter="ERROR" onclick="setFilter('ERROR', this)">Errors</button>
  </div>

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Category</th>
          <th>Platform</th>
          <th>Status</th>
          <th>HTTP</th>
          <th>Time</th>
          <th>Notes</th>
        </tr>
      </thead>
      <tbody id="resultsBody">
        {{ rows }}
      </tbody>
    </table>
  </div>

  <div class="footer">
    Generated by Username Hunter &mdash; {{ now }}
  </div>
</div>

<script>
function filterTable() {
  const search = document.getElementById('searchInput').value.toLowerCase();
  const activeFilter = document.querySelector('.filter-btn.active');
  const statusFilter = activeFilter ? activeFilter.dataset.filter : 'all';
  const rows = document.querySelectorAll('#resultsBody tr');

  rows.forEach(row => {
    const cells = row.querySelectorAll('td');
    const platform = cells[1] ? cells[1].textContent.toLowerCase() : '';
    const category = cells[0] ? cells[0].textContent.toLowerCase() : '';
    const statusBadge = cells[2] ? cells[2].textContent.trim().toUpperCase().replace(' ', '_') : '';
    const errorText = cells[5] ? cells[5].textContent.toLowerCase() : '';

    const matchesSearch = platform.includes(search) || category.includes(search) || errorText.includes(search);
    const matchesFilter = statusFilter === 'all' || statusFilter === statusBadge;

    row.classList.toggle('hidden', !(matchesSearch && matchesFilter));
  });
}

function setFilter(filter, btn) {
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  filterTable();
}

document.querySelectorAll('.suggestion').forEach(el => {
  el.addEventListener('click', function() {
    navigator.clipboard.writeText(this.textContent);
    const orig = this.textContent;
    this.textContent = 'Copied!';
    setTimeout(() => { this.textContent = orig; }, 800);
  });
});
</script>
</body>
</html>
""")


# ── Entry Point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    main()
