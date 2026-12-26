"""Pure Python 3.12 stdlib Podcast Directory & RSS/Atom XML engine (zero pip dependencies).

Provides SSRF-hardened `urllib.request` fetching with manual redirect verification
on every hop, streaming XML parsing (`xml.etree.ElementTree.XMLPullParser`) with
XXE `<!ENTITY` blocking, pure-stdlib HTML-to-plain-text show notes cleaning
(`html.parser`), and concurrent execution (`concurrent.futures.ThreadPoolExecutor`)
across 3 modes:

  1. `search_podcasts` — Apple Podcasts directory search (iTunes Search API) +
     optional live RSS 2.0 / Atom 1.0 metadata enrichment.
  2. `episodes` — Direct RSS/Atom feed URLs and/or Apple Podcast IDs (iTunes Lookup API)
     extracted into structured episodes with MP3/M4A audio URLs, Podcasting 2.0
     VTT/SRT transcripts, and clean plain-text show notes.
  3. `podcast_leads` — Niche discovery with concurrent RSS parsing for verified
     host/owner outreach emails, website URLs, and 90-day publishing activity.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from html.parser import HTMLParser
import ipaddress
import json
import re
import socket
import time
from typing import Any, Callable
import urllib.error
from urllib.parse import urlencode, urljoin, urlsplit
import urllib.request
import xml.etree.ElementTree as ET
import zlib

USER_AGENT = "R7Lab-Podcast-Radar/1.0.0 (+https://r7ai.xyz/podcast)"

PUBLIC_BASE_URL = "https://r7ai.xyz/podcast"
REMOTE_MCP_URL = "https://r7ai.xyz/podcast/api/mcp"
X402_REST_URL = "https://r7ai.xyz/mcp/v1/podcast-rss"
APIFY_ACTOR_URL = "https://apify.com/r7lab/podcast-rss-directory-scraper"
GITHUB_REPO_URL = "https://github.com/R7lab/podcast-radar"

VALID_MODES = ("search_podcasts", "episodes", "podcast_leads")

MIN_MAX_ITEMS = 1
MAX_MAX_ITEMS = 500
MIN_MAX_EPISODES_PER_PODCAST = 1
MAX_MAX_EPISODES_PER_PODCAST = 500
MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 12
MIN_ACTIVE_DAYS = 1
MAX_ACTIVE_DAYS = 730

ITUNES_SEARCH_URL = "https://itunes.apple.com/search"
ITUNES_LOOKUP_URL = "https://itunes.apple.com/lookup"

MAX_FEED_BYTES = 16 * 1024 * 1024  # 16 MB hard cap (checked on decompressed bytes)
MAX_FALLBACK_BYTES = 6 * 1024 * 1024  # 6 MB cap for malformed-XML sanitizer fallback
MAX_REDIRECTS = 5
MAX_SHOW_NOTES_CHARS = 20_000
MAX_DESCRIPTION_CHARS = 2_000
MAX_DURATION_SECONDS = 100 * 3600  # 100 hours sanity bound
ALLOWED_HTTP_PORTS = {None, 80, 443}
CHUNK_SIZE = 65_536

FEED_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, identity",
}

ITUNES_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9",
}

HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
APPLE_ID_IN_URL_RE = re.compile(r"/id(\d{5,15})(?:[/?#]|$)", re.IGNORECASE)
APPLE_ID_PURE_RE = re.compile(r"^(?:id)?(\d{5,15})$", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})\b")
INVALID_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
BARE_AMP_RE = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)")
DURATION_TOKEN_RE = re.compile(r"(?:(\d+)\s*h)?\s*(?:(\d+)\s*m)?\s*(?:(\d+)\s*s)?$", re.IGNORECASE)
XXE_ENTITY_RE = re.compile(rb"<!\s*entity\b", re.IGNORECASE)
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

DUMMY_EMAILS = {
    "example@example.com",
    "test@test.com",
    "email@email.com",
    "email@domain.com",
    "user@example.com",
    "your@email.com",
    "you@email.com",
    "name@example.com",
    "none@none.com",
    "noreply@example.com",
    "podcast@example.com",
}

TRANSCRIPT_MIME_PRIORITY = {
    "text/plain": 0,
    "text/vtt": 1,
    "application/srt": 2,
    "application/x-subrip": 2,
    "text/srt": 2,
    "application/json": 3,
    "text/html": 4,
}

AUDIO_EXTENSIONS = (".mp3", ".m4a", ".aac", ".ogg", ".opus", ".wav", ".flac", ".mp4")

ResolverFn = Callable[..., list[Any]]
JsonFetcher = Callable[[str, dict[str, Any] | None, float], Any]
FeedFetcher = Callable[[str, float], tuple[bytes, str]]


class SSRFBlockedError(ValueError):
    """Raised when a URL, redirect target, or resolved IP violates public HTTP(S) SSRF safety."""


class FeedParseError(ValueError):
    """Raised when an RSS/Atom XML payload is unsafe (e.g. XXE) or unparseable."""


class _RedirectHop(Exception):
    """Internal control-flow signal raised to validate every HTTP redirect hop manually."""

    def __init__(self, status: int, location: str) -> None:
        super().__init__(f"HTTP {status} redirect to {location}")
        self.status = status
        self.location = location


class _ManualRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Intercept all 3xx redirects so every hop passes SSRF & DNS validation before connecting."""

    def http_error_302(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any
    ) -> Any:
        location = headers.get("Location") or headers.get("location") or headers.get("URI") or ""
        try:
            fp.close()
        except Exception:  # noqa: BLE001
            pass
        raise _RedirectHop(code, location)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso(now: datetime | None = None) -> str:
    dt = now or utc_now()
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_country(country: str | None) -> str:
    code = (country or "US").strip().upper()
    return code if COUNTRY_RE.match(code) else "US"


def parse_apple_podcast_id(raw: Any) -> int | None:
    """Extract numeric Apple Podcasts ID from an integer, 'id12345', or Apple Podcasts URL."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if 10_000 <= raw <= 999_999_999_999_999 else None
    text = str(raw).strip()
    if not text:
        return None
    m_pure = APPLE_ID_PURE_RE.match(text)
    if m_pure:
        return int(m_pure.group(1))
    parsed = urlsplit(text)
    host = (parsed.hostname or "").lower()
    if host.endswith("apple.com") or host.endswith("itunes.apple.com"):
        m_url = APPLE_ID_IN_URL_RE.search(parsed.path or "")
        if m_url:
            return int(m_url.group(1))
    return None


def is_public_ip(ip_str: str) -> bool:
    """Return True strictly when ip_str is a globally routable unicast IPv4/IPv6 address."""
    cleaned = ip_str.strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NET:
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def validate_public_url(raw_url: str) -> str:
    """Validate that raw_url is a safe, public HTTP(S) URL (blocks SSRF targets)."""
    if not isinstance(raw_url, str):
        raise SSRFBlockedError("URL must be a string")
    url = raw_url.strip()
    if not url or len(url) > 2048:
        raise SSRFBlockedError("Empty or overlong URL")
    if any(ch in url for ch in ("\r", "\n", "\t", "\x00", " ")):
        raise SSRFBlockedError("Control or whitespace character in URL")

    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Blocked non-HTTP(S) scheme: {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Blocked URL containing embedded credentials")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid port in URL: {exc}") from exc
    if port not in ALLOWED_HTTP_PORTS:
        raise SSRFBlockedError(f"Blocked non-standard port: {port}")
    if (scheme == "https" and port == 80) or (scheme == "http" and port == 443):
        raise SSRFBlockedError(f"Blocked mismatched port {port} for scheme {scheme}")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or len(host) > 253:
        raise SSRFBlockedError("Missing or overlong hostname")
    if host in {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }:
        raise SSRFBlockedError(f"Blocked internal host: {host}")
    if host.endswith((".local", ".internal", ".localhost", ".arpa", ".home.arpa", ".localdomain")):
        raise SSRFBlockedError(f"Blocked private DNS suffix: {host}")

    # Block raw IPv4 / IPv6 literals (127.0.0.1, 169.254.169.254, [::1], [::ffff:127.0.0.1])
    is_raw_ip = False
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_raw_ip = True
    except ValueError:
        is_raw_ip = False
    if is_raw_ip:
        raise SSRFBlockedError(f"Blocked raw IP literal host: {host}")

    if "." not in host:
        raise SSRFBlockedError(f"Blocked single-label host: {host}")
    labels = host.split(".")
    if not all(HOST_LABEL_RE.match(lbl) for lbl in labels):
        raise SSRFBlockedError(f"Invalid hostname syntax: {host}")
    if all(lbl.isdigit() for lbl in labels):
        raise SSRFBlockedError(f"Blocked numeric host: {host}")
    if labels[-1].isdigit() or labels[-1].startswith("0x"):
        raise SSRFBlockedError(f"Blocked numeric/hex TLD host: {host}")

    return url


def verify_url_and_dns(
    raw_url: str,
    resolver: ResolverFn = socket.getaddrinfo,
) -> str:
    """Validate URL structure and verify every DNS-resolved IP is globally routable."""
    url = validate_public_url(raw_url)
    parsed = urlsplit(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {host}: {exc}") from exc

    if not infos:
        raise SSRFBlockedError(f"No DNS records returned for {host}")

    seen = 0
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        seen += 1
        if not is_public_ip(ip_str):
            raise SSRFBlockedError(f"Blocked non-public resolved IP {ip_str} for host {host}")

    if seen == 0:
        raise SSRFBlockedError(f"No valid DNS addresses returned for {host}")
    return url


def _sanitize_http_url(raw: str | None) -> str | None:
    text = (raw or "").strip()
    if not text:
        return None
    parsed = urlsplit(text)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return None
    return text


def extract_valid_email(raw: str | None) -> str | None:
    """Extract and validate a clean non-dummy email address from RSS/Atom tags."""
    if not raw:
        return None
    cleaned = unescape(str(raw)).strip()
    if cleaned.lower().startswith("mailto:"):
        cleaned = cleaned[7:].strip()
    match = EMAIL_RE.search(cleaned)
    if not match:
        return None
    email = match.group(1).strip().lower()
    if email in DUMMY_EMAILS or ".." in email:
        return None
    local, _, domain = email.partition("@")
    if not local or not domain or domain.startswith(".") or domain.endswith("."):
        return None
    if domain in {"example.com", "example.org", "example.net", "localhost", "test.com"}:
        return None
    return email


def parse_rfc_or_iso_date(raw: str | None) -> datetime | None:
    """Parse RFC 2822 or ISO-8601 date strings into timezone-aware UTC datetimes."""
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None

    tz_map = {
        " UTC": " +0000",
        " GMT": " +0000",
        " EST": " -0500",
        " EDT": " -0400",
        " CST": " -0600",
        " CDT": " -0500",
        " MST": " -0700",
        " MDT": " -0600",
        " PST": " -0800",
        " PDT": " -0700",
        " KST": " +0900",
        " JST": " +0900",
        " CET": " +0100",
        " CEST": " +0200",
        " BST": " +0100",
    }
    rfc_candidate = text
    for suffix, offset in tz_map.items():
        if rfc_candidate.endswith(suffix):
            rfc_candidate = rfc_candidate[: -len(suffix)] + offset
            break

    try:
        dt = parsedate_to_datetime(rfc_candidate)
        if dt is not None:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        pass

    iso_candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d %b %Y %H:%M:%S", "%a, %d %b %Y"):
        try:
            dt = datetime.strptime(text[:25].strip(), fmt).replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return None


def parse_duration_seconds(raw: str | None) -> int | None:
    """Parse <itunes:duration> ('HH:MM:SS', 'MM:SS', '2218', '1h 20m') into whole seconds."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None

    try:
        val = float(text)
        sec = int(round(val))
        return sec if 0 < sec <= MAX_DURATION_SECONDS else None
    except ValueError:
        pass

    if ":" in text:
        parts = [p.strip() for p in text.split(":")]
        if 2 <= len(parts) <= 3:
            try:
                nums = [float(p) for p in parts]
            except ValueError:
                nums = []
            if len(nums) == 3:
                sec = int(round(nums[0] * 3600 + nums[1] * 60 + nums[2]))
                return sec if 0 < sec <= MAX_DURATION_SECONDS else None
            if len(nums) == 2:
                sec = int(round(nums[0] * 60 + nums[1]))
                return sec if 0 < sec <= MAX_DURATION_SECONDS else None

    m = DURATION_TOKEN_RE.match(text)
    if m and any(m.groups()):
        h = int(m.group(1) or 0)
        mins = int(m.group(2) or 0)
        s = int(m.group(3) or 0)
        sec = h * 3600 + mins * 60 + s
        return sec if 0 < sec <= MAX_DURATION_SECONDS else None

    return None


def format_duration(seconds: int | None) -> str | None:
    if seconds is None or seconds <= 0:
        return None
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def parse_explicit_flag(raw: str | None) -> bool | None:
    if raw is None:
        return None
    val = str(raw).strip().lower()
    if val in {"yes", "true", "explicit", "1"}:
        return True
    if val in {"no", "false", "clean", "notexplicit", "0"}:
        return False
    return None


def parse_positive_int(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        val = int(float(text))
        return val if val >= 0 else None
    except ValueError:
        return None


class _CleanHTMLParser(HTMLParser):
    """Lightweight stdlib HTML-to-clean-plain-text converter."""

    _SKIP_TAGS = {"script", "style", "noscript", "svg", "template"}
    _BLOCK_BREAK_TAGS = {
        "p",
        "div",
        "br",
        "li",
        "ul",
        "ol",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "blockquote",
        "tr",
        "hr",
        "section",
        "article",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if t == "li":
            self._chunks.append("\n- ")
        elif t in self._BLOCK_BREAK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if t in self._BLOCK_BREAK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._chunks.append(data)

    def get_text(self) -> str:
        return "".join(self._chunks)


def html_to_clean_text(raw: str | None, max_chars: int = MAX_SHOW_NOTES_CHARS) -> str | None:
    """Convert HTML or entity-escaped show notes / descriptions to clean plain text."""
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if "<" in text and ">" in text:
        parser = _CleanHTMLParser()
        try:
            parser.feed(text)
            parser.close()
            text = parser.get_text()
        except Exception:  # noqa: BLE001
            text = re.sub(r"<[^>]+>", " ", text)
    text = unescape(text)
    text = text.replace("\u00a0", " ").replace("\u200b", "").replace("\ufeff", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if not text:
        return None
    if len(text) > max_chars:
        text = text[: max_chars - 3].rstrip() + "..."
    return text


def _contains_xxe_entity(chunk: bytes) -> bool:
    """Detect <!ENTITY declarations in ASCII/UTF-8 or UTF-16 byte streams."""
    if XXE_ENTITY_RE.search(chunk):
        return True
    if b"\x00" in chunk:
        collapsed = chunk.replace(b"\x00", b"")
        if XXE_ENTITY_RE.search(collapsed):
            return True
    return False


def _split_tag(tag: str) -> tuple[str, str]:
    """Split an ElementTree Clark-notation tag into (namespace_uri_lower, local_name_lower)."""
    if tag.startswith("{"):
        ns, _, local = tag[1:].partition("}")
        return ns.lower(), local.lower()
    return "", tag.lower()


def _text_of(elem: ET.Element | None) -> str:
    if elem is None:
        return ""
    return "".join(elem.itertext()).strip()


def _pick_best_transcript(candidates: list[tuple[str, str | None]]) -> tuple[str | None, str | None]:
    if not candidates:
        return None, None
    ranked = sorted(
        candidates,
        key=lambda item: TRANSCRIPT_MIME_PRIORITY.get((item[1] or "").lower().split(";")[0].strip(), 99),
    )
    return ranked[0][0], ranked[0][1]


def _extract_rss_item(item_elem: ET.Element, include_show_notes: bool) -> dict[str, Any]:
    title: str | None = None
    itunes_title: str | None = None
    pub_raw: str | None = None
    duration_raw: str | None = None
    audio_url: str | None = None
    audio_mime: str | None = None
    audio_bytes: int | None = None
    episode_url: str | None = None
    guid: str | None = None
    season: int | None = None
    episode_number: int | None = None
    episode_type: str | None = None
    explicit: bool | None = None
    image_url: str | None = None
    content_encoded: str | None = None
    description: str | None = None
    itunes_summary: str | None = None
    transcripts: list[tuple[str, str | None]] = []
    media_fallback: tuple[str, str | None, int | None] | None = None

    for child in item_elem:
        ns, local = _split_tag(child.tag)
        is_itunes = "itunes" in ns
        is_podcast = "podcastindex" in ns or ns.endswith("/podcast")
        is_content = "content" in ns
        is_media = "mrss" in ns or "media" in ns
        is_atom = "atom" in ns

        if local == "title":
            txt = (child.text or "").strip()
            if txt:
                if is_itunes:
                    itunes_title = txt
                elif not title:
                    title = txt
        elif local == "pubdate" and not pub_raw:
            pub_raw = (child.text or "").strip()
        elif local in {"published", "updated"} and not pub_raw:
            pub_raw = (child.text or "").strip()
        elif local == "duration" and not duration_raw:
            duration_raw = (child.text or "").strip()
        elif local == "enclosure":
            enc_url = _sanitize_http_url(child.attrib.get("url"))
            enc_type = (child.attrib.get("type") or "").strip() or None
            enc_len = parse_positive_int(child.attrib.get("length"))
            if enc_url:
                is_audio = bool(enc_type and enc_type.lower().startswith("audio/")) or enc_url.lower().split("?")[0].endswith(
                    AUDIO_EXTENSIONS
                )
                if audio_url is None or (is_audio and not (audio_mime or "").lower().startswith("audio/")):
                    audio_url = enc_url
                    audio_mime = enc_type
                    audio_bytes = enc_len
        elif is_media and local == "content" and media_fallback is None:
            m_url = _sanitize_http_url(child.attrib.get("url"))
            m_type = (child.attrib.get("type") or "").strip() or None
            m_medium = (child.attrib.get("medium") or "").strip().lower()
            m_len = parse_positive_int(child.attrib.get("fileSize") or child.attrib.get("filesize"))
            if m_url and (
                m_medium == "audio"
                or (m_type and m_type.lower().startswith("audio/"))
                or m_url.lower().split("?")[0].endswith(AUDIO_EXTENSIONS)
            ):
                media_fallback = (m_url, m_type, m_len)
        elif local == "link":
            if is_atom:
                rel = (child.attrib.get("rel") or "alternate").strip().lower()
                href = _sanitize_http_url(child.attrib.get("href"))
                if rel == "enclosure" and href and audio_url is None:
                    audio_url = href
                    audio_mime = (child.attrib.get("type") or "").strip() or None
                    audio_bytes = parse_positive_int(child.attrib.get("length"))
                elif rel == "alternate" and href and not episode_url:
                    episode_url = href
            elif not episode_url:
                episode_url = _sanitize_http_url(child.text)
        elif local == "transcript" and (is_podcast or not ns):
            t_url = _sanitize_http_url(child.attrib.get("url") or child.attrib.get("href"))
            t_type = (child.attrib.get("type") or "").strip() or None
            if t_url:
                transcripts.append((t_url, t_type))
        elif local == "guid" and not guid:
            guid = (child.text or "").strip() or None
        elif local == "season" and is_itunes and season is None:
            season = parse_positive_int(child.text)
        elif local == "episode" and is_itunes and episode_number is None:
            episode_number = parse_positive_int(child.text)
        elif local == "episodetype" and is_itunes and not episode_type:
            episode_type = (child.text or "").strip().lower() or None
        elif local == "explicit" and explicit is None:
            explicit = parse_explicit_flag(child.text)
        elif local == "image" and not image_url:
            image_url = _sanitize_http_url(child.attrib.get("href"))
        elif local == "encoded" and is_content and not content_encoded:
            content_encoded = child.text or ""
        elif local == "description" and not description:
            description = child.text or ""
        elif local == "summary" and not itunes_summary:
            itunes_summary = child.text or ""

    if audio_url is None and media_fallback is not None:
        audio_url, audio_mime, audio_bytes = media_fallback

    pub_dt = parse_rfc_or_iso_date(pub_raw)
    dur_sec = parse_duration_seconds(duration_raw)
    transcript_url, transcript_type = _pick_best_transcript(transcripts)

    raw_notes = content_encoded or description or itunes_summary
    clean_notes = html_to_clean_text(raw_notes) if include_show_notes else None
    final_title = unescape(title or itunes_title or "").strip() or None

    return {
        "episodeTitle": final_title,
        "publishedAt": utc_now_iso(pub_dt) if pub_dt else None,
        "_pub_dt": pub_dt,
        "duration": format_duration(dur_sec) or (duration_raw if duration_raw else None),
        "durationSeconds": dur_sec,
        "durationMinutes": round(dur_sec / 60.0, 1) if dur_sec else None,
        "audioUrl": audio_url,
        "audioMimeType": audio_mime,
        "audioBytes": audio_bytes,
        "episodeUrl": episode_url,
        "transcriptUrl": transcript_url,
        "transcriptType": transcript_type,
        "season": season,
        "episodeNumber": episode_number,
        "episodeType": episode_type,
        "explicit": explicit,
        "cleanShowNotes": clean_notes,
        "guid": guid,
        "imageUrl": image_url,
    }


def _extract_atom_entry(entry_elem: ET.Element, include_show_notes: bool) -> dict[str, Any]:
    title: str | None = None
    pub_raw: str | None = None
    duration_raw: str | None = None
    audio_url: str | None = None
    audio_mime: str | None = None
    audio_bytes: int | None = None
    episode_url: str | None = None
    guid: str | None = None
    season: int | None = None
    episode_number: int | None = None
    episode_type: str | None = None
    explicit: bool | None = None
    image_url: str | None = None
    content_raw: str | None = None
    summary_raw: str | None = None
    transcripts: list[tuple[str, str | None]] = []

    for child in entry_elem:
        ns, local = _split_tag(child.tag)
        is_itunes = "itunes" in ns
        is_podcast = "podcastindex" in ns or ns.endswith("/podcast")

        if local == "title" and not title:
            title = _text_of(child) or None
        elif local == "published" and not pub_raw:
            pub_raw = (child.text or "").strip()
        elif local == "updated" and not pub_raw:
            pub_raw = (child.text or "").strip()
        elif local == "id" and not guid:
            guid = (child.text or "").strip() or None
        elif local == "duration" and not duration_raw:
            duration_raw = (child.text or "").strip()
        elif local == "link":
            rel = (child.attrib.get("rel") or "alternate").strip().lower()
            href = _sanitize_http_url(child.attrib.get("href"))
            if rel == "enclosure" and href and audio_url is None:
                audio_url = href
                audio_mime = (child.attrib.get("type") or "").strip() or None
                audio_bytes = parse_positive_int(child.attrib.get("length"))
            elif rel == "alternate" and href and not episode_url:
                episode_url = href
        elif local == "transcript" and (is_podcast or not ns):
            t_url = _sanitize_http_url(child.attrib.get("url") or child.attrib.get("href"))
            t_type = (child.attrib.get("type") or "").strip() or None
            if t_url:
                transcripts.append((t_url, t_type))
        elif local == "season" and is_itunes and season is None:
            season = parse_positive_int(child.text)
        elif local == "episode" and is_itunes and episode_number is None:
            episode_number = parse_positive_int(child.text)
        elif local == "episodetype" and is_itunes and not episode_type:
            episode_type = (child.text or "").strip().lower() or None
        elif local == "explicit" and explicit is None:
            explicit = parse_explicit_flag(child.text)
        elif local == "image" and not image_url:
            image_url = _sanitize_http_url(child.attrib.get("href"))
        elif local == "content" and not content_raw:
            content_raw = child.text or ""
        elif local == "summary" and not summary_raw:
            summary_raw = child.text or ""

    pub_dt = parse_rfc_or_iso_date(pub_raw)
    dur_sec = parse_duration_seconds(duration_raw)
    transcript_url, transcript_type = _pick_best_transcript(transcripts)
    clean_notes = html_to_clean_text(content_raw or summary_raw) if include_show_notes else None

    return {
        "episodeTitle": unescape(title).strip() if title else None,
        "publishedAt": utc_now_iso(pub_dt) if pub_dt else None,
        "_pub_dt": pub_dt,
        "duration": format_duration(dur_sec) or (duration_raw if duration_raw else None),
        "durationSeconds": dur_sec,
        "durationMinutes": round(dur_sec / 60.0, 1) if dur_sec else None,
        "audioUrl": audio_url,
        "audioMimeType": audio_mime,
        "audioBytes": audio_bytes,
        "episodeUrl": episode_url,
        "transcriptUrl": transcript_url,
        "transcriptType": transcript_type,
        "season": season,
        "episodeNumber": episode_number,
        "episodeType": episode_type,
        "explicit": explicit,
        "cleanShowNotes": clean_notes,
        "guid": guid,
        "imageUrl": image_url,
    }


@dataclass
class ParsedFeed:
    """Structured metadata, aggregate metrics, and optional episodes parsed from an RSS/Atom feed."""

    title: str | None = None
    author: str | None = None
    owner_name: str | None = None
    owner_email: str | None = None
    website_url: str | None = None
    language: str | None = None
    categories: list[str] = field(default_factory=list)
    description: str | None = None
    explicit: bool | None = None
    artwork_url: str | None = None
    episode_count: int = 0
    latest_episode_dt: datetime | None = None
    latest_episode_title: str | None = None
    latest_audio_url: str | None = None
    has_transcripts: bool = False
    duration_sum_sec: int = 0
    duration_count: int = 0
    episodes: list[dict[str, Any]] = field(default_factory=list)
    truncated: bool = False

    _email_itunes: str | None = None
    _email_gplay: str | None = None
    _email_atom: str | None = None
    _email_managing: str | None = None
    _email_webmaster: str | None = None

    def finalize_email(self) -> None:
        self.owner_email = (
            self._email_itunes
            or self._email_gplay
            or self._email_atom
            or self._email_managing
            or self._email_webmaster
        )

    @property
    def avg_duration_min(self) -> float | None:
        if self.duration_count <= 0:
            return None
        return round((self.duration_sum_sec / self.duration_count) / 60.0, 1)


class StreamingFeedParser:
    """Memory-bounded incremental RSS 2.0 / Atom 1.0 XML parser using ET.XMLPullParser."""

    def __init__(
        self,
        *,
        collect_episodes: bool = False,
        max_episodes: int = 25,
        include_show_notes: bool = True,
        episode_query: str = "",
        stop_when_full: bool = False,
    ) -> None:
        self.collect_episodes = collect_episodes
        self.max_episodes = max_episodes
        self.include_show_notes = include_show_notes
        self.episode_query = (episode_query or "").strip().lower()
        self.stop_when_full = stop_when_full

        self.result = ParsedFeed()
        self._parser = ET.XMLPullParser(events=("start", "end"))
        self._stack: list[tuple[ET.Element, str, str]] = []
        self._feed_kind: str | None = None  # "rss" | "atom"
        self._inside_item = 0
        self._seen_categories: set[str] = set()
        self._tail_window = b""
        self.should_stop = False

    def feed(self, chunk: bytes) -> None:
        if not chunk or self.should_stop:
            return
        probe = self._tail_window + chunk
        if _contains_xxe_entity(probe):
            raise FeedParseError("Blocked unsafe XML <!ENTITY declaration")
        self._tail_window = chunk[-48:]

        self._parser.feed(chunk)
        self._drain_events()

    def close(self) -> ParsedFeed:
        if not self.should_stop:
            self._parser.close()
            self._drain_events()
        self.result.finalize_email()
        return self.result

    def _add_category(self, raw: str | None) -> None:
        cat = unescape((raw or "").strip())
        if not cat:
            return
        key = cat.lower()
        if key not in self._seen_categories:
            self._seen_categories.add(key)
            self.result.categories.append(cat)

    def _handle_channel_child(self, elem: ET.Element, ns: str, local: str) -> None:
        is_itunes = "itunes" in ns
        is_gplay = "google.com/schemas/play-podcasts" in ns
        is_atom = "atom" in ns

        if local == "title" and not self.result.title:
            txt = _text_of(elem)
            if txt:
                self.result.title = unescape(txt)
        elif local == "link":
            if is_atom or self._feed_kind == "atom":
                rel = (elem.attrib.get("rel") or "alternate").strip().lower()
                href = _sanitize_http_url(elem.attrib.get("href"))
                if rel == "alternate" and href and not self.result.website_url:
                    self.result.website_url = href
            else:
                href = _sanitize_http_url(elem.text)
                if href and not self.result.website_url:
                    self.result.website_url = href
        elif local == "language" and not self.result.language:
            lang = (elem.text or "").strip()
            if lang:
                self.result.language = lang
        elif local == "author":
            if self._feed_kind == "atom":
                for sub in elem:
                    _, sub_local = _split_tag(sub.tag)
                    if sub_local == "name" and not self.result.author:
                        self.result.author = (sub.text or "").strip() or None
                    elif sub_local == "email" and not self.result._email_atom:
                        self.result._email_atom = extract_valid_email(sub.text)
            else:
                txt = (elem.text or "").strip()
                if txt and (is_itunes or not self.result.author):
                    self.result.author = unescape(txt)
        elif local == "owner" and is_itunes:
            for sub in elem:
                _, sub_local = _split_tag(sub.tag)
                if sub_local == "name" and not self.result.owner_name:
                    self.result.owner_name = unescape((sub.text or "").strip()) or None
                elif sub_local == "email" and not self.result._email_itunes:
                    self.result._email_itunes = extract_valid_email(sub.text)
        elif local == "email" and is_gplay and not self.result._email_gplay:
            self.result._email_gplay = extract_valid_email(elem.text)
        elif local == "managingeditor" and not self.result._email_managing:
            self.result._email_managing = extract_valid_email(elem.text)
        elif local == "webmaster" and not self.result._email_webmaster:
            self.result._email_webmaster = extract_valid_email(elem.text)
        elif local == "category":
            cat_text = elem.attrib.get("text") or elem.attrib.get("term") or elem.text
            self._add_category(cat_text)
            for sub in elem:
                _, sub_local = _split_tag(sub.tag)
                if sub_local == "category":
                    self._add_category(sub.attrib.get("text") or sub.text)
        elif local in {"description", "summary", "subtitle"}:
            if not self.result.description or (local == "description" and not is_itunes):
                cleaned = html_to_clean_text(elem.text, max_chars=MAX_DESCRIPTION_CHARS)
                if cleaned:
                    self.result.description = cleaned
        elif local == "explicit" and self.result.explicit is None:
            self.result.explicit = parse_explicit_flag(elem.text)
        elif local == "image" and not self.result.artwork_url:
            href = _sanitize_http_url(elem.attrib.get("href"))
            if href:
                self.result.artwork_url = href
            else:
                for sub in elem:
                    _, sub_local = _split_tag(sub.tag)
                    if sub_local == "url":
                        u = _sanitize_http_url(sub.text)
                        if u:
                            self.result.artwork_url = u
                            break
        elif local == "logo" and self._feed_kind == "atom" and not self.result.artwork_url:
            self.result.artwork_url = _sanitize_http_url(elem.text)

    def _record_episode(self, ep: dict[str, Any]) -> None:
        self.result.episode_count += 1
        pub_dt: datetime | None = ep.pop("_pub_dt", None)

        if pub_dt is not None:
            if self.result.latest_episode_dt is None or pub_dt > self.result.latest_episode_dt:
                self.result.latest_episode_dt = pub_dt
                self.result.latest_episode_title = ep.get("episodeTitle")
                self.result.latest_audio_url = ep.get("audioUrl")
        elif self.result.episode_count == 1:
            self.result.latest_episode_title = ep.get("episodeTitle")
            self.result.latest_audio_url = ep.get("audioUrl")

        if ep.get("transcriptUrl"):
            self.result.has_transcripts = True

        dur_sec = ep.get("durationSeconds")
        if isinstance(dur_sec, int) and dur_sec > 0:
            self.result.duration_sum_sec += dur_sec
            self.result.duration_count += 1

        if self.collect_episodes and len(self.result.episodes) < self.max_episodes:
            if self.episode_query:
                haystack = f"{ep.get('episodeTitle') or ''} {ep.get('cleanShowNotes') or ''}".lower()
                if self.episode_query not in haystack:
                    return
            if not self.include_show_notes:
                ep["cleanShowNotes"] = None
            self.result.episodes.append(ep)
            if self.stop_when_full and len(self.result.episodes) >= self.max_episodes:
                self.should_stop = True

    def _drain_events(self) -> None:
        for event, elem in self._parser.read_events():
            if self.should_stop:
                break
            ns, local = _split_tag(elem.tag)

            if event == "start":
                if self._feed_kind is None:
                    if local == "feed":
                        self._feed_kind = "atom"
                    elif local in {"rss", "rdf", "channel"}:
                        self._feed_kind = "rss"
                if (self._feed_kind == "rss" and local == "item") or (
                    self._feed_kind == "atom" and local == "entry"
                ):
                    self._inside_item += 1
                self._stack.append((elem, ns, local))
                continue

            if self._stack:
                self._stack.pop()
            parent = self._stack[-1][0] if self._stack else None
            parent_local = self._stack[-1][2] if self._stack else ""

            is_rss_item = self._feed_kind == "rss" and local == "item" and parent_local == "channel"
            is_atom_entry = self._feed_kind == "atom" and local == "entry" and parent_local == "feed"

            if is_rss_item or is_atom_entry:
                if self._inside_item > 0:
                    self._inside_item -= 1
                need_notes = self.collect_episodes and (self.include_show_notes or bool(self.episode_query))
                ep = (
                    _extract_rss_item(elem, include_show_notes=need_notes)
                    if is_rss_item
                    else _extract_atom_entry(elem, include_show_notes=need_notes)
                )
                self._record_episode(ep)
                elem.clear()
                if parent is not None:
                    try:
                        parent.remove(elem)
                    except ValueError:
                        pass
                continue

            if self._inside_item == 0:
                if (self._feed_kind == "rss" and parent_local == "channel") or (
                    self._feed_kind == "atom" and parent_local == "feed"
                ):
                    self._handle_channel_child(elem, ns, local)
                    elem.clear()
                    if parent is not None:
                        try:
                            parent.remove(elem)
                        except ValueError:
                            pass


def sanitize_xml_bytes(raw: bytes) -> bytes:
    """Clean common real-world RSS XML blemishes (BOM, control bytes, bare ampersands)."""
    text = raw.decode("utf-8", errors="replace")
    text = text.lstrip("\ufeff \t\r\n")
    first_lt = text.find("<")
    if first_lt > 0:
        text = text[first_lt:]
    text = INVALID_XML_CTRL_RE.sub("", text)
    text = BARE_AMP_RE.sub("&amp;", text)
    return text.encode("utf-8")


def parse_feed_bytes(
    raw: bytes,
    *,
    collect_episodes: bool = False,
    max_episodes: int = 25,
    include_show_notes: bool = True,
    episode_query: str = "",
    stop_when_full: bool = False,
) -> ParsedFeed:
    """Parse raw RSS/Atom XML bytes with XXE guard and malformed-XML sanitization fallback."""
    if _contains_xxe_entity(raw):
        raise FeedParseError("Blocked unsafe XML <!ENTITY declaration")

    def _run_once(data: bytes) -> ParsedFeed:
        sp = StreamingFeedParser(
            collect_episodes=collect_episodes,
            max_episodes=max_episodes,
            include_show_notes=include_show_notes,
            episode_query=episode_query,
            stop_when_full=stop_when_full,
        )
        for off in range(0, len(data), CHUNK_SIZE):
            sp.feed(data[off : off + CHUNK_SIZE])
            if sp.should_stop:
                break
        return sp.close()

    try:
        return _run_once(raw)
    except ET.ParseError:
        cleaned = sanitize_xml_bytes(raw)
        try:
            return _run_once(cleaned)
        except ET.ParseError as exc:
            raise FeedParseError(f"Malformed XML feed: {exc}") from exc


def _remaining_timeout(deadline: float, cap_s: float = 10.0) -> float:
    rem = deadline - time.monotonic()
    if rem <= 0.05:
        raise TimeoutError("Operation exceeded timeout budget.")
    return min(rem, cap_s)


def urllib_get_json(
    url: str,
    params: dict[str, Any] | None = None,
    timeout_s: float = 10.0,
    *,
    resolver: ResolverFn = socket.getaddrinfo,
    retries: int = 3,
) -> dict[str, Any]:
    """Fetch JSON over stdlib urllib with SSRF-checked manual redirects and polite retry."""
    full_url = f"{url}?{urlencode(params)}" if params else url
    opener = urllib.request.build_opener(_ManualRedirectHandler())

    last_exc: Exception | None = None
    attempts = max(1, int(retries))
    for attempt in range(attempts):
        current_url = verify_url_and_dns(full_url, resolver=resolver)
        try:
            for _hop in range(MAX_REDIRECTS + 1):
                req = urllib.request.Request(current_url, headers=ITUNES_HEADERS, method="GET")
                try:
                    with opener.open(req, timeout=timeout_s) as resp:
                        raw = resp.read(8 * 1024 * 1024)
                        data = json.loads(raw.decode("utf-8"))
                        return data if isinstance(data, dict) else {"resultCount": 0, "results": []}
                except _RedirectHop as hop:
                    if not hop.location:
                        raise RuntimeError(f"HTTP {hop.status} redirect missing Location header")
                    next_url = urljoin(current_url, hop.location.strip())
                    current_url = verify_url_and_dns(next_url, resolver=resolver)
                    continue
            raise RuntimeError(f"Exceeded maximum redirects ({MAX_REDIRECTS}) for {url}")
        except SSRFBlockedError:
            raise
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in {429, 500, 502, 503, 504} and attempt < attempts - 1:
                time.sleep(0.5 * (attempt + 1))
                continue
            raise RuntimeError(f"iTunes API HTTP {exc.code}: {exc.reason}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last_exc = exc
            if isinstance(exc, TimeoutError) or (
                isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, socket.timeout)
            ):
                if attempt < attempts - 1:
                    time.sleep(0.4 * (attempt + 1))
                    continue
                raise TimeoutError(f"iTunes API request timed out: {exc}") from exc
            if attempt < attempts - 1:
                time.sleep(0.4 * (attempt + 1))
                continue
            raise RuntimeError(f"iTunes API request failed: {exc}") from exc
    raise RuntimeError(f"iTunes API request failed: {last_exc}")


def fetch_and_parse_feed(
    feed_url: str,
    *,
    collect_episodes: bool = False,
    max_episodes: int = 25,
    include_show_notes: bool = True,
    episode_query: str = "",
    stop_when_full: bool = False,
    resolver: ResolverFn = socket.getaddrinfo,
    feed_fetcher: FeedFetcher | None = None,
    timeout_s: float = 10.0,
    max_bytes: int = MAX_FEED_BYTES,
) -> tuple[ParsedFeed, str]:
    """Fetch an RSS/Atom XML feed with SSRF-checked manual redirects and streaming XML parsing."""
    current_url = verify_url_and_dns(feed_url, resolver=resolver)

    if feed_fetcher is not None:
        raw_bytes, final_url = feed_fetcher(current_url, timeout_s)
        verified_final = verify_url_and_dns(final_url or current_url, resolver=resolver)
        truncated = len(raw_bytes) > max_bytes
        if truncated:
            raw_bytes = raw_bytes[:max_bytes]
        parsed = parse_feed_bytes(
            raw_bytes,
            collect_episodes=collect_episodes,
            max_episodes=max_episodes,
            include_show_notes=include_show_notes,
            episode_query=episode_query,
            stop_when_full=stop_when_full,
        )
        parsed.truncated = truncated
        return parsed, verified_final

    opener = urllib.request.build_opener(_ManualRedirectHandler())

    for _hop in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(current_url, headers=FEED_HEADERS, method="GET")
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                sp = StreamingFeedParser(
                    collect_episodes=collect_episodes,
                    max_episodes=max_episodes,
                    include_show_notes=include_show_notes,
                    episode_query=episode_query,
                    stop_when_full=stop_when_full,
                )
                content_enc = (resp.headers.get("Content-Encoding") or "").strip().lower()
                decomp = zlib.decompressobj(16 + zlib.MAX_WBITS) if content_enc == "gzip" else None

                fallback_buf = bytearray()
                total_bytes = 0
                truncated = False
                parse_error: ET.ParseError | None = None

                while True:
                    wire_chunk = resp.read(CHUNK_SIZE)
                    if not wire_chunk:
                        if decomp is not None:
                            tail = decomp.flush(max(1, max_bytes - total_bytes))
                            if tail:
                                chunk = tail
                            else:
                                break
                        else:
                            break
                    else:
                        if decomp is not None:
                            remaining_cap = max(1, max_bytes - total_bytes + 1)
                            chunk = decomp.decompress(wire_chunk, remaining_cap)
                            if not chunk:
                                continue
                        else:
                            chunk = wire_chunk

                    if total_bytes + len(chunk) > max_bytes:
                        chunk = chunk[: max(0, max_bytes - total_bytes)]
                        truncated = True

                    total_bytes += len(chunk)
                    if len(fallback_buf) + len(chunk) <= MAX_FALLBACK_BYTES:
                        fallback_buf.extend(chunk)
                    elif fallback_buf and parse_error is None:
                        fallback_buf.clear()

                    if parse_error is None and chunk:
                        try:
                            sp.feed(chunk)
                        except ET.ParseError as exc:
                            parse_error = exc
                            if not fallback_buf:
                                raise FeedParseError(f"Malformed large XML feed: {exc}") from exc

                    if sp.should_stop or truncated or not wire_chunk:
                        break

                if parse_error is not None:
                    parsed = parse_feed_bytes(
                        bytes(fallback_buf),
                        collect_episodes=collect_episodes,
                        max_episodes=max_episodes,
                        include_show_notes=include_show_notes,
                        episode_query=episode_query,
                        stop_when_full=stop_when_full,
                    )
                    parsed.truncated = truncated
                    return parsed, current_url

                try:
                    parsed = sp.close()
                except ET.ParseError as exc:
                    if fallback_buf:
                        parsed = parse_feed_bytes(
                            bytes(fallback_buf),
                            collect_episodes=collect_episodes,
                            max_episodes=max_episodes,
                            include_show_notes=include_show_notes,
                            episode_query=episode_query,
                            stop_when_full=stop_when_full,
                        )
                    elif truncated:
                        sp.result.finalize_email()
                        parsed = sp.result
                    else:
                        raise FeedParseError(f"Malformed XML feed at EOF: {exc}") from exc

                parsed.truncated = truncated
                return parsed, current_url

        except _RedirectHop as hop:
            if not hop.location:
                raise FeedParseError(f"HTTP {hop.status} redirect missing Location header")
            next_url = urljoin(current_url, hop.location.strip())
            current_url = verify_url_and_dns(next_url, resolver=resolver)
            continue
        except urllib.error.HTTPError as exc:
            raise FeedParseError(f"HTTP {exc.code} fetching feed") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, socket.timeout):
                raise TimeoutError(f"Feed fetch timed out for {current_url}") from exc
            raise FeedParseError(f"Network error fetching feed: {exc.reason}") from exc
        except zlib.error as exc:
            raise FeedParseError(f"Invalid gzip feed response: {exc}") from exc

    raise FeedParseError(f"Exceeded maximum redirects ({MAX_REDIRECTS})")


def itunes_search_podcasts(
    query: str,
    *,
    country: str = "US",
    limit: int = 50,
    json_fetcher: JsonFetcher | None = None,
    resolver: ResolverFn = socket.getaddrinfo,
    timeout_s: float = 10.0,
) -> list[dict[str, Any]]:
    """Search official Apple Podcasts directory via iTunes Search API."""
    capped_limit = max(1, min(int(limit), 200))
    params = {
        "term": query,
        "media": "podcast",
        "entity": "podcast",
        "country": normalize_country(country),
        "limit": capped_limit,
    }
    if json_fetcher is not None:
        data = json_fetcher(ITUNES_SEARCH_URL, params, timeout_s)
    else:
        data = urllib_get_json(ITUNES_SEARCH_URL, params, timeout_s, resolver=resolver)
    results = data.get("results") if isinstance(data, dict) else []
    return [r for r in (results or []) if isinstance(r, dict) and r.get("kind") in (None, "podcast")]


def itunes_lookup_podcasts(
    apple_ids: list[int],
    *,
    country: str = "US",
    json_fetcher: JsonFetcher | None = None,
    resolver: ResolverFn = socket.getaddrinfo,
    timeout_s: float = 10.0,
) -> dict[int, dict[str, Any]]:
    """Batch-lookup Apple Podcasts metadata & feedUrl by numeric collectionId."""
    found: dict[int, dict[str, Any]] = {}
    unique_ids: list[int] = []
    seen: set[int] = set()
    for pid in apple_ids:
        if pid not in seen:
            seen.add(pid)
            unique_ids.append(pid)

    cc = normalize_country(country)
    for start in range(0, len(unique_ids), 50):
        batch = unique_ids[start : start + 50]
        params = {
            "id": ",".join(str(i) for i in batch),
            "entity": "podcast",
            "country": cc,
        }
        if json_fetcher is not None:
            data = json_fetcher(ITUNES_LOOKUP_URL, params, timeout_s)
        else:
            data = urllib_get_json(ITUNES_LOOKUP_URL, params, timeout_s, resolver=resolver)
        for item in (data.get("results") if isinstance(data, dict) else []) or []:
            if not isinstance(item, dict):
                continue
            cid = item.get("collectionId") or item.get("trackId")
            if isinstance(cid, int):
                found[cid] = item
    return found


def _merge_genres(
    itunes_item: dict[str, Any] | None, feed: ParsedFeed | None
) -> tuple[str | None, list[str]]:
    genres: list[str] = []
    seen: set[str] = set()

    def _add(val: str | None) -> None:
        s = (val or "").strip()
        if not s or s.lower() == "podcasts":
            return
        k = s.lower()
        if k not in seen:
            seen.add(k)
            genres.append(s)

    if itunes_item:
        _add(itunes_item.get("primaryGenreName"))
        for g in itunes_item.get("genres") or []:
            if isinstance(g, str):
                _add(g)
    if feed:
        for cat in feed.categories:
            _add(cat)

    primary = genres[0] if genres else (itunes_item.get("primaryGenreName") if itunes_item else None)
    return primary, genres


def _compute_activity(
    last_dt: datetime | None,
    now_dt: datetime,
    active_within_days: int,
) -> tuple[str | None, int | None, bool | None]:
    if last_dt is None:
        return None, None, None
    days = max(0, int((now_dt - last_dt).total_seconds() // 86400))
    return utc_now_iso(last_dt), days, days <= active_within_days


def _build_podcast_record(
    *,
    mode: str,
    query: str,
    country: str,
    itunes_item: dict[str, Any],
    feed: ParsedFeed | None,
    rss_error: str | None,
    active_within_days: int,
    now_dt: datetime,
) -> dict[str, Any]:
    itunes_rel_dt = parse_rfc_or_iso_date(itunes_item.get("releaseDate"))
    last_dt = (feed.latest_episode_dt if feed and feed.latest_episode_dt else None) or itunes_rel_dt
    last_iso, days_since, is_active = _compute_activity(last_dt, now_dt, active_within_days)

    itunes_tracks = parse_positive_int(itunes_item.get("trackCount"))
    if feed is not None:
        ep_count = feed.episode_count
        if feed.truncated and itunes_tracks is not None and itunes_tracks > ep_count:
            ep_count = itunes_tracks
    else:
        ep_count = itunes_tracks

    primary_genre, genres = _merge_genres(itunes_item, feed)
    podcast_name = (itunes_item.get("collectionName") or (feed.title if feed else None) or "").strip() or None
    host_author = (itunes_item.get("artistName") or (feed.author if feed else None) or "").strip() or None
    artwork_url = (
        itunes_item.get("artworkUrl600")
        or itunes_item.get("artworkUrl100")
        or (feed.artwork_url if feed else None)
    )
    explicit_flag = (
        feed.explicit
        if feed is not None and feed.explicit is not None
        else parse_explicit_flag(itunes_item.get("collectionExplicitness"))
    )
    scraped_at = utc_now_iso(now_dt)

    if mode == "podcast_leads":
        return {
            "recordType": "podcast_lead",
            "mode": "podcast_leads",
            "query": query,
            "country": country,
            "applePodcastId": itunes_item.get("collectionId"),
            "podcastName": podcast_name,
            "hostAuthor": host_author,
            "ownerName": feed.owner_name if feed else None,
            "ownerEmail": feed.owner_email if feed else None,
            "websiteUrl": feed.website_url if feed else None,
            "feedUrl": itunes_item.get("feedUrl"),
            "appleUrl": itunes_item.get("collectionViewUrl"),
            "primaryGenre": primary_genre,
            "genres": genres,
            "language": feed.language if feed else None,
            "episodeCount": ep_count,
            "lastEpisodeDate": last_iso,
            "daysSinceLastEpisode": days_since,
            "isActive": is_active,
            "hasTranscripts": feed.has_transcripts if feed else None,
            "avgDurationMin": feed.avg_duration_min if feed else None,
            "latestEpisodeTitle": feed.latest_episode_title if feed else None,
            "description": feed.description[:1000] if feed and feed.description else None,
            "artworkUrl": artwork_url,
            "rssEnriched": feed is not None,
            "rssError": rss_error,
            "scrapedAt": scraped_at,
        }

    return {
        "recordType": "podcast",
        "mode": "search_podcasts",
        "query": query,
        "country": country,
        "applePodcastId": itunes_item.get("collectionId"),
        "podcastName": podcast_name,
        "hostAuthor": host_author,
        "ownerName": feed.owner_name if feed else None,
        "ownerEmail": feed.owner_email if feed else None,
        "websiteUrl": feed.website_url if feed else None,
        "feedUrl": itunes_item.get("feedUrl"),
        "appleUrl": itunes_item.get("collectionViewUrl"),
        "artworkUrl": artwork_url,
        "primaryGenre": primary_genre,
        "genres": genres,
        "language": feed.language if feed else None,
        "explicit": explicit_flag,
        "description": feed.description if feed else None,
        "itunesTrackCount": itunes_tracks,
        "episodeCount": ep_count,
        "lastEpisodeDate": last_iso,
        "daysSinceLastEpisode": days_since,
        "isActive": is_active,
        "hasTranscripts": feed.has_transcripts if feed else None,
        "avgDurationMin": feed.avg_duration_min if feed else None,
        "latestEpisodeTitle": feed.latest_episode_title if feed else None,
        "latestAudioUrl": feed.latest_audio_url if feed else None,
        "rssEnriched": feed is not None,
        "rssError": rss_error,
        "scrapedAt": scraped_at,
    }


def _normalize_string_list(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [p.strip() for p in re.split(r"[\n,]+", raw) if p.strip()]
    if isinstance(raw, (list, tuple, set)):
        out: list[str] = []
        for item in raw:
            s = str(item).strip()
            if s:
                out.append(s)
        return out
    s = str(raw).strip()
    return [s] if s else []


def _interleave_candidates(
    query_buckets: list[tuple[str, list[dict[str, Any]]]]
) -> list[tuple[str, dict[str, Any]]]:
    """Round-robin interleave iTunes results across queries while deduplicating shows."""
    merged: list[tuple[str, dict[str, Any]]] = []
    seen_ids: set[int] = set()
    seen_feeds: set[str] = set()
    max_len = max((len(items) for _, items in query_buckets), default=0)

    for idx in range(max_len):
        for query, items in query_buckets:
            if idx >= len(items):
                continue
            item = items[idx]
            cid = item.get("collectionId")
            feed_url = (item.get("feedUrl") or "").strip().lower()
            if isinstance(cid, int) and cid in seen_ids:
                continue
            if feed_url and feed_url in seen_feeds:
                continue
            if isinstance(cid, int):
                seen_ids.add(cid)
            if feed_url:
                seen_feeds.add(feed_url)
            merged.append((query, item))
    return merged


def _run_search_or_leads(
    *,
    mode: str,
    queries: list[str],
    country: str,
    enrich_from_rss: bool,
    only_with_email: bool,
    only_active: bool,
    active_within_days: int,
    min_episodes: int,
    max_items: int,
    concurrency: int,
    json_fetcher: JsonFetcher | None,
    feed_fetcher: FeedFetcher | None,
    resolver: ResolverFn,
    deadline: float,
    now_dt: datetime,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not queries:
        raise ValueError(f"Mode '{mode}' requires at least one keyword in 'queries'.")

    must_enrich = True if mode == "podcast_leads" else bool(enrich_from_rss)
    has_filters = only_with_email or only_active or min_episodes > 0
    per_query_limit = min(
        200,
        max(
            (max_items * 4 if has_filters else max_items * 2) // max(1, len(queries)) + 10,
            25,
        ),
    )

    buckets: list[tuple[str, list[dict[str, Any]]]] = []
    search_errors: list[str] = []

    with ThreadPoolExecutor(max_workers=min(concurrency, max(1, len(queries)))) as pool:
        future_map = {
            pool.submit(
                itunes_search_podcasts,
                q,
                country=country,
                limit=per_query_limit,
                json_fetcher=json_fetcher,
                resolver=resolver,
                timeout_s=_remaining_timeout(deadline, cap_s=10.0),
            ): q
            for q in queries
        }
        results_by_query: dict[str, list[dict[str, Any]]] = {q: [] for q in queries}
        for fut, q in future_map.items():
            try:
                rem = _remaining_timeout(deadline, cap_s=max(1.0, deadline - time.monotonic()))
                results_by_query[q] = fut.result(timeout=rem)
            except (TimeoutError, FuturesTimeoutError) as exc:
                raise TimeoutError(f"Apple Podcasts search timed out for query={q!r}") from exc
            except Exception as exc:  # noqa: BLE001
                search_errors.append(f"{q}: {exc}")
        for q in queries:
            buckets.append((q, results_by_query[q]))

    if len(search_errors) == len(queries) and not any(items for _, items in buckets):
        raise RuntimeError(f"All Apple Podcasts searches failed: {'; '.join(search_errors)}")

    candidates = _interleave_candidates(buckets)
    records: list[dict[str, Any]] = []
    rss_attempted = 0
    rss_succeeded = 0
    rss_failed = 0

    if not must_enrich:
        for q, item in candidates:
            rec = _build_podcast_record(
                mode=mode,
                query=q,
                country=country,
                itunes_item=item,
                feed=None,
                rss_error=None,
                active_within_days=active_within_days,
                now_dt=now_dt,
            )
            if only_with_email and not rec.get("ownerEmail"):
                continue
            if only_active and rec.get("isActive") is not True:
                continue
            if min_episodes > 0 and (rec.get("episodeCount") or 0) < min_episodes:
                continue
            records.append(rec)
            if len(records) >= max_items:
                break
    else:
        def _enrich_one(q: str, item: dict[str, Any]) -> tuple[dict[str, Any], bool, bool]:
            feed_url = (item.get("feedUrl") or "").strip()
            if not feed_url:
                rec = _build_podcast_record(
                    mode=mode,
                    query=q,
                    country=country,
                    itunes_item=item,
                    feed=None,
                    rss_error="No feedUrl returned by Apple iTunes API",
                    active_within_days=active_within_days,
                    now_dt=now_dt,
                )
                return rec, False, False

            try:
                per_feed_timeout = _remaining_timeout(deadline, cap_s=8.0)
                parsed_feed, _final_url = fetch_and_parse_feed(
                    feed_url,
                    collect_episodes=False,
                    include_show_notes=False,
                    resolver=resolver,
                    feed_fetcher=feed_fetcher,
                    timeout_s=per_feed_timeout,
                )
                rec = _build_podcast_record(
                    mode=mode,
                    query=q,
                    country=country,
                    itunes_item=item,
                    feed=parsed_feed,
                    rss_error=None,
                    active_within_days=active_within_days,
                    now_dt=now_dt,
                )
                return rec, True, True
            except Exception as exc:  # noqa: BLE001
                rec = _build_podcast_record(
                    mode=mode,
                    query=q,
                    country=country,
                    itunes_item=item,
                    feed=None,
                    rss_error=str(exc)[:240],
                    active_within_days=active_within_days,
                    now_dt=now_dt,
                )
                return rec, True, False

        start = 0
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            while start < len(candidates) and len(records) < max_items:
                if time.monotonic() >= deadline - 0.15:
                    if not records:
                        raise TimeoutError("RSS enrichment exceeded timeout budget.")
                    break
                remaining = max_items - len(records)
                batch_size = remaining if not has_filters else max(concurrency * 2, min(remaining * 2, 16))
                batch = candidates[start : start + batch_size]
                start += len(batch)

                futures = [pool.submit(_enrich_one, q, item) for q, item in batch]
                for fut in futures:
                    rem = max(0.2, deadline - time.monotonic())
                    try:
                        rec, attempted, ok = fut.result(timeout=rem)
                    except (TimeoutError, FuturesTimeoutError):
                        continue
                    if attempted:
                        rss_attempted += 1
                        if ok:
                            rss_succeeded += 1
                        else:
                            rss_failed += 1
                    if only_with_email and not rec.get("ownerEmail"):
                        continue
                    if only_active and rec.get("isActive") is not True:
                        continue
                    if min_episodes > 0 and (rec.get("episodeCount") or 0) < min_episodes:
                        continue
                    records.append(rec)
                    if len(records) >= max_items:
                        break

    meta = {
        "queries": queries,
        "country": country,
        "candidatesDiscovered": len(candidates),
        "rssAttempted": rss_attempted,
        "rssSucceeded": rss_succeeded,
        "rssFailed": rss_failed,
        "emailsFound": sum(1 for r in records if r.get("ownerEmail")),
        "searchErrors": search_errors,
    }
    return records, meta


def _run_episodes(
    *,
    feed_urls: list[str],
    apple_podcast_ids: list[str],
    country: str,
    max_episodes_per_podcast: int,
    episode_query: str,
    include_show_notes: bool,
    max_items: int,
    concurrency: int,
    json_fetcher: JsonFetcher | None,
    feed_fetcher: FeedFetcher | None,
    resolver: ResolverFn,
    deadline: float,
    now_dt: datetime,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    direct_feeds: list[str] = []
    parsed_apple_ids: list[int] = []
    invalid_inputs: list[str] = []

    for raw_id in apple_podcast_ids:
        pid = parse_apple_podcast_id(raw_id)
        if pid is not None:
            parsed_apple_ids.append(pid)
        else:
            invalid_inputs.append(raw_id)

    for raw_url in feed_urls:
        pid = parse_apple_podcast_id(raw_url)
        if pid is not None:
            parsed_apple_ids.append(pid)
        else:
            # Strict up-front SSRF + DNS check on direct caller-supplied feed URLs
            verified_url = verify_url_and_dns(raw_url, resolver=resolver)
            direct_feeds.append(verified_url)

    if not direct_feeds and not parsed_apple_ids:
        raise ValueError(
            "Mode 'episodes' requires at least one public HTTP(S) RSS feed URL in `feed_urls` "
            "or at least one valid Apple Podcast ID/URL in `apple_podcast_ids`."
        )

    @dataclass
    class _FeedTarget:
        feed_url: str
        is_direct: bool
        itunes_item: dict[str, Any] | None = None

    targets: list[_FeedTarget] = []
    seen_feeds: set[str] = set()
    lookup_missing: list[int] = []

    if parsed_apple_ids:
        looked_up = itunes_lookup_podcasts(
            parsed_apple_ids,
            country=country,
            json_fetcher=json_fetcher,
            resolver=resolver,
            timeout_s=_remaining_timeout(deadline, cap_s=10.0),
        )
        for pid in parsed_apple_ids:
            item = looked_up.get(pid)
            fu = (item.get("feedUrl") or "").strip() if item else ""
            if not fu:
                lookup_missing.append(pid)
                continue
            key = fu.lower()
            if key not in seen_feeds:
                seen_feeds.add(key)
                targets.append(_FeedTarget(feed_url=fu, is_direct=False, itunes_item=item))

    for fu in direct_feeds:
        key = fu.strip().lower()
        if key and key not in seen_feeds:
            seen_feeds.add(key)
            targets.append(_FeedTarget(feed_url=fu.strip(), is_direct=True, itunes_item=None))

    if not targets:
        raise ValueError(
            "None of the supplied Apple Podcast IDs or feed URLs resolved to a valid RSS feed URL."
        )

    per_feed_cap = min(max_episodes_per_podcast, max_items)
    scraped_at = utc_now_iso(now_dt)
    feed_errors: list[dict[str, str]] = []
    ssrf_direct_error: SSRFBlockedError | None = None

    def _fetch_target(target: _FeedTarget) -> list[dict[str, Any]]:
        nonlocal ssrf_direct_error
        try:
            parsed_feed, final_url = fetch_and_parse_feed(
                target.feed_url,
                collect_episodes=True,
                max_episodes=per_feed_cap,
                include_show_notes=include_show_notes,
                episode_query=episode_query,
                stop_when_full=True,
                resolver=resolver,
                feed_fetcher=feed_fetcher,
                timeout_s=_remaining_timeout(deadline, cap_s=10.0),
            )
        except SSRFBlockedError as exc:
            if target.is_direct:
                ssrf_direct_error = exc
            feed_errors.append({"feedUrl": target.feed_url, "error": str(exc)[:240]})
            return []
        except TimeoutError:
            raise
        except Exception as exc:  # noqa: BLE001
            feed_errors.append({"feedUrl": target.feed_url, "error": str(exc)[:240]})
            return []

        it = target.itunes_item or {}
        primary_genre, _genres = _merge_genres(it if it else None, parsed_feed)
        podcast_name = (parsed_feed.title or it.get("collectionName") or "").strip() or None
        host_author = (parsed_feed.author or it.get("artistName") or "").strip() or None
        fallback_art = parsed_feed.artwork_url or it.get("artworkUrl600") or it.get("artworkUrl100")

        out: list[dict[str, Any]] = []
        for ep in parsed_feed.episodes:
            out.append(
                {
                    "recordType": "episode",
                    "mode": "episodes",
                    "applePodcastId": it.get("collectionId"),
                    "podcastName": podcast_name,
                    "hostAuthor": host_author,
                    "ownerEmail": parsed_feed.owner_email,
                    "websiteUrl": parsed_feed.website_url,
                    "feedUrl": final_url,
                    "appleUrl": it.get("collectionViewUrl"),
                    "primaryGenre": primary_genre,
                    "language": parsed_feed.language,
                    "episodeTitle": ep.get("episodeTitle"),
                    "publishedAt": ep.get("publishedAt"),
                    "duration": ep.get("duration"),
                    "durationSeconds": ep.get("durationSeconds"),
                    "durationMinutes": ep.get("durationMinutes"),
                    "audioUrl": ep.get("audioUrl"),
                    "audioMimeType": ep.get("audioMimeType"),
                    "audioBytes": ep.get("audioBytes"),
                    "episodeUrl": ep.get("episodeUrl"),
                    "transcriptUrl": ep.get("transcriptUrl"),
                    "transcriptType": ep.get("transcriptType"),
                    "season": ep.get("season"),
                    "episodeNumber": ep.get("episodeNumber"),
                    "episodeType": ep.get("episodeType"),
                    "explicit": ep.get("explicit"),
                    "cleanShowNotes": ep.get("cleanShowNotes"),
                    "guid": ep.get("guid"),
                    "imageUrl": ep.get("imageUrl") or fallback_art,
                    "scrapedAt": scraped_at,
                }
            )
        return out

    feed_lists: list[list[dict[str, Any]]] = []
    with ThreadPoolExecutor(max_workers=min(concurrency, len(targets))) as pool:
        futures = [pool.submit(_fetch_target, t) for t in targets]
        for fut in futures:
            try:
                rem = _remaining_timeout(deadline, cap_s=max(1.0, deadline - time.monotonic()))
                feed_lists.append(fut.result(timeout=rem))
            except (TimeoutError, FuturesTimeoutError) as exc:
                raise TimeoutError("Episode feed fetch exceeded timeout budget.") from exc

    if ssrf_direct_error is not None:
        raise ssrf_direct_error

    records: list[dict[str, Any]] = []
    if len(feed_lists) == 1:
        records = feed_lists[0][:max_items]
    else:
        max_len = max((len(lst) for lst in feed_lists), default=0)
        for idx in range(max_len):
            for lst in feed_lists:
                if idx < len(lst):
                    records.append(lst[idx])
                    if len(records) >= max_items:
                        break
            if len(records) >= max_items:
                break

    meta = {
        "targetsRequested": len(targets),
        "feedsSucceeded": len(targets) - len(feed_errors),
        "feedsFailed": len(feed_errors),
        "episodesWithAudio": sum(1 for r in records if r.get("audioUrl")),
        "episodesWithTranscript": sum(1 for r in records if r.get("transcriptUrl")),
        "lookupMissingIds": lookup_missing,
        "invalidInputs": invalid_inputs,
        "feedErrors": feed_errors,
    }
    return records, meta


def scrape_podcasts(
    *,
    mode: str = "search_podcasts",
    queries: Any = None,
    country: str = "US",
    enrich_from_rss: bool = True,
    feed_urls: Any = None,
    apple_podcast_ids: Any = None,
    max_episodes_per_podcast: int = 25,
    episode_query: str = "",
    include_show_notes: bool = True,
    only_with_email: bool = False,
    only_active: bool = False,
    active_within_days: int = 90,
    min_episodes: int = 0,
    max_items: int = 10,
    concurrency: int = 6,
    timeout_s: float = 25.0,
    json_fetcher: JsonFetcher | None = None,
    feed_fetcher: FeedFetcher | None = None,
    resolver: ResolverFn = socket.getaddrinfo,
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    """Unified pure-stdlib synchronous entry point for all 3 podcast extraction modes."""
    t0 = time.monotonic()
    deadline = t0 + max(1.0, float(timeout_s))
    norm_mode = (mode or "search_podcasts").strip().lower()
    if norm_mode not in VALID_MODES:
        raise ValueError(f"Unsupported mode {mode!r}. Valid modes: {', '.join(VALID_MODES)}")

    norm_country = normalize_country(country)
    norm_queries = _normalize_string_list(queries)
    norm_feeds = _normalize_string_list(feed_urls)
    norm_apple_ids = _normalize_string_list(apple_podcast_ids)

    clamped_max_items = max(MIN_MAX_ITEMS, min(int(max_items), MAX_MAX_ITEMS))
    clamped_max_eps = max(
        MIN_MAX_EPISODES_PER_PODCAST,
        min(int(max_episodes_per_podcast), MAX_MAX_EPISODES_PER_PODCAST),
    )
    clamped_concurrency = max(MIN_CONCURRENCY, min(int(concurrency), MAX_CONCURRENCY))
    clamped_active_days = max(MIN_ACTIVE_DAYS, min(int(active_within_days), MAX_ACTIVE_DAYS))
    clamped_min_eps = max(0, int(min_episodes))
    ref_now = (now_dt or utc_now()).astimezone(timezone.utc)

    if norm_mode in {"search_podcasts", "podcast_leads"}:
        records, meta = _run_search_or_leads(
            mode=norm_mode,
            queries=norm_queries,
            country=norm_country,
            enrich_from_rss=enrich_from_rss,
            only_with_email=only_with_email,
            only_active=only_active,
            active_within_days=clamped_active_days,
            min_episodes=clamped_min_eps,
            max_items=clamped_max_items,
            concurrency=clamped_concurrency,
            json_fetcher=json_fetcher,
            feed_fetcher=feed_fetcher,
            resolver=resolver,
            deadline=deadline,
            now_dt=ref_now,
        )
    else:
        records, meta = _run_episodes(
            feed_urls=norm_feeds,
            apple_podcast_ids=norm_apple_ids,
            country=norm_country,
            max_episodes_per_podcast=clamped_max_eps,
            episode_query=episode_query,
            include_show_notes=include_show_notes,
            max_items=clamped_max_items,
            concurrency=clamped_concurrency,
            json_fetcher=json_fetcher,
            feed_fetcher=feed_fetcher,
            resolver=resolver,
            deadline=deadline,
            now_dt=ref_now,
        )

    return {
        "mode": norm_mode,
        "count": len(records),
        "records": records,
        "meta": meta,
        "elapsed_sec": round(time.monotonic() - t0, 3),
        "bulk_actor_url": APIFY_ACTOR_URL,
    }
