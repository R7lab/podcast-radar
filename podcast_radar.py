#!/usr/bin/env python3
"""Podcast-Radar — Zero-Key Apple Podcasts, RSS/Atom Episodes & Host Outreach CLI & MCP 2025-03-26 Server.

Pure Python 3.12 stdlib (zero pip dependencies!).

Provides:
  1. Pure-HTTP CLI across 3 modes (`search`, `episodes`, `leads`):
       podcast-radar --mode search --query "AI startups" --limit 10
       podcast-radar --mode episodes --apple-id 1502871393 --limit 5 --json
       podcast-radar --mode leads --query "B2B SaaS" --only-active --limit 10 --json
  2. Local MCP 2025-03-26 NDJSON stdio server (`podcast-radar --stdio` / `podcast-radar-mcp`)
     exposing the exact same 3 Glama Grade-A tools live at `https://r7ai.xyz/podcast/api/mcp`
     with identical `annotations`, `inputSchema`, `outputSchema`, and dual `content` +
     `structuredContent`:
       - `search_podcasts_directory`
       - `extract_podcast_episodes`
       - `find_podcast_outreach_leads`
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import re
import socket
import sys
import time
from typing import Any

import podcast_engine as engine

MCP_PROTOCOL_VERSION = "2025-03-26"
MCP_SERVER_NAME = "podcast-radar"
MCP_SERVER_VERSION = "1.0.0"
MCP_MAX_BATCH_SIZE = 20

PUBLIC_BASE_URL = engine.PUBLIC_BASE_URL
REMOTE_MCP_URL = engine.REMOTE_MCP_URL
X402_REST_URL = engine.X402_REST_URL
APIFY_ACTOR_URL = engine.APIFY_ACTOR_URL
GITHUB_REPO_URL = engine.GITHUB_REPO_URL
X402SCAN_SERVER_URL = "https://www.x402scan.com/server/b9a9f5ab-7e7d-495c-84e3-fb55700a2902"

CAP_PODCAST_MAX_ITEMS = 15
DEFAULT_TOOL_TIMEOUT_S = 25.0

_COUNTRY_RE = re.compile(r"^[A-Za-z]{2}$")

_META_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "server": {"type": "string"},
        "tool": {"type": "string"},
        "elapsed_ms": {"type": "integer"},
        "web_ui": {"type": "string"},
        "remaining_free_calls_this_hour": {"type": "integer"},
        "bulk_unlimited_apify": {"type": "string"},
        "bulk_actor_apify": {"type": "string"},
        "x402_rest_api": {"type": "string"},
        "open_source_mcp": {"type": "string"},
        "transport": {"type": "string"},
    },
    "required": ["server", "tool", "elapsed_ms"],
}


def _envelope_output_schema(data_schema: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "tool": {"type": "string"},
            "data": data_schema,
            "_meta": _META_OUTPUT_SCHEMA,
        },
        "required": ["tool", "data", "_meta"],
    }


MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "search_podcasts_directory",
        "description": (
            "Search the official Apple Podcasts directory (iTunes Search API) by topic or brand keywords and "
            "optionally stream-parse each show's live RSS 2.0 / Atom 1.0 feed (with strict SSRF & XXE guards) "
            "to return podcast name, host/author, ownerEmail, websiteUrl, feedUrl, Apple URL, genres, "
            "episodeCount, lastEpisodeDate, daysSinceLastEpisode, isActive, hasTranscripts, avgDurationMin, "
            "and latestAudioUrl. Use this tool for general podcast catalog discovery and market research "
            "(use extract_podcast_episodes once you have specific RSS feed_urls or apple_podcast_ids and want "
            "individual episode MP3/M4A audio links, Podcasting 2.0 VTT/SRT transcripts, and clean show notes, "
            "or find_podcast_outreach_leads when you specifically need host/owner outreach emails and active "
            "guest-booking leads). Parameters: required `queries` (array of 1-5 keywords), optional `country` "
            "(2-letter ISO code, default 'US'), `enrich_from_rss` (boolean, default true; set false for fast "
            "~0.4s iTunes-only metadata without live RSS parsing), `only_active` (boolean, default false; "
            "restricts to shows publishing within 90 days), and `limit` (integer 1-15, default 10). Returns "
            "JSON `{tool, data: {mode, count, records[], meta, elapsed_sec, bulk_actor_url}, _meta}`; missing "
            "`queries`, invalid `country`, or unexpected keys return `isError: true` (`invalid_arguments`), "
            "upstream failures return `isError: true` (`tool_execution_error`), timeouts return `isError: true` "
            "(`tool_timeout`), and zero matches return `count: 0`, `records: []`. Read-only public query with "
            "zero state mutation, no API key required, 15 free calls/hour per IP on hosted remote (unlimited "
            "local stdio), ~0.4-4s typical latency, 25s max timeout. For zero-rate-limit paid runs up to 40 "
            f"podcasts/call ($0.01 Base/Polygon USDC via x402 v2), call POST {X402_REST_URL}; for bulk "
            f"500-podcast directory scrapes, use {APIFY_ACTOR_URL}."
        ),
        "annotations": {
            "title": "Search Apple Podcasts Directory & Live RSS Metadata",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "queries": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1, "maxLength": 120},
                    "minItems": 1,
                    "maxItems": 5,
                    "description": "1 to 5 search keywords to query Apple Podcasts (e.g. ['AI startups', 'B2B SaaS']).",
                },
                "country": {
                    "type": "string",
                    "description": "2-letter ISO Apple Podcasts storefront country code (e.g. 'US', 'GB', 'KR', 'CA').",
                    "default": "US",
                    "pattern": "^[A-Za-z]{2}$",
                },
                "enrich_from_rss": {
                    "type": "boolean",
                    "description": "Fetch and stream-parse each show's live RSS/Atom feed for ownerEmail, websiteUrl, transcripts, and activity (default true).",
                    "default": True,
                },
                "only_active": {
                    "type": "boolean",
                    "description": "When true, return only actively publishing shows (episode within last 90 days; default false).",
                    "default": False,
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": CAP_PODCAST_MAX_ITEMS,
                    "description": f"Maximum podcasts to return (integer 1..{CAP_PODCAST_MAX_ITEMS}, default 10).",
                    "default": 10,
                },
            },
            "required": ["queries"],
            "additionalProperties": False,
        },
        "outputSchema": _envelope_output_schema(
            {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "const": "search_podcasts"},
                    "count": {"type": "integer"},
                    "records": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "recordType": {"type": "string"},
                                "applePodcastId": {"type": ["integer", "null"]},
                                "podcastName": {"type": ["string", "null"]},
                                "hostAuthor": {"type": ["string", "null"]},
                                "ownerName": {"type": ["string", "null"]},
                                "ownerEmail": {"type": ["string", "null"]},
                                "websiteUrl": {"type": ["string", "null"]},
                                "feedUrl": {"type": ["string", "null"]},
                                "appleUrl": {"type": ["string", "null"]},
                                "primaryGenre": {"type": ["string", "null"]},
                                "episodeCount": {"type": ["integer", "null"]},
                                "lastEpisodeDate": {"type": ["string", "null"]},
                                "isActive": {"type": ["boolean", "null"]},
                                "hasTranscripts": {"type": ["boolean", "null"]},
                                "avgDurationMin": {"type": ["number", "null"]},
                                "latestAudioUrl": {"type": ["string", "null"]},
                            },
                        },
                    },
                    "meta": {"type": "object"},
                    "elapsed_sec": {"type": "number"},
                    "bulk_actor_url": {"type": "string"},
                },
                "required": [
                    "mode",
                    "count",
                    "records",
                    "meta",
                    "elapsed_sec",
                    "bulk_actor_url",
                ],
            }
        ),
    },
    {
        "name": "extract_podcast_episodes",
        "description": (
            "Stream-parse live RSS 2.0 / Atom 1.0 podcast feeds from direct public `feed_urls` and/or "
            "`apple_podcast_ids` (resolved via official Apple iTunes Lookup API) with strict SSRF & XXE "
            "protection to extract structured episodes: `episodeTitle`, `publishedAt`, `duration`, "
            "`durationSeconds`, direct MP3/M4A `audioUrl`, `audioMimeType`, Podcasting 2.0 `transcriptUrl` "
            "(VTT/SRT/plain text), `cleanShowNotes`, `ownerEmail`, `season`, and `episodeNumber`. Use this "
            "tool when you already have RSS feed URLs or Apple Podcast IDs and want individual episode audio, "
            "transcripts, or show notes (use search_podcasts_directory to discover podcasts by topic first, "
            "or find_podcast_outreach_leads to harvest host/owner outreach emails across a niche). Parameters: "
            "provide at least one of `feed_urls` (1-5 public HTTP(S) RSS/Atom URLs; private, loopback, and "
            "non-public hosts are rejected by the SSRF guard) or `apple_podcast_ids` (1-5 numeric Apple "
            "Podcast IDs or podcasts.apple.com URLs), plus optional `country` (default 'US'), "
            "`include_show_notes` (boolean, default true; strips HTML to clean plain text), `episode_query` "
            "(optional case-insensitive keyword filter on title/show notes, max 120 chars), and `limit` "
            "(integer 1-15, default 10). Returns JSON `{tool, data: {mode, count, records[], meta, "
            "elapsed_sec, bulk_actor_url}, _meta}`; missing both `feed_urls` and `apple_podcast_ids`, "
            "SSRF-blocked URLs, invalid `country`, or unknown keys return `isError: true` (`invalid_arguments`), "
            "upstream fetch/parse failures return `isError: true` (`tool_execution_error`), timeouts return "
            "`isError: true` (`tool_timeout`), and non-matching filters return `count: 0`, `records: []`. "
            "Read-only public query with zero state mutation, no API key required, 15 free calls/hour per IP "
            "on hosted remote (unlimited local stdio), ~0.5-4s typical latency, 25s max timeout. For "
            f"zero-rate-limit paid runs up to 40 episodes/call ($0.01 Base/Polygon USDC via x402 v2), call "
            f"POST {X402_REST_URL}; for bulk 500-episode extractions, use {APIFY_ACTOR_URL}."
        ),
        "annotations": {
            "title": "Extract Podcast Episodes, Audio URLs, VTT Transcripts & Show Notes",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "feed_urls": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 4, "maxLength": 2048},
                    "maxItems": 5,
                    "description": "Public HTTP(S) RSS/Atom feed URLs (or Apple Podcasts URLs). Private/loopback IPs are rejected.",
                },
                "apple_podcast_ids": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 4, "maxLength": 200},
                    "maxItems": 5,
                    "description": "Apple Podcasts numeric IDs (e.g. '1502871393') or podcasts.apple.com URLs.",
                },
                "country": {
                    "type": "string",
                    "description": "2-letter ISO country code for Apple Lookup resolution (default 'US').",
                    "default": "US",
                    "pattern": "^[A-Za-z]{2}$",
                },
                "include_show_notes": {
                    "type": "boolean",
                    "description": "Extract clean plain-text show notes (cleanShowNotes) per episode (default true).",
                    "default": True,
                },
                "episode_query": {
                    "type": "string",
                    "description": "Optional case-insensitive keyword filter matched against episode title and show notes.",
                    "default": "",
                    "maxLength": 120,
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": CAP_PODCAST_MAX_ITEMS,
                    "description": f"Maximum episodes to return (integer 1..{CAP_PODCAST_MAX_ITEMS}, default 10).",
                    "default": 10,
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": _envelope_output_schema(
            {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "const": "episodes"},
                    "count": {"type": "integer"},
                    "records": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "recordType": {"type": "string"},
                                "podcastName": {"type": ["string", "null"]},
                                "hostAuthor": {"type": ["string", "null"]},
                                "ownerEmail": {"type": ["string", "null"]},
                                "feedUrl": {"type": ["string", "null"]},
                                "episodeTitle": {"type": ["string", "null"]},
                                "publishedAt": {"type": ["string", "null"]},
                                "duration": {"type": ["string", "null"]},
                                "durationSeconds": {"type": ["integer", "null"]},
                                "audioUrl": {"type": ["string", "null"]},
                                "audioMimeType": {"type": ["string", "null"]},
                                "transcriptUrl": {"type": ["string", "null"]},
                                "transcriptType": {"type": ["string", "null"]},
                                "cleanShowNotes": {"type": ["string", "null"]},
                            },
                        },
                    },
                    "meta": {"type": "object"},
                    "elapsed_sec": {"type": "number"},
                    "bulk_actor_url": {"type": "string"},
                },
                "required": [
                    "mode",
                    "count",
                    "records",
                    "meta",
                    "elapsed_sec",
                    "bulk_actor_url",
                ],
            }
        ),
    },
    {
        "name": "find_podcast_outreach_leads",
        "description": (
            "Discover podcasts by niche keywords and automatically stream-parse live RSS/Atom feeds to "
            "extract verified host/owner contact leads (`ownerEmail` from <itunes:owner><itunes:email>, "
            "Google Play, Atom author, or managingEditor with dummy addresses filtered out), `ownerName`, "
            "`websiteUrl`, `episodeCount`, `lastEpisodeDate`, `daysSinceLastEpisode`, `isActive`, "
            "`hasTranscripts`, and `avgDurationMin` for guest booking, PR, and sponsorship outreach. Use "
            "this tool specifically for building podcast contact & outreach lead lists (use "
            "search_podcasts_directory for fast catalog browsing without requiring RSS email enrichment, "
            "or extract_podcast_episodes to pull MP3 audio links, VTT transcripts, and show notes from a "
            "known show). Parameters: required `queries` (array of 1-5 niche keywords, e.g. ['AI startups']), "
            "optional `country` (2-letter ISO code, default 'US'), `only_with_email` (boolean, default true; "
            "returns only shows with a valid extracted ownerEmail), `only_active` (boolean, default false; "
            "when true, returns only shows active within 90 days), and `limit` (integer 1-15, default 10). "
            "Returns JSON `{tool, data: {mode, count, records[], meta: {candidatesDiscovered, rssAttempted, "
            "rssSucceeded, emailsFound}, elapsed_sec, bulk_actor_url}, _meta}`; missing `queries`, invalid "
            "`country`, or unexpected keys return `isError: true` (`invalid_arguments`), upstream errors "
            "return `isError: true` (`tool_execution_error`), timeouts return `isError: true` (`tool_timeout`), "
            "and overly narrow filters return `count: 0`, `records: []`. Read-only public query with zero "
            "state mutation, no API key required, 15 free calls/hour per IP on hosted remote (unlimited local "
            "stdio), ~2-8s typical latency (fetches live RSS feeds concurrently), 25s max timeout. For "
            f"zero-rate-limit paid runs up to 40 leads/call ($0.01 Base/Polygon USDC via x402 v2), call POST "
            f"{X402_REST_URL}; for bulk 500-lead outreach lists, use {APIFY_ACTOR_URL}."
        ),
        "annotations": {
            "title": "Find Podcast Host/Owner Outreach Emails & Active Show Leads",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "queries": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1, "maxLength": 120},
                    "minItems": 1,
                    "maxItems": 5,
                    "description": "1 to 5 niche keywords for podcast lead discovery (e.g. ['AI startups', 'cybersecurity']).",
                },
                "country": {
                    "type": "string",
                    "description": "2-letter ISO Apple Podcasts storefront country code (default 'US').",
                    "default": "US",
                    "pattern": "^[A-Za-z]{2}$",
                },
                "only_with_email": {
                    "type": "boolean",
                    "description": "When true (default), return only podcasts with a valid non-dummy ownerEmail extracted from RSS.",
                    "default": True,
                },
                "only_active": {
                    "type": "boolean",
                    "description": "When true, return only shows with an episode published within the last 90 days (default false).",
                    "default": False,
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": CAP_PODCAST_MAX_ITEMS,
                    "description": f"Maximum podcast outreach leads to return (integer 1..{CAP_PODCAST_MAX_ITEMS}, default 10).",
                    "default": 10,
                },
            },
            "required": ["queries"],
            "additionalProperties": False,
        },
        "outputSchema": _envelope_output_schema(
            {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "const": "podcast_leads"},
                    "count": {"type": "integer"},
                    "records": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "recordType": {"type": "string"},
                                "applePodcastId": {"type": ["integer", "null"]},
                                "podcastName": {"type": ["string", "null"]},
                                "hostAuthor": {"type": ["string", "null"]},
                                "ownerName": {"type": ["string", "null"]},
                                "ownerEmail": {"type": ["string", "null"]},
                                "websiteUrl": {"type": ["string", "null"]},
                                "feedUrl": {"type": ["string", "null"]},
                                "appleUrl": {"type": ["string", "null"]},
                                "primaryGenre": {"type": ["string", "null"]},
                                "episodeCount": {"type": ["integer", "null"]},
                                "lastEpisodeDate": {"type": ["string", "null"]},
                                "daysSinceLastEpisode": {"type": ["integer", "null"]},
                                "isActive": {"type": ["boolean", "null"]},
                                "hasTranscripts": {"type": ["boolean", "null"]},
                                "avgDurationMin": {"type": ["number", "null"]},
                            },
                        },
                    },
                    "meta": {"type": "object"},
                    "elapsed_sec": {"type": "number"},
                    "bulk_actor_url": {"type": "string"},
                },
                "required": [
                    "mode",
                    "count",
                    "records",
                    "meta",
                    "elapsed_sec",
                    "bulk_actor_url",
                ],
            }
        ),
    },
]

MCP_TOOL_NAMES = frozenset(t["name"] for t in MCP_TOOL_DEFINITIONS)


# ---------------------------------------------------------------------------
# Strict MCP argument validation
# ---------------------------------------------------------------------------


def _reject_unknown_keys(
    arguments: dict[str, Any], allowed: frozenset[str], tool_name: str
) -> None:
    extra = sorted(k for k in arguments if k not in allowed)
    if extra:
        raise ValueError(
            f"Unexpected argument(s) for `{tool_name}`: {', '.join(extra)}. "
            f"Allowed keys: {', '.join(sorted(allowed))}."
        )


def _parse_int_strict(
    value: Any, *, default: int, minimum: int, maximum: int, field: str
) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"`{field}` must be an integer between {minimum} and {maximum}.")
    if value < minimum or value > maximum:
        raise ValueError(f"`{field}` must be an integer between {minimum} and {maximum}.")
    return value


def _parse_bool_strict(value: Any, *, default: bool, field: str) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError(f"`{field}` must be a boolean.")
    return value


def _parse_str_strict(
    value: Any, *, default: str = "", min_len: int = 0, max_len: int = 200, field: str
) -> str:
    if value is None:
        text = default
    elif not isinstance(value, str):
        raise ValueError(f"`{field}` must be a string.")
    else:
        text = value.strip()
    if len(text) < min_len or len(text) > max_len:
        if min_len > 0:
            raise ValueError(f"`{field}` must be a string of {min_len}-{max_len} characters.")
        raise ValueError(f"`{field}` must be at most {max_len} characters.")
    return text


def _parse_country_strict(value: Any) -> str:
    code = _parse_str_strict(value if value is not None else "US", default="US", min_len=2, max_len=2, field="country")
    if not _COUNTRY_RE.match(code):
        raise ValueError("`country` must be a 2-letter ISO country code (e.g. 'US', 'GB', 'KR').")
    return code.upper()


def _parse_str_list_strict(
    value: Any,
    *,
    field: str,
    min_items: int = 0,
    max_items: int = 5,
    min_len: int = 1,
    max_len: int = 120,
) -> list[str]:
    if value is None:
        if min_items > 0:
            raise ValueError(f"`{field}` must be an array of {min_items}-{max_items} strings.")
        return []
    if not isinstance(value, list):
        raise ValueError(f"`{field}` must be an array of strings.")
    if len(value) < min_items or len(value) > max_items:
        raise ValueError(f"`{field}` must contain between {min_items} and {max_items} items.")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"Every entry in `{field}` must be a string.")
        s = item.strip()
        if len(s) < min_len or len(s) > max_len:
            raise ValueError(
                f"Every entry in `{field}` must be {min_len}-{max_len} characters."
            )
        out.append(s)
    return out


def _mcp_jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _mcp_jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


# ---------------------------------------------------------------------------
# Runtime driving both the CLI and MCP 2025-03-26 stdio server
# ---------------------------------------------------------------------------


class PodcastRadarRuntime:
    """Core runtime driving both the CLI and the MCP 2025-03-26 stdio server."""

    def __init__(
        self,
        *,
        json_fetcher: engine.JsonFetcher | None = None,
        feed_fetcher: engine.FeedFetcher | None = None,
        resolver: engine.ResolverFn = socket.getaddrinfo,
        timeout_s: float = DEFAULT_TOOL_TIMEOUT_S,
        transport: str = "stdio",
        now_dt: datetime | None = None,
    ) -> None:
        self.json_fetcher = json_fetcher
        self.feed_fetcher = feed_fetcher
        self.resolver = resolver
        self.timeout_s = max(1.0, float(timeout_s))
        self.transport = transport
        self.now_dt = now_dt

    def search_podcasts_directory(
        self,
        *,
        queries: Any,
        country: Any = None,
        enrich_from_rss: Any = None,
        only_active: Any = None,
        limit: Any = None,
        max_limit_cap: int = CAP_PODCAST_MAX_ITEMS,
    ) -> dict[str, Any]:
        q_list = _parse_str_list_strict(
            queries, field="queries", min_items=1, max_items=5, min_len=1, max_len=120
        )
        cc = _parse_country_strict(country)
        enrich = _parse_bool_strict(enrich_from_rss, default=True, field="enrich_from_rss")
        active = _parse_bool_strict(only_active, default=False, field="only_active")
        lim = _parse_int_strict(limit, default=10, minimum=1, maximum=max_limit_cap, field="limit")

        return engine.scrape_podcasts(
            mode="search_podcasts",
            queries=q_list,
            country=cc,
            enrich_from_rss=enrich,
            only_active=active,
            max_items=lim,
            timeout_s=self.timeout_s,
            json_fetcher=self.json_fetcher,
            feed_fetcher=self.feed_fetcher,
            resolver=self.resolver,
            now_dt=self.now_dt,
        )

    def extract_podcast_episodes(
        self,
        *,
        feed_urls: Any = None,
        apple_podcast_ids: Any = None,
        country: Any = None,
        include_show_notes: Any = None,
        episode_query: Any = None,
        limit: Any = None,
        max_limit_cap: int = CAP_PODCAST_MAX_ITEMS,
    ) -> dict[str, Any]:
        feeds = _parse_str_list_strict(
            feed_urls, field="feed_urls", min_items=0, max_items=5, min_len=4, max_len=2048
        )
        apple_ids = _parse_str_list_strict(
            apple_podcast_ids,
            field="apple_podcast_ids",
            min_items=0,
            max_items=5,
            min_len=4,
            max_len=200,
        )
        if not feeds and not apple_ids:
            raise ValueError(
                "`feed_urls` or `apple_podcast_ids` is required for `extract_podcast_episodes`."
            )
        cc = _parse_country_strict(country)
        notes = _parse_bool_strict(include_show_notes, default=True, field="include_show_notes")
        ep_q = _parse_str_strict(
            episode_query if episode_query is not None else "",
            default="",
            min_len=0,
            max_len=120,
            field="episode_query",
        )
        lim = _parse_int_strict(limit, default=10, minimum=1, maximum=max_limit_cap, field="limit")

        return engine.scrape_podcasts(
            mode="episodes",
            feed_urls=feeds,
            apple_podcast_ids=apple_ids,
            country=cc,
            max_episodes_per_podcast=lim,
            include_show_notes=notes,
            episode_query=ep_q,
            max_items=lim,
            timeout_s=self.timeout_s,
            json_fetcher=self.json_fetcher,
            feed_fetcher=self.feed_fetcher,
            resolver=self.resolver,
            now_dt=self.now_dt,
        )

    def find_podcast_outreach_leads(
        self,
        *,
        queries: Any,
        country: Any = None,
        only_with_email: Any = None,
        only_active: Any = None,
        limit: Any = None,
        max_limit_cap: int = CAP_PODCAST_MAX_ITEMS,
    ) -> dict[str, Any]:
        q_list = _parse_str_list_strict(
            queries, field="queries", min_items=1, max_items=5, min_len=1, max_len=120
        )
        cc = _parse_country_strict(country)
        email_only = _parse_bool_strict(only_with_email, default=True, field="only_with_email")
        active = _parse_bool_strict(only_active, default=False, field="only_active")
        lim = _parse_int_strict(limit, default=10, minimum=1, maximum=max_limit_cap, field="limit")

        return engine.scrape_podcasts(
            mode="podcast_leads",
            queries=q_list,
            country=cc,
            enrich_from_rss=True,
            only_with_email=email_only,
            only_active=active,
            max_items=lim,
            timeout_s=self.timeout_s,
            json_fetcher=self.json_fetcher,
            feed_fetcher=self.feed_fetcher,
            resolver=self.resolver,
            now_dt=self.now_dt,
        )

    def exec_mcp_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "search_podcasts_directory":
            _reject_unknown_keys(
                arguments,
                frozenset({"queries", "country", "enrich_from_rss", "only_active", "limit"}),
                tool_name,
            )
            if "queries" not in arguments:
                raise ValueError(
                    "`queries` is required for `search_podcasts_directory` (e.g. ['AI startups'])."
                )
            return self.search_podcasts_directory(
                queries=arguments.get("queries"),
                country=arguments.get("country"),
                enrich_from_rss=arguments.get("enrich_from_rss"),
                only_active=arguments.get("only_active"),
                limit=arguments.get("limit"),
                max_limit_cap=CAP_PODCAST_MAX_ITEMS,
            )

        if tool_name == "extract_podcast_episodes":
            _reject_unknown_keys(
                arguments,
                frozenset(
                    {
                        "feed_urls",
                        "apple_podcast_ids",
                        "country",
                        "include_show_notes",
                        "episode_query",
                        "limit",
                    }
                ),
                tool_name,
            )
            return self.extract_podcast_episodes(
                feed_urls=arguments.get("feed_urls"),
                apple_podcast_ids=arguments.get("apple_podcast_ids"),
                country=arguments.get("country"),
                include_show_notes=arguments.get("include_show_notes"),
                episode_query=arguments.get("episode_query"),
                limit=arguments.get("limit"),
                max_limit_cap=CAP_PODCAST_MAX_ITEMS,
            )

        if tool_name == "find_podcast_outreach_leads":
            _reject_unknown_keys(
                arguments,
                frozenset({"queries", "country", "only_with_email", "only_active", "limit"}),
                tool_name,
            )
            if "queries" not in arguments:
                raise ValueError(
                    "`queries` is required for `find_podcast_outreach_leads` (e.g. ['AI startups'])."
                )
            return self.find_podcast_outreach_leads(
                queries=arguments.get("queries"),
                country=arguments.get("country"),
                only_with_email=arguments.get("only_with_email"),
                only_active=arguments.get("only_active"),
                limit=arguments.get("limit"),
                max_limit_cap=CAP_PODCAST_MAX_ITEMS,
            )

        raise KeyError(f"Unknown tool: {tool_name}")

    def handle_mcp_rpc_message(self, msg: Any) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 MCP 2025-03-26 message. Returns None for notifications."""
        if not isinstance(msg, dict):
            return _mcp_jsonrpc_error(None, -32600, "Invalid Request: expected JSON object.")

        req_id = msg.get("id")
        has_id = "id" in msg and req_id is not None
        if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return _mcp_jsonrpc_error(
                req_id if has_id else None,
                -32600,
                "Invalid Request: missing jsonrpc='2.0' or method.",
            )

        method = msg["method"].strip()
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _mcp_jsonrpc_error(
                req_id if has_id else None,
                -32602,
                "Invalid params: expected JSON object.",
            )

        if method == "notifications/initialized" or (
            method.startswith("notifications/") and not has_id
        ):
            return None

        if method == "initialize":
            instructions = (
                f"Podcast-Radar Local Stdio MCP Server v{MCP_SERVER_VERSION} by R7Lab: 3 pure-Python "
                "stdlib read-only podcast intelligence tools (search_podcasts_directory, "
                "extract_podcast_episodes, find_podcast_outreach_leads) covering Apple Podcasts "
                "directory search, SSRF/XXE-hardened RSS/Atom episode MP3/M4A & VTT transcript "
                f"parsing, and verified host outreach emails. Zero API key required. Web: "
                f"{PUBLIC_BASE_URL} | Remote MCP: {REMOTE_MCP_URL} | Paid x402 REST ($0.01 USDC): "
                f"POST {X402_REST_URL} | Bulk Apify Actor: {APIFY_ACTOR_URL}"
            )
            return _mcp_jsonrpc_result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": MCP_SERVER_NAME,
                        "version": MCP_SERVER_VERSION,
                    },
                    "instructions": instructions,
                },
            )

        if method == "ping":
            return _mcp_jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _mcp_jsonrpc_result(req_id, {"tools": MCP_TOOL_DEFINITIONS})

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return _mcp_jsonrpc_error(
                    req_id, -32602, "Invalid params: `name` must be a non-empty string."
                )
            tool_name = tool_name.strip()
            if tool_name not in MCP_TOOL_NAMES:
                return _mcp_jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name!r}")
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return _mcp_jsonrpc_error(
                    req_id, -32602, "Invalid params: `arguments` must be a JSON object."
                )

            t0 = time.monotonic()
            try:
                data = self.exec_mcp_tool(tool_name, arguments)
            except ValueError as exc:
                err_payload = {
                    "error": "invalid_arguments",
                    "tool": tool_name,
                    "message": str(exc),
                }
                return _mcp_jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": True,
                    },
                )
            except TimeoutError:
                err_payload = {
                    "error": "tool_timeout",
                    "tool": tool_name,
                    "message": f"Tool `{tool_name}` exceeded timeout ({self.timeout_s:.0f}s).",
                }
                return _mcp_jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": True,
                    },
                )
            except Exception as exc:  # noqa: BLE001
                err_payload = {
                    "error": "tool_execution_error",
                    "tool": tool_name,
                    "message": f"{type(exc).__name__}: {exc}",
                }
                return _mcp_jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": True,
                    },
                )

            elapsed_ms = int(round((time.monotonic() - t0) * 1000))
            meta_footer = {
                "server": f"{MCP_SERVER_NAME}/{MCP_SERVER_VERSION}",
                "tool": tool_name,
                "elapsed_ms": elapsed_ms,
                "web_ui": PUBLIC_BASE_URL,
                "bulk_actor_apify": APIFY_ACTOR_URL,
                "x402_rest_api": X402_REST_URL,
                "open_source_mcp": GITHUB_REPO_URL,
                "transport": self.transport,
            }
            envelope = {
                "tool": tool_name,
                "data": data,
                "_meta": meta_footer,
            }
            return _mcp_jsonrpc_result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(envelope, ensure_ascii=False, indent=2),
                        }
                    ],
                    "structuredContent": envelope,
                    "isError": False,
                    "_meta": meta_footer,
                },
            )

        return _mcp_jsonrpc_error(
            req_id if has_id else None, -32601, f"Method not found: {method}"
        )


def run_stdio_mcp(
    stdin: Any = None,
    stdout: Any = None,
    *,
    json_fetcher: engine.JsonFetcher | None = None,
    feed_fetcher: engine.FeedFetcher | None = None,
    resolver: engine.ResolverFn = socket.getaddrinfo,
    timeout_s: float = DEFAULT_TOOL_TIMEOUT_S,
    now_dt: datetime | None = None,
) -> int:
    """Run Podcast-Radar as an MCP 2025-03-26 NDJSON stdio server."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout

    runtime = PodcastRadarRuntime(
        json_fetcher=json_fetcher,
        feed_fetcher=feed_fetcher,
        resolver=resolver,
        timeout_s=timeout_s,
        transport="stdio",
        now_dt=now_dt,
    )

    def _emit(obj: Any) -> None:
        out_stream.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        out_stream.flush()

    try:
        for raw_line in in_stream:
            if isinstance(raw_line, bytes):
                line = raw_line.decode("utf-8", errors="replace").strip()
            else:
                line = str(raw_line).strip()
            if not line:
                continue

            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                _emit(_mcp_jsonrpc_error(None, -32700, f"Parse error: {exc}"))
                continue

            if isinstance(payload, list):
                if not payload:
                    _emit(_mcp_jsonrpc_error(None, -32600, "Invalid Request: empty batch."))
                    continue
                if len(payload) > MCP_MAX_BATCH_SIZE:
                    _emit(
                        _mcp_jsonrpc_error(
                            None,
                            -32600,
                            f"Invalid Request: batch exceeds {MCP_MAX_BATCH_SIZE} messages.",
                        )
                    )
                    continue
                responses: list[dict[str, Any]] = []
                for item in payload:
                    resp_obj = runtime.handle_mcp_rpc_message(item)
                    if resp_obj is not None:
                        responses.append(resp_obj)
                if responses:
                    _emit(responses)
                continue

            resp_obj = runtime.handle_mcp_rpc_message(payload)
            if resp_obj is not None:
                _emit(resp_obj)
    except (BrokenPipeError, KeyboardInterrupt):
        return 0
    return 0


# ---------------------------------------------------------------------------
# Human-readable CLI Markdown table rendering
# ---------------------------------------------------------------------------


def _md_cell(val: Any, max_len: int = 48) -> str:
    text = "" if val is None else str(val).strip()
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "…"
    return text.replace("|", "\\|").replace("\n", " ") or "—"


def _fmt_date(val: Any) -> str:
    if not val:
        return "—"
    return str(val)[:10]


def render_cli_table(mode: str, data: dict[str, Any]) -> str:
    records = data.get("records") or []
    meta = data.get("meta") or {}

    if mode == "episodes":
        lines = [
            f"Podcast-Radar (episodes) | Feeds: {meta.get('feedsSucceeded', 0)}/{meta.get('targetsRequested', 0)} | "
            f"Returned: {data.get('count', 0)} | Transcripts: {meta.get('episodesWithTranscript', 0)}",
        ]
        if not records:
            lines.append("No podcast episodes matched.")
            return "\n".join(lines)
        lines.append("| Date | Duration | Podcast | Episode Title | Audio / Transcript |")
        lines.append("|---|---|---|---|---|")
        for r in records:
            media = r.get("transcriptUrl") or r.get("audioUrl") or "—"
            lines.append(
                f"| {_fmt_date(r.get('publishedAt'))} | {_md_cell(r.get('duration'), 10)} | "
                f"{_md_cell(r.get('podcastName'), 28)} | {_md_cell(r.get('episodeTitle'), 44)} | "
                f"{_md_cell(media, 46)} |"
            )
        return "\n".join(lines)

    if mode == "leads":
        lines = [
            f"Podcast-Radar (podcast_leads) | Queries: {meta.get('queries', [])} | "
            f"Returned: {data.get('count', 0)} | Emails Found: {meta.get('emailsFound', 0)}",
        ]
        if not records:
            lines.append("No podcast outreach leads matched.")
            return "\n".join(lines)
        lines.append("| Podcast | Host | Owner Email | Active | Episodes | Website |")
        lines.append("|---|---|---|---|---:|---|")
        for r in records:
            act = "yes" if r.get("isActive") is True else ("no" if r.get("isActive") is False else "—")
            eps = r.get("episodeCount") if r.get("episodeCount") is not None else "—"
            lines.append(
                f"| {_md_cell(r.get('podcastName'), 30)} | {_md_cell(r.get('hostAuthor'), 22)} | "
                f"{_md_cell(r.get('ownerEmail'), 32)} | {act} | {eps} | {_md_cell(r.get('websiteUrl'), 36)} |"
            )
        return "\n".join(lines)

    # search
    lines = [
        f"Podcast-Radar (search_podcasts) | Queries: {meta.get('queries', [])} | "
        f"Country: {meta.get('country', 'US')} | Returned: {data.get('count', 0)}",
    ]
    if not records:
        lines.append("No podcasts matched.")
        return "\n".join(lines)
    lines.append("| Podcast | Host | Genre | Episodes | Last Episode | Owner Email |")
    lines.append("|---|---|---|---:|---|---|")
    for r in records:
        eps = r.get("episodeCount") if r.get("episodeCount") is not None else "—"
        lines.append(
            f"| {_md_cell(r.get('podcastName'), 32)} | {_md_cell(r.get('hostAuthor'), 22)} | "
            f"{_md_cell(r.get('primaryGenre'), 20)} | {eps} | {_fmt_date(r.get('lastEpisodeDate'))} | "
            f"{_md_cell(r.get('ownerEmail'), 30)} |"
        )
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="podcast-radar",
        description=(
            "Zero-key Apple Podcasts directory search, SSRF/XXE-hardened RSS/Atom episode "
            "MP3/M4A & VTT transcript extraction, and host outreach emails — pure Python stdlib "
            "CLI & MCP 2025-03-26 Server."
        ),
    )
    parser.add_argument(
        "--stdio",
        action="store_true",
        help="Run as an MCP 2025-03-26 NDJSON stdio server.",
    )
    parser.add_argument(
        "--mode",
        choices=["search", "episodes", "leads"],
        default="search",
        help="CLI mode: search (default), episodes, or leads.",
    )
    parser.add_argument(
        "--query",
        action="append",
        default=[],
        help="Search keyword (repeatable, up to 5) for --mode search or --mode leads.",
    )
    parser.add_argument(
        "--feed-url",
        action="append",
        default=[],
        help="Public HTTP(S) RSS/Atom feed URL (repeatable, up to 5) for --mode episodes.",
    )
    parser.add_argument(
        "--apple-id",
        action="append",
        default=[],
        help="Apple Podcasts numeric ID or podcasts.apple.com URL (repeatable, up to 5) for --mode episodes.",
    )
    parser.add_argument(
        "--country",
        default="US",
        help="2-letter ISO Apple Podcasts storefront country code (default: US).",
    )
    parser.add_argument(
        "--no-rss",
        action="store_true",
        help="Skip live RSS enrichment in --mode search for fast iTunes-only metadata.",
    )
    parser.add_argument(
        "--only-active",
        action="store_true",
        help="Restrict results to shows publishing within the last 90 days.",
    )
    parser.add_argument(
        "--include-no-email",
        action="store_true",
        help="Include shows without an extracted ownerEmail in --mode leads.",
    )
    parser.add_argument(
        "--no-show-notes",
        action="store_true",
        help="Omit cleanShowNotes in --mode episodes.",
    )
    parser.add_argument(
        "--episode-query",
        default="",
        help="Optional case-insensitive filter on episode title and show notes in --mode episodes.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=10,
        help="Maximum records to return (default: 10, CLI max: 100).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TOOL_TIMEOUT_S,
        help="Maximum request timeout in seconds (default: 25).",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit structured JSON output instead of a formatted Markdown table.",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON (implies --json).",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    json_fetcher: engine.JsonFetcher | None = None,
    feed_fetcher: engine.FeedFetcher | None = None,
    resolver: engine.ResolverFn = socket.getaddrinfo,
    stdout: Any = None,
    stderr: Any = None,
    now_dt: datetime | None = None,
) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    args = parser.parse_args(raw_argv)
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr

    if args.stdio:
        return run_stdio_mcp(
            json_fetcher=json_fetcher,
            feed_fetcher=feed_fetcher,
            resolver=resolver,
            timeout_s=args.timeout,
            now_dt=now_dt,
        )

    runtime = PodcastRadarRuntime(
        json_fetcher=json_fetcher,
        feed_fetcher=feed_fetcher,
        resolver=resolver,
        timeout_s=args.timeout,
        transport="cli",
        now_dt=now_dt,
    )

    try:
        if args.mode == "episodes":
            data = runtime.extract_podcast_episodes(
                feed_urls=args.feed_url or None,
                apple_podcast_ids=args.apple_id or None,
                country=args.country,
                include_show_notes=not args.no_show_notes,
                episode_query=args.episode_query,
                limit=args.limit,
                max_limit_cap=100,
            )
        elif args.mode == "leads":
            data = runtime.find_podcast_outreach_leads(
                queries=args.query,
                country=args.country,
                only_with_email=not args.include_no_email,
                only_active=args.only_active,
                limit=args.limit,
                max_limit_cap=100,
            )
        else:
            data = runtime.search_podcasts_directory(
                queries=args.query,
                country=args.country,
                enrich_from_rss=not args.no_rss,
                only_active=args.only_active,
                limit=args.limit,
                max_limit_cap=100,
            )
    except ValueError as exc:
        err.write(f"Error: {exc}\n")
        return 2
    except TimeoutError:
        err.write(f"Error: Request timed out after {args.timeout:.0f}s.\n")
        return 1
    except Exception as exc:  # noqa: BLE001
        err.write(f"Error: {type(exc).__name__}: {exc}\n")
        return 1

    if args.json_output or args.compact:
        indent = None if args.compact else 2
        out.write(json.dumps(data, indent=indent, ensure_ascii=False) + "\n")
    else:
        out.write(render_cli_table(args.mode, data) + "\n")
    return 0


def main_stdio(argv: list[str] | None = None) -> int:
    """Entrypoint for `podcast-radar-mcp` console script."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if "--stdio" not in raw_args:
        raw_args = ["--stdio", *raw_args]
    return main(raw_args)


if __name__ == "__main__":
    sys.exit(main())
