# Podcast-Radar

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Live Podcast Radar](https://img.shields.io/badge/live-r7ai.xyz%2Fpodcast-22d3ee)](https://r7ai.xyz/podcast)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-0ea5e9)](https://r7ai.xyz/podcast/api/mcp)
[![GHCR Multi-Arch](https://img.shields.io/badge/GHCR-amd64%20%7C%20arm64-334155)](https://github.com/R7lab/podcast-radar/pkgs/container/podcast-radar)
[![Zero Dependencies](https://img.shields.io/badge/python-3.12%20stdlib%20only-10b981)](pyproject.toml)
[![Glama MCP Server](https://glama.ai/mcp/servers/R7lab/podcast-radar/badges/score.svg)](https://glama.ai/mcp/servers/R7lab/podcast-radar)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-r7lab-podcast-radar-c8547951/badge.svg)](https://www.tensorblock.co/mcp/servers/github-r7lab-podcast-radar-c8547951)


**Zero-Key Apple Podcasts Directory Search, SSRF/XXE-Hardened RSS 2.0 / Atom 1.0 Episode MP3/M4A & Podcasting 2.0 VTT/SRT Transcript Extraction, and Verified Host Outreach Emails — Pure Python 3.12 Stdlib (zero pip dependencies) CLI & MCP 2025-03-26 Server.**

- **Live Podcast-Radar Portal**: [https://r7ai.xyz/podcast](https://r7ai.xyz/podcast)
- **Remote Streamable-HTTP MCP**: `https://r7ai.xyz/podcast/api/mcp` *(Official MCP Registry: `io.github.R7lab/podcast-radar`)*
- **Docker Stdio MCP (Multi-Arch)**: `docker run -i --rm ghcr.io/r7lab/podcast-radar:1.0.0`
- **Pay-Per-Call x402 v2 REST (`$0.01` Base/Polygon USDC)**: `POST https://r7ai.xyz/mcp/v1/podcast-rss` ([x402scan listing](https://www.x402scan.com/server/b9a9f5ab-7e7d-495c-84e3-fb55700a2902))
- **Bulk 500-Record Apify Store Actor (PPE)**: [apify.com/r7lab/podcast-rss-directory-scraper](https://apify.com/r7lab/podcast-rss-directory-scraper)

---

## Pure Python Stdlib SSRF & XXE-Hardened Engine

Podcast-Radar runs with **zero external pip dependencies** and **zero API keys**, using only Python's standard library (`urllib.request`, `xml.etree.ElementTree`, `html.parser`, `ipaddress`, `socket`, `concurrent.futures`):

| Capability | Upstream Sources | Highlights |
|---|---|---|
| **Apple Podcasts Directory Search** | Official iTunes Search API + Concurrent Live RSS 2.0 / Atom 1.0 | Searches by 1–5 keywords across any 2-letter storefront (`US`, `GB`, `KR`, `CA`, …) with optional RSS enrichment for `ownerEmail`, `websiteUrl`, `episodeCount`, 90-day activity (`isActive`), `hasTranscripts`, `avgDurationMin`, and `latestAudioUrl` |
| **Episode Audio, Transcripts & Show Notes** | Direct Public `feed_urls` & Apple iTunes Lookup API (`apple_podcast_ids`) | Incremental streaming XML parser (`ET.XMLPullParser`) extracts direct MP3/M4A `audioUrl`, Podcasting 2.0 `<podcast:transcript>` VTT/SRT/plain-text URLs, clean HTML-stripped `cleanShowNotes`, `durationSeconds`, `season`, and `episodeNumber` |
| **Host Outreach Lead Discovery** | Apple Podcasts + Priority RSS Email Extraction | Extracts verified host/owner emails (`<itunes:owner><itunes:email>`, Google Play, Atom author, `managingEditor`, `webmaster`), filters dummy placeholder addresses, and filters by 90-day publishing activity (`only_active`) |
| **Strict SSRF & XXE Guard** | `verify_url_and_dns` + `_ManualRedirectHandler` + `_contains_xxe_entity` | Blocks non-HTTP(S) schemes, raw IPv4/IPv6 & numeric literals, `localhost`/`.local`/`.internal`/`.arpa`, non-default ports, embedded credentials, private/loopback/CGNAT/link-local DNS resolutions on initial requests AND every redirect hop, plus XML `<!ENTITY` declarations |

---

## Connect via MCP (Claude Code / Claude Desktop / Cursor)

Podcast-Radar implements **MCP `2025-03-26`** with full `annotations`, strict `inputSchema` (`additionalProperties: false`), strict `outputSchema`, and dual `content` + `structuredContent` across both **Remote Streamable-HTTP** and **Local Multi-Arch Docker / Python Stdio** transports.

### Option A — Remote Zero-Key MCP (`https://r7ai.xyz/podcast/api/mcp`)

```bash
claude mcp add --transport http podcast-radar https://r7ai.xyz/podcast/api/mcp
```

Or add to Claude Desktop / Cursor config:

```json
{
  "mcpServers": {
    "podcast-radar": {
      "url": "https://r7ai.xyz/podcast/api/mcp",
      "transport": "streamable-http"
    }
  }
}
```

### Option B — Local Multi-Arch Docker Stdio (`ghcr.io/r7lab/podcast-radar:1.0.0`)

Runs as non-root (`10001:10001`) on `linux/amd64` and `linux/arm64` with zero API keys and no rate limit:

```bash
docker run -i --rm ghcr.io/r7lab/podcast-radar:1.0.0
```

Claude Desktop / Cursor MCP config:

```json
{
  "mcpServers": {
    "podcast-radar-local": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/r7lab/podcast-radar:1.0.0"]
    }
  }
}
```

### Try Online on Glama

View the Podcast-Radar MCP server listing on [Glama (`R7lab/podcast-radar`)](https://glama.ai/mcp/servers/R7lab/podcast-radar) to:
- Browse all 3 MCP tools, schemas, and the live quality score badge.
- Test the server online before installing using [Glama MCP Inspector](https://glama.ai/mcp/inspector).

### MCP Tools

1. **`search_podcasts_directory`** — Search Apple Podcasts by 1–5 keywords (`country`, `enrich_from_rss`, `only_active`, `limit` `1..15`) and optionally stream-parse live RSS/Atom feeds for `ownerEmail`, `websiteUrl`, genres, `episodeCount`, `lastEpisodeDate`, `isActive`, `hasTranscripts`, `avgDurationMin`, and `latestAudioUrl`.
2. **`extract_podcast_episodes`** — Stream-parse live RSS 2.0 / Atom 1.0 feeds from direct public `feed_urls` and/or `apple_podcast_ids` (`country`, `include_show_notes`, `episode_query`, `limit` `1..15`) to extract episode `audioUrl` (MP3/M4A), Podcasting 2.0 `transcriptUrl` (VTT/SRT/plain text), `cleanShowNotes`, `durationSeconds`, `season`, and `episodeNumber`.
3. **`find_podcast_outreach_leads`** — Discover podcasts by 1–5 niche keywords and concurrently parse live RSS/Atom feeds (`country`, `only_with_email`, `only_active`, `limit` `1..15`) to harvest verified non-dummy host/owner outreach emails, website URLs, and active guest-booking leads.

---

## CLI Usage (Zero Dependencies)

No `pip install` required — runs directly on Python 3.11+ stdlib:

```bash
# Optional: install console entrypoints (`podcast-radar` and `podcast-radar-mcp`)
pip install --no-deps .

# 1. Search Apple Podcasts directory (add --no-rss for fast ~0.4s iTunes-only results)
python3 podcast_radar.py --mode search --query "AI startups" --limit 10
python3 podcast_radar.py --mode search --query "B2B SaaS" --no-rss --limit 5 --json

# 2. Extract episodes, MP3/M4A audio URLs, VTT transcripts & clean show notes
python3 podcast_radar.py --mode episodes --apple-id 1502871393 --limit 5 --json
python3 podcast_radar.py --mode episodes --feed-url https://feeds.example.com/podcast.xml --episode-query "agents" --limit 5

# 3. Harvest verified podcast host/owner outreach emails & active shows
python3 podcast_radar.py --mode leads --query "AI startups" --only-active --limit 10 --json

# 4. Run local MCP 2025-03-26 NDJSON stdio server
python3 podcast_radar.py --stdio
```

---

## Bulk & Pay-Per-Call APIs

- **LIVE Apify Store Actor (bulk 500-podcast directory scrapes, episodes & outreach lists)**: [https://apify.com/r7lab/podcast-rss-directory-scraper](https://apify.com/r7lab/podcast-rss-directory-scraper)
- **x402 v2 Micropayment REST (`$0.01` Base/Polygon USDC, up to 40 items/call, zero signup)**: `POST https://r7ai.xyz/mcp/v1/podcast-rss` ([x402scan](https://www.x402scan.com/server/b9a9f5ab-7e7d-495c-84e3-fb55700a2902))
- **Live Podcast-Radar Portal**: [https://r7ai.xyz/podcast](https://r7ai.xyz/podcast)

---

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — © 2026 R7Lab
