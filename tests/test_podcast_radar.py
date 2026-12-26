"""Deterministic offline unit tests for Podcast-Radar engine, CLI & MCP 2025-03-26 stdio server."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import socket
from typing import Any
import unittest
from unittest import mock

import podcast_engine as engine
import podcast_radar as radar

FIXED_NOW = datetime(2026, 12, 26, 4, 0, 0, tzinfo=timezone.utc)


def _public_resolver(host: str, port: int, type: int = 0) -> list[Any]:  # noqa: A002
    if host.startswith("private.") or host == "evil-internal.example.com":
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]
    if host.startswith("loopback."):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
    if host.startswith("linklocal."):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
    if host.startswith("cgnat."):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.1.10", port))]
    if host.startswith("ipv6mapped."):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", port, 0, 0))]
    if host.startswith("nxdomain."):
        raise socket.gaierror("Name or service not known")
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


SAMPLE_RSS_FEED = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"
     xmlns:itunes="http://www.itunes.com/dtds/podcast-1.0.dtd"
     xmlns:podcast="https://podcastindex.org/namespace/1.0"
     xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>AI Founders Weekly</title>
    <link>https://aifounders.example.org</link>
    <language>en-us</language>
    <description>&lt;p&gt;Weekly interviews with &lt;strong&gt;AI startup&lt;/strong&gt; founders.&lt;/p&gt;</description>
    <itunes:author>Jane Doe</itunes:author>
    <itunes:explicit>no</itunes:explicit>
    <itunes:owner>
      <itunes:name>Jane Doe</itunes:name>
      <itunes:email>booking@aifounders.example.org</itunes:email>
    </itunes:owner>
    <itunes:category text="Technology">
      <itunes:category text="Startups" />
    </itunes:category>
    <itunes:image href="https://cdn.aifounders.example.org/cover.jpg" />
    <item>
      <title>Ep 42: Autonomous MCP Agents in Production</title>
      <guid>ep-42</guid>
      <pubDate>Tue, 22 Dec 2026 12:00:00 GMT</pubDate>
      <itunes:duration>00:45:30</itunes:duration>
      <itunes:season>2</itunes:season>
      <itunes:episode>42</itunes:episode>
      <itunes:episodeType>full</itunes:episodeType>
      <itunes:explicit>false</itunes:explicit>
      <enclosure url="https://cdn.aifounders.example.org/ep42.mp3" length="42000000" type="audio/mpeg" />
      <podcast:transcript url="https://cdn.aifounders.example.org/ep42.vtt" type="text/vtt" />
      <podcast:transcript url="https://cdn.aifounders.example.org/ep42.txt" type="text/plain" />
      <content:encoded><![CDATA[<p>Deep dive into <b>MCP</b> servers &amp; agents.</p><script>alert(1)</script><ul><li>Schema design</li><li>SSRF hardening</li></ul>]]></content:encoded>
    </item>
    <item>
      <title>Ep 41: Bootstrapping Developer Tools</title>
      <guid>ep-41</guid>
      <pubDate>Tue, 15 Dec 2026 12:00:00 GMT</pubDate>
      <itunes:duration>1800</itunes:duration>
      <enclosure url="https://cdn.aifounders.example.org/ep41.m4a" length="24000000" type="audio/x-m4a" />
      <description><![CDATA[<p>How indie founders grow CLI tools organically.</p>]]></description>
    </item>
  </channel>
</rss>
"""

SAMPLE_RSS_NO_EMAIL_INACTIVE = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:itunes="http://www.itunes.com/dtds/podcast-1.0.dtd">
  <channel>
    <title>Dormant Tech Pod</title>
    <link>https://dormant.example.org</link>
    <itunes:author>Alex Old</itunes:author>
    <itunes:owner>
      <itunes:name>Alex Old</itunes:name>
      <itunes:email>example@example.com</itunes:email>
    </itunes:owner>
    <item>
      <title>Archive Episode 1</title>
      <pubDate>Mon, 01 Jan 2024 10:00:00 GMT</pubDate>
      <itunes:duration>30:00</itunes:duration>
      <enclosure url="https://cdn.dormant.example.org/ep1.mp3" length="12000000" type="audio/mpeg" />
    </item>
  </channel>
</rss>
"""

SAMPLE_ATOM_FEED = b"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"
      xmlns:itunes="http://www.itunes.com/dtds/podcast-1.0.dtd"
      xmlns:podcast="https://podcastindex.org/namespace/1.0">
  <title>Atom Audio Dispatch</title>
  <link rel="alternate" href="https://atomdispatch.example.org" />
  <author>
    <name>Sam Atom</name>
    <email>sam@atomdispatch.example.org</email>
  </author>
  <entry>
    <id>atom-ep-1</id>
    <title>Atom Feed Episode 1</title>
    <published>2026-12-20T09:00:00Z</published>
    <itunes:duration>1h 5m</itunes:duration>
    <link rel="alternate" href="https://atomdispatch.example.org/ep1" />
    <link rel="enclosure" href="https://cdn.atomdispatch.example.org/ep1.mp3" type="audio/mpeg" length="33000000" />
    <podcast:transcript url="https://cdn.atomdispatch.example.org/ep1.vtt" type="text/vtt" />
    <content type="html">&lt;p&gt;Exploring Atom podcast feeds.&lt;/p&gt;</content>
  </entry>
</feed>
"""

SAMPLE_MALFORMED_AMP_RSS = (
    b"\xef\xbb\xbf  garbage prefix <?xml version=\"1.0\"?>"
    b"<rss version=\"2.0\"><channel><title>R&D & Founders</title>"
    b"<managingEditor>hosts@rndpod.example.org (Hosts)</managingEditor>"
    b"<item><title>AI & ML Scaling</title><pubDate>Wed, 23 Dec 2026 08:00:00 GMT</pubDate>"
    b"<enclosure url=\"https://cdn.rndpod.example.org/ep1.mp3\" type=\"audio/mpeg\"/></item>"
    b"</channel></rss>"
)

SAMPLE_ITUNES_SEARCH_RESULTS = {
    "resultCount": 3,
    "results": [
        {
            "kind": "podcast",
            "collectionId": 1502871393,
            "collectionName": "AI Founders Weekly",
            "artistName": "Jane Doe",
            "feedUrl": "https://feeds.aifounders.example.org/rss.xml",
            "collectionViewUrl": "https://podcasts.apple.com/us/podcast/ai-founders-weekly/id1502871393",
            "artworkUrl600": "https://is1-ssl.mzstatic.com/cover600.jpg",
            "primaryGenreName": "Technology",
            "genres": ["Technology", "Podcasts", "Business"],
            "trackCount": 42,
            "releaseDate": "2026-12-22T12:00:00Z",
            "collectionExplicitness": "notExplicit",
        },
        {
            "kind": "podcast",
            "collectionId": 1999000111,
            "collectionName": "Dormant Tech Pod",
            "artistName": "Alex Old",
            "feedUrl": "https://feeds.dormant.example.org/rss.xml",
            "collectionViewUrl": "https://podcasts.apple.com/us/podcast/dormant-tech-pod/id1999000111",
            "primaryGenreName": "Technology",
            "genres": ["Technology"],
            "trackCount": 1,
            "releaseDate": "2024-01-01T10:00:00Z",
            "collectionExplicitness": "cleaned",
        },
        {
            "kind": "podcast",
            "collectionId": 1888000222,
            "collectionName": "Evil Private RSS Show",
            "artistName": "Bad Actor",
            "feedUrl": "http://127.0.0.1/internal.xml",
            "collectionViewUrl": "https://podcasts.apple.com/us/podcast/evil/id1888000222",
            "primaryGenreName": "Tech News",
            "genres": ["Tech News"],
            "trackCount": 5,
            "releaseDate": "2026-12-21T00:00:00Z",
        },
    ],
}


def _mock_json_fetcher(url: str, params: dict[str, Any] | None, timeout_s: float) -> Any:
    params = params or {}
    if url == engine.ITUNES_SEARCH_URL:
        if params.get("term") == "no-such-podcast-xyz":
            return {"resultCount": 0, "results": []}
        if params.get("term") == "upstream-boom":
            raise RuntimeError("iTunes API HTTP 503: Service Unavailable")
        if params.get("term") == "slow-query":
            raise TimeoutError("iTunes API request timed out")
        return SAMPLE_ITUNES_SEARCH_RESULTS
    if url == engine.ITUNES_LOOKUP_URL:
        ids = str(params.get("id") or "").split(",")
        out = []
        for item in SAMPLE_ITUNES_SEARCH_RESULTS["results"]:
            if str(item["collectionId"]) in ids:
                out.append(item)
        return {"resultCount": len(out), "results": out}
    raise RuntimeError(f"Unexpected JSON URL: {url}")


def _mock_feed_fetcher(url: str, timeout_s: float) -> tuple[bytes, str]:
    if url == "https://feeds.aifounders.example.org/rss.xml":
        return SAMPLE_RSS_FEED, url
    if url == "https://feeds.dormant.example.org/rss.xml":
        return SAMPLE_RSS_NO_EMAIL_INACTIVE, url
    if url == "https://feeds.atomdispatch.example.org/atom.xml":
        return SAMPLE_ATOM_FEED, url
    if url == "https://feeds.rndpod.example.org/rss.xml":
        return SAMPLE_MALFORMED_AMP_RSS, url
    if url == "https://feeds.redirect-private.example.org/rss.xml":
        return SAMPLE_RSS_FEED, "http://127.0.0.1/secret.xml"
    if url == "https://feeds.xxe.example.org/rss.xml":
        return b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss/>', url
    raise engine.FeedParseError(f"HTTP 404 fetching feed: {url}")


class TestSsrfAndXxeHardening(unittest.TestCase):
    def test_validate_public_url_blocks_ssrf_vectors(self) -> None:
        self.assertEqual(
            engine.validate_public_url("https://feeds.aifounders.example.org/rss.xml"),
            "https://feeds.aifounders.example.org/rss.xml",
        )
        blocked = [
            "",
            "file:///etc/passwd",
            "ftp://feeds.example.org/rss.xml",
            "gopher://127.0.0.1:6379/_INFO",
            "http://127.0.0.1/rss.xml",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/rss.xml",
            "http://[::ffff:127.0.0.1]/rss.xml",
            "http://localhost/rss.xml",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://secret.internal/feed.xml",
            "https://printer.local/feed.xml",
            "https://router.home.arpa/feed.xml",
            "https://user:pass@feeds.example.org/rss.xml",
            "https://feeds.example.org:8443/rss.xml",
            "https://feeds.example.org:80/rss.xml",
            "http://feeds.example.org:443/rss.xml",
            "http://2130706433/rss.xml",
            "http://0177.0.0.1/rss.xml",
            "https://feeds.example.org/rss.xml\r\nX-Injected: 1",
        ]
        for bad in blocked:
            with self.assertRaises(engine.SSRFBlockedError, msg=f"Should block {bad!r}"):
                engine.validate_public_url(bad)

    def test_verify_url_and_dns_blocks_non_public_resolutions(self) -> None:
        self.assertEqual(
            engine.verify_url_and_dns("https://feeds.example.org/rss.xml", resolver=_public_resolver),
            "https://feeds.example.org/rss.xml",
        )
        for bad_host in [
            "https://private.example.org/rss.xml",
            "https://loopback.example.org/rss.xml",
            "https://linklocal.example.org/rss.xml",
            "https://cgnat.example.org/rss.xml",
            "https://ipv6mapped.example.org/rss.xml",
            "https://nxdomain.example.org/rss.xml",
        ]:
            with self.assertRaises(engine.SSRFBlockedError, msg=f"Should block DNS for {bad_host}"):
                engine.verify_url_and_dns(bad_host, resolver=_public_resolver)

    def test_manual_redirect_handler_blocks_private_redirect_hop(self) -> None:
        class _FakeOpener:
            def open(self, req: Any, timeout: float = 10.0) -> Any:
                if req.full_url == "https://feeds.example.org/start.xml":
                    raise engine._RedirectHop(302, "http://169.254.169.254/latest/meta-data/")
                raise AssertionError("Should never connect to blocked redirect target")

        with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            with self.assertRaises(engine.SSRFBlockedError):
                engine.fetch_and_parse_feed(
                    "https://feeds.example.org/start.xml",
                    resolver=_public_resolver,
                )

    def test_manual_redirect_handler_blocks_private_dns_redirect_hop(self) -> None:
        class _FakeOpener:
            def open(self, req: Any, timeout: float = 10.0) -> Any:
                if req.full_url == "https://feeds.example.org/start.xml":
                    raise engine._RedirectHop(301, "https://private.example.org/secret.xml")
                raise AssertionError("Should never connect to private-DNS redirect target")

        with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            with self.assertRaises(engine.SSRFBlockedError):
                engine.fetch_and_parse_feed(
                    "https://feeds.example.org/start.xml",
                    resolver=_public_resolver,
                )

    def test_xxe_entity_blocked_even_across_chunk_boundary(self) -> None:
        sp = engine.StreamingFeedParser()
        sp.feed(b'<?xml version="1.0"?><!DOCTYPE x [<!ENT')
        with self.assertRaises(engine.FeedParseError):
            sp.feed(b'ITY secret SYSTEM "file:///etc/passwd">]><rss/>')

        utf16_xxe = '<!ENTITY xxe SYSTEM "file:///etc/passwd">'.encode("utf-16-le")
        with self.assertRaises(engine.FeedParseError):
            engine.parse_feed_bytes(utf16_xxe)


class TestFeedParsingAndExtraction(unittest.TestCase):
    def test_parse_rss_feed_metadata_episodes_transcripts_and_notes(self) -> None:
        parsed = engine.parse_feed_bytes(
            SAMPLE_RSS_FEED,
            collect_episodes=True,
            max_episodes=10,
            include_show_notes=True,
        )
        self.assertEqual(parsed.title, "AI Founders Weekly")
        self.assertEqual(parsed.author, "Jane Doe")
        self.assertEqual(parsed.owner_name, "Jane Doe")
        self.assertEqual(parsed.owner_email, "booking@aifounders.example.org")
        self.assertEqual(parsed.website_url, "https://aifounders.example.org")
        self.assertEqual(parsed.episode_count, 2)
        self.assertTrue(parsed.has_transcripts)
        self.assertEqual(parsed.avg_duration_min, 37.8)
        self.assertEqual(len(parsed.episodes), 2)

        ep0 = parsed.episodes[0]
        self.assertEqual(ep0["episodeTitle"], "Ep 42: Autonomous MCP Agents in Production")
        self.assertEqual(ep0["duration"], "00:45:30")
        self.assertEqual(ep0["durationSeconds"], 2730)
        self.assertEqual(ep0["audioUrl"], "https://cdn.aifounders.example.org/ep42.mp3")
        self.assertEqual(ep0["transcriptUrl"], "https://cdn.aifounders.example.org/ep42.txt")
        self.assertEqual(ep0["transcriptType"], "text/plain")
        self.assertEqual(ep0["season"], 2)
        self.assertEqual(ep0["episodeNumber"], 42)
        self.assertIn("Deep dive into MCP servers & agents.", ep0["cleanShowNotes"])
        self.assertNotIn("alert(1)", ep0["cleanShowNotes"])

    def test_parse_atom_feed_and_malformed_amp_fallback(self) -> None:
        atom = engine.parse_feed_bytes(SAMPLE_ATOM_FEED, collect_episodes=True, max_episodes=5)
        self.assertEqual(atom.title, "Atom Audio Dispatch")
        self.assertEqual(atom.author, "Sam Atom")
        self.assertEqual(atom.owner_email, "sam@atomdispatch.example.org")
        self.assertEqual(atom.episode_count, 1)
        self.assertEqual(atom.episodes[0]["audioUrl"], "https://cdn.atomdispatch.example.org/ep1.mp3")
        self.assertEqual(atom.episodes[0]["transcriptUrl"], "https://cdn.atomdispatch.example.org/ep1.vtt")
        self.assertEqual(atom.episodes[0]["durationSeconds"], 3900)

        sanitized = engine.parse_feed_bytes(SAMPLE_MALFORMED_AMP_RSS, collect_episodes=True)
        self.assertEqual(sanitized.title, "R&D & Founders")
        self.assertEqual(sanitized.owner_email, "hosts@rndpod.example.org")
        self.assertEqual(sanitized.episode_count, 1)

    def test_dummy_email_rejected(self) -> None:
        parsed = engine.parse_feed_bytes(SAMPLE_RSS_NO_EMAIL_INACTIVE)
        self.assertIsNone(parsed.owner_email)

    def test_parse_apple_podcast_id_variants(self) -> None:
        self.assertEqual(engine.parse_apple_podcast_id(1502871393), 1502871393)
        self.assertEqual(engine.parse_apple_podcast_id("id1502871393"), 1502871393)
        self.assertEqual(
            engine.parse_apple_podcast_id("https://podcasts.apple.com/us/podcast/show/id1502871393?uo=4"),
            1502871393,
        )
        self.assertIsNone(engine.parse_apple_podcast_id("https://evil.example.com/id1502871393"))


class TestMcpProtocolAndTools(unittest.TestCase):
    def _make_runtime(self) -> radar.PodcastRadarRuntime:
        return radar.PodcastRadarRuntime(
            json_fetcher=_mock_json_fetcher,
            feed_fetcher=_mock_feed_fetcher,
            resolver=_public_resolver,
            timeout_s=10.0,
            transport="stdio",
            now_dt=FIXED_NOW,
        )

    def test_glama_grade_a_tool_metadata(self) -> None:
        names = [t["name"] for t in radar.MCP_TOOL_DEFINITIONS]
        self.assertEqual(
            names,
            [
                "search_podcasts_directory",
                "extract_podcast_episodes",
                "find_podcast_outreach_leads",
            ],
        )
        for tool in radar.MCP_TOOL_DEFINITIONS:
            ann = tool["annotations"]
            self.assertTrue(ann["readOnlyHint"])
            self.assertFalse(ann["destructiveHint"])
            self.assertTrue(ann["idempotentHint"])
            self.assertTrue(ann["openWorldHint"])
            self.assertTrue(ann["title"])
            self.assertFalse(tool["inputSchema"]["additionalProperties"])
            self.assertEqual(tool["outputSchema"]["required"], ["tool", "data", "_meta"])
            self.assertIn("https://apify.com/r7lab/podcast-rss-directory-scraper", tool["description"])
            self.assertIn("https://r7ai.xyz/mcp/v1/podcast-rss", tool["description"])

    def test_stdio_lifecycle_and_all_three_tools(self) -> None:
        requests = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "search_podcasts_directory",
                    "arguments": {"queries": ["AI startups"], "enrich_from_rss": True, "limit": 5},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "extract_podcast_episodes",
                    "arguments": {
                        "apple_podcast_ids": ["1502871393"],
                        "episode_query": "MCP",
                        "include_show_notes": True,
                        "limit": 5,
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "find_podcast_outreach_leads",
                    "arguments": {"queries": ["AI startups"], "only_with_email": True, "only_active": True, "limit": 5},
                },
            },
        ]
        stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout = io.StringIO()
        code = radar.run_stdio_mcp(
            stdin=stdin,
            stdout=stdout,
            json_fetcher=_mock_json_fetcher,
            feed_fetcher=_mock_feed_fetcher,
            resolver=_public_resolver,
            now_dt=FIXED_NOW,
        )
        self.assertEqual(code, 0)
        responses = [json.loads(line) for line in stdout.getvalue().strip().splitlines()]
        self.assertEqual(len(responses), 6)  # notification yields no response

        self.assertEqual(responses[0]["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "podcast-radar")
        self.assertEqual(responses[1]["result"], {})
        self.assertEqual(len(responses[2]["result"]["tools"]), 3)

        # Tool 1: search_podcasts_directory (note: evil 127.0.0.1 iTunes feedUrl gets blocked cleanly via rssError)
        r_search = responses[3]["result"]
        self.assertFalse(r_search["isError"])
        sc_search = r_search["structuredContent"]
        self.assertEqual(sc_search["tool"], "search_podcasts_directory")
        self.assertEqual(sc_search["data"]["mode"], "search_podcasts")
        self.assertEqual(sc_search["data"]["count"], 3)
        self.assertEqual(sc_search["data"]["records"][0]["ownerEmail"], "booking@aifounders.example.org")
        self.assertTrue(sc_search["data"]["records"][0]["isActive"])
        self.assertIn("Blocked raw IP literal", sc_search["data"]["records"][2]["rssError"])

        # Tool 2: extract_podcast_episodes
        r_ep = responses[4]["result"]
        self.assertFalse(r_ep["isError"])
        sc_ep = r_ep["structuredContent"]
        self.assertEqual(sc_ep["data"]["mode"], "episodes")
        self.assertEqual(sc_ep["data"]["count"], 1)
        self.assertEqual(sc_ep["data"]["records"][0]["episodeTitle"], "Ep 42: Autonomous MCP Agents in Production")
        self.assertEqual(sc_ep["data"]["records"][0]["transcriptUrl"], "https://cdn.aifounders.example.org/ep42.txt")

        # Tool 3: find_podcast_outreach_leads (filters out dummy email & inactive & blocked)
        r_leads = responses[5]["result"]
        self.assertFalse(r_leads["isError"])
        sc_leads = r_leads["structuredContent"]
        self.assertEqual(sc_leads["data"]["mode"], "podcast_leads")
        self.assertEqual(sc_leads["data"]["count"], 1)
        self.assertEqual(sc_leads["data"]["records"][0]["ownerEmail"], "booking@aifounders.example.org")
        self.assertTrue(sc_leads["data"]["records"][0]["isActive"])

    def test_mcp_error_modes_and_validation(self) -> None:
        rt = self._make_runtime()

        # Unknown key rejected
        resp_unknown = rt.handle_mcp_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "search_podcasts_directory", "arguments": {"queries": ["ai"], "bogus": 1}},
            }
        )
        assert resp_unknown is not None
        self.assertTrue(resp_unknown["result"]["isError"])
        self.assertEqual(json.loads(resp_unknown["result"]["content"][0]["text"])["error"], "invalid_arguments")

        # Invalid country rejected
        resp_cc = rt.handle_mcp_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "search_podcasts_directory", "arguments": {"queries": ["ai"], "country": "USA"}},
            }
        )
        assert resp_cc is not None
        self.assertTrue(resp_cc["result"]["isError"])
        self.assertEqual(json.loads(resp_cc["result"]["content"][0]["text"])["error"], "invalid_arguments")

        # Missing both feed_urls and apple_podcast_ids
        resp_missing = rt.handle_mcp_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "extract_podcast_episodes", "arguments": {"limit": 5}},
            }
        )
        assert resp_missing is not None
        self.assertTrue(resp_missing["result"]["isError"])
        self.assertEqual(json.loads(resp_missing["result"]["content"][0]["text"])["error"], "invalid_arguments")

        # SSRF-blocked direct feed_url -> invalid_arguments
        resp_ssrf = rt.handle_mcp_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "extract_podcast_episodes",
                    "arguments": {"feed_urls": ["http://127.0.0.1/secret.xml"]},
                },
            }
        )
        assert resp_ssrf is not None
        self.assertTrue(resp_ssrf["result"]["isError"])
        self.assertEqual(json.loads(resp_ssrf["result"]["content"][0]["text"])["error"], "invalid_arguments")

        # SSRF-blocked redirect on direct feed_url -> invalid_arguments
        resp_ssrf_redir = rt.handle_mcp_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "extract_podcast_episodes",
                    "arguments": {"feed_urls": ["https://feeds.redirect-private.example.org/rss.xml"]},
                },
            }
        )
        assert resp_ssrf_redir is not None
        self.assertTrue(resp_ssrf_redir["result"]["isError"])
        self.assertEqual(json.loads(resp_ssrf_redir["result"]["content"][0]["text"])["error"], "invalid_arguments")

        # Timeout error -> tool_timeout
        resp_timeout = rt.handle_mcp_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {"name": "search_podcasts_directory", "arguments": {"queries": ["slow-query"]}},
            }
        )
        assert resp_timeout is not None
        self.assertTrue(resp_timeout["result"]["isError"])
        self.assertEqual(json.loads(resp_timeout["result"]["content"][0]["text"])["error"], "tool_timeout")

        # Upstream error -> tool_execution_error
        resp_err = rt.handle_mcp_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 16,
                "method": "tools/call",
                "params": {"name": "search_podcasts_directory", "arguments": {"queries": ["upstream-boom"]}},
            }
        )
        assert resp_err is not None
        self.assertTrue(resp_err["result"]["isError"])
        self.assertEqual(json.loads(resp_err["result"]["content"][0]["text"])["error"], "tool_execution_error")

        # Zero matches -> count: 0, records: [], isError: False
        resp_empty = rt.handle_mcp_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 17,
                "method": "tools/call",
                "params": {"name": "search_podcasts_directory", "arguments": {"queries": ["no-such-podcast-xyz"]}},
            }
        )
        assert resp_empty is not None
        self.assertFalse(resp_empty["result"]["isError"])
        self.assertEqual(resp_empty["result"]["structuredContent"]["data"]["count"], 0)
        self.assertEqual(resp_empty["result"]["structuredContent"]["data"]["records"], [])

    def test_cli_modes_and_exit_codes(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        rc = radar.main(
            ["--mode", "search", "--query", "AI startups", "--no-rss", "--limit", "2", "--json"],
            json_fetcher=_mock_json_fetcher,
            feed_fetcher=_mock_feed_fetcher,
            resolver=_public_resolver,
            stdout=out,
            stderr=err,
            now_dt=FIXED_NOW,
        )
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["count"], 2)

        out_tbl = io.StringIO()
        rc_tbl = radar.main(
            ["--mode", "episodes", "--feed-url", "https://feeds.atomdispatch.example.org/atom.xml", "--limit", "3"],
            json_fetcher=_mock_json_fetcher,
            feed_fetcher=_mock_feed_fetcher,
            resolver=_public_resolver,
            stdout=out_tbl,
            stderr=io.StringIO(),
            now_dt=FIXED_NOW,
        )
        self.assertEqual(rc_tbl, 0)
        self.assertIn("Atom Feed Episode 1", out_tbl.getvalue())

        out_leads = io.StringIO()
        rc_leads = radar.main(
            ["--mode", "leads", "--query", "AI startups", "--only-active"],
            json_fetcher=_mock_json_fetcher,
            feed_fetcher=_mock_feed_fetcher,
            resolver=_public_resolver,
            stdout=out_leads,
            stderr=io.StringIO(),
            now_dt=FIXED_NOW,
        )
        self.assertEqual(rc_leads, 0)
        self.assertIn("booking@aifounders.example.org", out_leads.getvalue())

        err_bad = io.StringIO()
        rc_bad = radar.main(
            ["--mode", "search"],
            json_fetcher=_mock_json_fetcher,
            feed_fetcher=_mock_feed_fetcher,
            resolver=_public_resolver,
            stdout=io.StringIO(),
            stderr=err_bad,
            now_dt=FIXED_NOW,
        )
        self.assertEqual(rc_bad, 2)
        self.assertIn("queries", err_bad.getvalue())


if __name__ == "__main__":
    unittest.main()
