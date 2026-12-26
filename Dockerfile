FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.R7lab/podcast-radar" \
      org.opencontainers.image.title="Podcast-Radar MCP Server" \
      org.opencontainers.image.description="Zero-key Apple Podcasts directory search, SSRF/XXE-hardened RSS/Atom episode MP3/M4A & VTT transcripts, and host outreach emails MCP server" \
      org.opencontainers.image.url="https://r7ai.xyz/podcast" \
      org.opencontainers.image.source="https://github.com/R7lab/podcast-radar" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY LICENSE podcast_engine.py podcast_radar.py /app/

RUN useradd --system --no-create-home --uid 10001 appuser && \
    chown -R 10001:10001 /app

USER 10001:10001

ENTRYPOINT ["python3", "podcast_radar.py", "--stdio"]
CMD []
