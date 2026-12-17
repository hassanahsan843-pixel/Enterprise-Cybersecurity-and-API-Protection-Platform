FROM ghcr.io/astral-sh/uv:python3.13-alpine@sha256:2243f8ef232431b9594098b2e27be42754a5301f56349f368c833bde73a06a34
WORKDIR /app
ENV UV_LINK_MODE=copy PYTHONDONTWRITEBYTECODE=1 PATH="/app/.venv/bin:/usr/local/bin:/usr/bin:/bin"
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev
COPY . lab/
USER 65532:65532
HEALTHCHECK --interval=2s --timeout=2s --retries=30 CMD ["python", "-c", "import socket; socket.create_connection(('127.0.0.1', 8000), 1)"]
