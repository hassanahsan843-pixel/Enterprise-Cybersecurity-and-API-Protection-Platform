FROM ghcr.io/astral-sh/uv:python3.13-alpine@sha256:2243f8ef232431b9594098b2e27be42754a5301f56349f368c833bde73a06a34 AS base
WORKDIR /app
ENV UV_LINK_MODE=copy PYTHONDONTWRITEBYTECODE=1 PATH="/app/.venv/bin:/usr/local/bin:/usr/bin:/bin"
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev
COPY scanner/ scanner/

FROM base AS test
RUN uv sync --frozen
COPY tests/ tests/
USER 65532:65532
HEALTHCHECK NONE
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]

FROM base AS runtime
USER 65532:65532
HEALTHCHECK --interval=5s --timeout=3s --retries=10 CMD ["python", "-m", "scanner.healthcheck"]
CMD ["python", "-m", "scanner"]
