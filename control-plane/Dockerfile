# Build from the repository root: the image also carries the migrations and the dashboard.
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS dashboard
WORKDIR /dashboard
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY frontend/ ./
RUN npm run lint && npm test && npm run build

FROM ghcr.io/astral-sh/uv:python3.13-alpine@sha256:2243f8ef232431b9594098b2e27be42754a5301f56349f368c833bde73a06a34 AS base
WORKDIR /app
ENV UV_LINK_MODE=copy PYTHONDONTWRITEBYTECODE=1 PATH="/app/.venv/bin:/usr/local/bin:/usr/bin:/bin"
COPY control-plane/pyproject.toml control-plane/uv.lock ./
RUN uv sync --frozen --no-dev
COPY database/ /database/
COPY control-plane/app/ app/
COPY --from=dashboard /dashboard/dist/ app/static/

FROM base AS test
RUN uv sync --frozen
COPY schemas/ /schemas/
COPY control-plane/tests/ tests/
USER 65532:65532
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]

FROM base AS runtime
USER 65532:65532
EXPOSE 8000
HEALTHCHECK --interval=2s --timeout=3s --retries=30 CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
