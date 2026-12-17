FROM ghcr.io/astral-sh/uv:python3.13-alpine@sha256:2243f8ef232431b9594098b2e27be42754a5301f56349f368c833bde73a06a34
WORKDIR /app
ENV UV_LINK_MODE=copy
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen
COPY test_rls.py ./
USER 65532:65532
CMD [".venv/bin/python", "-m", "pytest", "-v", "-p", "no:cacheprovider"]
