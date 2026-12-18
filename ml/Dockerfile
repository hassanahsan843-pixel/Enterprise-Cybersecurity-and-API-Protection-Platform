# Built from the repository root: training needs the gateway's feature code.
FROM golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS features
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-tags=no_fs_access
COPY gateway/go.mod gateway/go.sum ./
RUN go mod download
COPY gateway/ .
RUN go build -trimpath -ldflags="-s -w" -o /out/gateway ./cmd/gateway

# Debian: PyTorch, XGBoost and ONNX Runtime publish no packages for Alpine.
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim@sha256:531f855bda2c73cd6ef67d56b733b357cea384185b3022bd09f05e002cd144ca AS base
WORKDIR /app
ENV UV_LINK_MODE=copy PYTHONDONTWRITEBYTECODE=1 OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 PATH="/app/.venv/bin:/usr/local/bin:/usr/bin:/bin"
COPY ml/pyproject.toml ml/uv.lock ./
# Only what scoring needs: no PyTorch, no scikit-learn, no gateway.
RUN uv sync --frozen --no-dev

FROM base AS worker
COPY ml/aegis_ml/ aegis_ml/
USER 65532:65532
ENTRYPOINT ["python", "-m", "aegis_ml.worker"]

FROM base AS training
RUN uv sync --frozen --no-dev --group train
COPY --from=features /out/gateway /usr/local/bin/gateway
COPY ml/aegis_ml/ aegis_ml/
COPY schemas/ /schemas/

FROM training AS test
RUN uv sync --frozen --group train
COPY ml/tests/ tests/
USER 65532:65532
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]

FROM training AS runtime
USER 65532:65532
ENTRYPOINT ["python", "-m", "aegis_ml"]
