FROM golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS build
WORKDIR /src
# The firewall library must not write request data to disk.
ENV CGO_ENABLED=0 GOFLAGS=-tags=no_fs_access
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/gateway ./cmd/gateway && mkdir /out/data

FROM scratch
COPY --from=build --chown=65532:65532 /out /
USER 65532:65532
HEALTHCHECK --interval=2s --timeout=2s --retries=30 CMD ["/gateway", "healthcheck"]
ENTRYPOINT ["/gateway"]
