FROM golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go vet ./... && go build -o /out/bin/ ./extproc ./upstream ./runner && mkdir /out/sockets

FROM scratch
COPY --from=build --chown=65532:65532 /out /
USER 65532:65532
