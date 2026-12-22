# syntax=docker/dockerfile:1

# BRD: NFR-BLD-1, NFR-BLD-3 (verified by scripts/ci-image.sh)
# Runs on the build host and cross-compiles, so arm64 needs no QEMU.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
ARG TARGETOS TARGETARCH
# Fail on a go.mod toolchain mismatch rather than download another toolchain.
ENV GOTOOLCHAIN=local CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" -o /out/ ./cmd/mailcal-mcp ./cmd/mailcal-mcp-pages

# BRD: NFR-BLD-2 (verified by scripts/ci-image.sh)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/mailcal-mcp /out/mailcal-mcp-pages /
USER 65532:65532
ENTRYPOINT ["/mailcal-mcp"]
