FROM --platform=$BUILDPLATFORM golang:1.27.5 AS build
RUN true
FROM build AS again
FROM scratch
FROM gcr.io/distroless/static@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
