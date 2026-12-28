# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Hardened multi-stage build for the rail CLI.
# Runtime image: distroless static, non-root (UID 65532), no shell or package
# manager, CGO_ENABLED=0 static binary, compatible with --read-only rootfs.
# Mount a writable volume for workspace state (.rail) and pass --workspace.

FROM golang:1.26.3-bookworm AS build

WORKDIR /src
COPY core ./core
COPY cmd ./cmd
WORKDIR /src/cmd/rail
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/rail .

FROM gcr.io/distroless/static-debian13:nonroot

WORKDIR /workspace
COPY --from=build --chown=65532:65532 /out/rail /usr/local/bin/rail
USER nonroot:nonroot
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/rail"]
CMD ["help"]
