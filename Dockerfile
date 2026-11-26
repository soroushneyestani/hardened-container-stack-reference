FROM golang:1.27.4-bookworm@sha256:8c4f7ee39e95f12739404475e5be21f2be462ddeb4470eb0f88f5edbd330a375 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
COPY go.mod ./
COPY cmd/ ./cmd/
RUN --network=none mkdir -p /out \
    && go test ./... \
    && go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /out/stack ./cmd/stack \
    && touch /out/runtime-probe \
    && touch -d '@0' /out/stack /out/runtime-probe

FROM build AS baseline
COPY --from=build --chmod=0555 /out/stack /stack
COPY --from=build --chown=65532:65532 --chmod=0644 /out/runtime-probe /runtime-probe
USER 65532:65532
EXPOSE 8080/tcp
HEALTHCHECK --interval=2s --timeout=1s --start-period=2s --retries=3 CMD ["/stack", "healthcheck"]
ENTRYPOINT ["/stack"]

FROM scratch AS runtime
COPY --from=build --chmod=0555 /out/stack /stack
COPY --from=build --chown=65532:65532 --chmod=0644 /out/runtime-probe /runtime-probe
USER 65532:65532
EXPOSE 8080/tcp
HEALTHCHECK --interval=2s --timeout=1s --start-period=2s --retries=3 CMD ["/stack", "healthcheck"]
ENTRYPOINT ["/stack"]
