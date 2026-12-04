# Proxy image. Build from the repository root:
#   docker build -f build/proxy.Dockerfile -t pingora-gateway-proxy:dev .
FROM rust:1.93-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang libclang-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY api api
COPY proxy proxy
# Crates come from proxy/vendor (`cargo vendor` on the host, done by
# test/conformance/run.sh), so the build needs no network: networks that
# intercept TLS break cargo inside containers.
RUN mkdir -p proxy/.cargo && printf '%s\n' \
      '[source.crates-io]' 'replace-with = "vendored-sources"' \
      '[source.vendored-sources]' 'directory = "vendor"' > proxy/.cargo/config.toml
# One build cache per platform: amd64 and arm64 builds must not share one.
ARG TARGETPLATFORM
# Set to limit parallel compile jobs on small machines; unset uses every core.
ARG CARGO_BUILD_JOBS
RUN --mount=type=cache,target=/src/proxy/target,id=gw-proxy-target-${TARGETPLATFORM} \
    cd proxy && cargo build --release --offline --locked -p gw-proxy \
    && cp target/release/gw-proxy /gw-proxy

FROM debian:bookworm-slim
# System roots, for BackendTLSPolicy wellKnownCACertificates: System. Taken
# from the build image, so this stage needs no network either.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /gw-proxy /usr/local/bin/gw-proxy
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/gw-proxy"]
