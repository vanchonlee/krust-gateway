# Proxy image. Build from the repository root:
#   docker build -f build/proxy.Dockerfile -t krust-gateway-proxy:dev .
FROM rust:1.94-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang libclang-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY api api
COPY proxy proxy
# Crates come from proxy/vendor (`cargo vendor` on the host, done by
# test/conformance/run.sh), so the build needs no network: networks that
# intercept TLS break cargo inside containers.
# The git source is proxy/Cargo.toml's [patch.crates-io]; keep the two equal.
RUN mkdir -p proxy/.cargo && printf '%s\n' \
      '[source.crates-io]' 'replace-with = "vendored-sources"' \
      '[source."git+https://github.com/vanchonlee/zentinel-modsec?rev=77c9d55fa0d3c0006914f290c40959d5a92dc178"]' \
      'git = "https://github.com/vanchonlee/zentinel-modsec"' 'rev = "77c9d55fa0d3c0006914f290c40959d5a92dc178"' \
      'replace-with = "vendored-sources"' \
      '[source.vendored-sources]' 'directory = "vendor"' > proxy/.cargo/config.toml
# One build cache per platform: amd64 and arm64 builds must not share one.
ARG TARGETPLATFORM
# Set to limit parallel compile jobs on small machines; unset uses every core.
ARG CARGO_BUILD_JOBS
RUN --mount=type=cache,target=/src/proxy/target,id=gw-proxy-target-${TARGETPLATFORM} \
    cd proxy && cargo build --release --offline --locked -p gw-proxy --features waf \
    && cp target/release/gw-proxy /gw-proxy

# The C and C++ runtime the binary links to (BoringSSL is C++), the system
# roots for BackendTLSPolicy wellKnownCACertificates: System, and nothing
# else: no shell and no package manager.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /gw-proxy /usr/local/bin/gw-proxy
# The OWASP Core Rule Set for WAFPolicies, from build/fetch-crs.sh.
COPY build/crs /usr/share/krust-gateway/crs
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/gw-proxy"]
