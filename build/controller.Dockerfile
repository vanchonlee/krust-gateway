# Controller image. The binaries are built on the host, one per architecture,
# at bin/linux/<arch>/gw-controller (make images, or the release workflow),
# so this only packages the one for the target platform.
FROM gcr.io/distroless/static-debian13:nonroot
ARG TARGETARCH
COPY bin/linux/${TARGETARCH}/gw-controller /gw-controller
ENTRYPOINT ["/gw-controller"]
