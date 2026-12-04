# Controller image. The binary is built on the host (make images), so this
# only packages it.
FROM gcr.io/distroless/static-debian12:nonroot
COPY bin/linux/gw-controller /gw-controller
ENTRYPOINT ["/gw-controller"]
