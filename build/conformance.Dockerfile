# The upstream conformance suite as a test binary (built on the host by
# test/conformance/run.sh).
FROM gcr.io/distroless/static-debian13:nonroot
COPY bin/linux/conformance.test /conformance.test
ENTRYPOINT ["/conformance.test"]
