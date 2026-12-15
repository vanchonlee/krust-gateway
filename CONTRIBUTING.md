# Contributing

Thanks for your interest. Bug reports, conformance gaps and pull requests are
all welcome.

## Before you start

- For anything larger than a small fix, open an issue first so the approach
  can be agreed before you write the code.
- A Gateway API feature counts as done only when its upstream conformance
  tests pass. [docs/conformance.md](docs/conformance.md) tracks each feature
  across the three places it can land: controller, contract
  (`api/gw/v1alpha1`) and proxy.

## Development

See [Build](README.md#build) for the tool versions. Before sending a pull
request:

```sh
make check-gen   # controller/gen, controller/api and the CRDs are up to date
make lint        # buf lint, go vet, clippy -D warnings
make test
make e2e-local   # controller, proxy and an echo backend on this machine
```

`make gen` regenerates `controller/gen` from `api/` and the CRDs from
`controller/api`; `make images` builds images for this machine's platform
(`PLATFORM=linux/amd64` for x86 nodes).

Changes that affect routing or status should also pass
`test/conformance/run.sh` (needs Docker, kind and Helm). CI runs everything
above on pull requests, and the conformance suite on pushes to main.

## Releases

Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yaml`: images,
chart, `install.yaml`, the GitHub Release (notes from this version's section
of [CHANGELOG.md](CHANGELOG.md)), then an install of the published chart on
kind, and the conformance suite against the published images, whose report
is attached to the release. Tag `vX.Y.Z-rc.N` first to try it as a
prerelease. The release commit updates the version in `README.md` and in
the install commands of the homepage, `site/index.html`.

## Guidelines

- Keep the contract small: resolve what you can in the controller
  (references, hostnames, status) and send the proxy only what it needs at
  request time.
- `compile` stays deterministic and free of API server calls; give it tests
  with plain objects.
- `gw-match` and `gw-route` have no Pingora and no I/O, so most proxy
  behaviour can be unit tested there.
- Changes to `api/gw/v1alpha1` go through `make gen`, and the generated Go
  code is committed.
- Write comments that explain why, not what.

## License

By contributing you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).

## Running from source on kind

Needs Docker, [kind](https://kind.sigs.k8s.io/), kubectl, Helm, Go and Rust
(see [Build](README.md#build)). `test/conformance/run.sh` builds both images, loads
them into the kind cluster `krust-gw`, installs the chart from
`charts/krust-gateway` with those images, runs the conformance suite and
writes its report to `.kind/conformance-report.yaml`; `CONTROLLER_IMAGE`
and `PROXY_IMAGE` make it use given images instead. It only ever uses
`.kind/kubeconfig`, never your default kubeconfig. Once it has run,
`deploy/kind/smoke.yaml` works there as in step 3 of [Install](README.md#install).
