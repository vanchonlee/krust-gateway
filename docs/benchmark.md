# Benchmark

`test/bench/run.sh` measures the data plane of one Gateway API
implementation on a kind cluster: how many requests a proxy with 2 CPUs
forwards, how long they take, how much CPU each costs, and how fast a new
HTTPRoute starts serving. It runs the same workload against pingora-gateway
and, for comparison, Envoy Gateway.

Read the numbers as "this proxy, on this machine, with this workload". They
come from one small machine and were measured by this project's author; the
script is there so anyone can measure their own.

## Setup

- One kind node. The proxy, the backend (nginx returning a 3-byte body) and
  the load generator ([fortio](https://fortio.org)) are each limited to 2
  CPUs and get CPUs of their own from the kubelet's static CPU manager, a
  whole core (both hyperthreads) each. The rest of the cluster, and the
  node's containerd and kubelet, share the remaining core.
- One Gateway with an HTTP and an HTTPS listener and one HTTPRoute to the
  backend. The load generator reaches the Gateway through its ClusterIP
  Service, as a client in the cluster would.
- Both implementations run as their charts install them, with one proxy
  replica and 2 CPUs / 1Gi. Envoy's worker threads are set to 2 to match
  the limit (it defaults to the node's CPUs); pingora-gateway sizes its
  threads from the limit itself. Both write an access log line per request.
- 64 connections. Every load runs 5 times for 15 s; the table has the
  median of each number.

| Run | What it shows |
| --- | --- |
| HTTP, keep-alive, max rate | Throughput of 2 CPUs, and CPU per request. |
| HTTP, keep-alive, 5,000 requests/s | Latency when the proxy is not saturated. |
| HTTPS, keep-alive, max rate | The same with TLS terminated by the proxy. |
| HTTP, new connection per request | Cost of accepting a connection. |
| Directly to the backend | The ceiling: what the load generator and backend do without a proxy. |
| New HTTPRoute | Time from `kubectl apply` until its path answers 200, polled every 50 ms, 10 routes. |

"Proxy CPU per request" is the proxy container's CPU time (cgroup
`usage_usec`) during a run, divided by its requests.

## Results

2026-12-05, AMD Ryzen 5 PRO 2400GE (4 cores, 8 threads), 14 GB, Linux 6.5,
kind v0.33.0 (Kubernetes v1.37.0), Gateway API v1.7.0. 0.2.2 is 0.2.1 with
the two changes described [below](#what-was-tuned); it was measured as a
local build of its source, just before the release. The published 0.2.2
images, measured the same way afterwards, were within 2% of it in
requests/s and CPU per request in every run (16,890 requests/s and 115 µs
with HTTP keep-alive).

| | pingora-gateway 0.2.2 | pingora-gateway 0.2.1 | Envoy Gateway v1.10.0 |
|---|---|---|---|
| **HTTP, keep-alive, max rate** | | | |
| requests/s | 17,026 | 14,536 | 10,510 |
| p50 latency | 3.73 ms | 4.32 ms | 5.99 ms |
| p99 latency | 5.94 ms | 6.95 ms | 8.33 ms |
| p99.9 latency | 9.63 ms | 14.27 ms | 14.13 ms |
| proxy CPU per request | 114 µs | 134 µs | 190 µs |
| **HTTP, keep-alive, 5,000 requests/s** | | | |
| p50 latency | 0.57 ms | 0.58 ms | 0.61 ms |
| p99 latency | 1.00 ms | 2.43 ms | 1.90 ms |
| p99.9 latency | 3.94 ms | 16.30 ms | 9.95 ms |
| proxy CPU per request | 143 µs | 155 µs | 190 µs |
| **HTTPS (TLS terminated), keep-alive, max rate** | | | |
| requests/s | 14,880 | 12,952 | 9,793 |
| p50 latency | 4.20 ms | 4.91 ms | 6.42 ms |
| p99 latency | 6.89 ms | 7.83 ms | 8.91 ms |
| p99.9 latency | 13.31 ms | 13.05 ms | 16.66 ms |
| proxy CPU per request | 131 µs | 152 µs | 205 µs |
| **HTTP, new connection per request, max rate** | | | |
| requests/s | 9,216 | 8,484 | 5,885 |
| p50 latency | 6.56 ms | 7.43 ms | 10.92 ms |
| p99 latency | 13.93 ms | 13.43 ms | 23.86 ms |
| p99.9 latency | 18.59 ms | 17.51 ms | 24.94 ms |
| proxy CPU per request | 205 µs | 228 µs | 336 µs |
| **Other** | | | |
| proxy memory after the runs | 41 MiB | 22 MiB | 23 MiB |
| new HTTPRoute serving, median (max) | 170 ms (320 ms) | 180 ms (220 ms) | 200 ms (220 ms) |

No run had a response other than 200. Directly to the backend, the load
generator reached about 102,000 requests/s with keep-alive and 11,100 with a
new connection per request, in all three runs.

## What to make of it

- **Throughput and CPU per request are the solid numbers.** Between the 5
  repetitions of a run the request rate varied by 3 to 8%.
- **Do not compare the p99.9 values.** The machine also ran another
  Kubernetes cluster during the measurement. The static CPU manager keeps
  the kind cluster's own pods off the measured CPUs, but not the machine's
  other processes, and a scheduling trace showed them taking a measured CPU
  for some milliseconds a few times a minute. At 5,000 requests/s that
  moved one run's p99.9 anywhere between 2 and 100 ms, for the same proxy.
  The medians above still carry some of it. p50 and p99 at the fixed rate
  are closer to what the proxies themselves add: about 0.6 ms and 1 to
  2.5 ms.
- **Most of a request's CPU is not the proxy's code.** A profile of
  pingora-gateway at the maximum rate has 46% of the proxy's CPU time in
  the kernel (the pod network: veth, conntrack, packet filtering), about
  40% in Pingora, tokio, the allocator and the HTTP parser, and about 5%
  in this project's routing and filters. A different CNI or node moves
  every number here.
- **The ceiling is far away with keep-alive, close without.** The backend
  and load generator do six times the rate of the fastest keep-alive run,
  so they are not what is measured there. With a new connection per
  request they reach 11,100 requests/s on their own, not far above the
  9,216 through the proxy, so that run may understate what the faster
  proxy could do.
- **This is one workload.** One route, a tiny response, no filters, one
  backend pod. Large bodies, many routes, HTTP/2 or gRPC are not covered.
- **Envoy Gateway is not Envoy at its best**, only Envoy Gateway as
  installed by its chart with the thread count matched. Its proxy is
  configured for much more than this test uses.

## What was tuned

A profile of v0.2.1 pointed at two things that cost nothing to change:

- **Allocator.** 14% of the proxy's CPU time was in glibc's malloc and
  free, part of it waiting for locks: Pingora moves requests between
  worker threads, so memory is often freed on another thread than the one
  that allocated it. The proxy now uses mimalloc. That is +8% requests/s,
  and costs about 20 MiB of memory: mimalloc keeps freed memory per thread.
- **Link-time optimization.** A request passes through Pingora, tokio,
  the HTTP crates and this project's crates; with `lto = "fat"` and one
  codegen unit the compiler optimizes across them. Another +10%. The
  release build takes longer.

Tried and dropped: writing the access log from a separate thread instead of
on the request path. It saved a `write` per request but cost more in
waking the other thread; over repeated runs it was 4% slower.

## Run it

Needs docker, kind, kubectl, helm, python3, and a machine with 8 CPUs.

```sh
test/bench/run.sh pingora          # the pingora-gateway release in PINGORA_VERSION
test/bench/run.sh envoy-gateway    # Envoy Gateway in EG_VERSION
test/bench/report.py .bench/pingora.json .bench/envoy-gateway.json
```

To measure a checkout instead of a release, build its proxy image and pass
it:

```sh
docker build -f build/proxy.Dockerfile -t pingora-gateway-proxy:next .
PROXY_IMAGE=pingora-gateway-proxy:next test/bench/run.sh pingora
```

Each run takes about 12 minutes and deletes its cluster afterwards. If the
machine runs anything else, keep it off the measured CPUs for the duration
(the script prints which they are), for example with systemd's
`AllowedCPUs=` on the other services, or expect the tail latencies to
carry it.
