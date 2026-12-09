# Benchmark

`test/bench/run.sh` measures the data plane of one Gateway API
implementation on a kind cluster: how many requests a proxy with 2 CPUs
forwards, how long they take, how much CPU each costs, and how fast a new
HTTPRoute starts serving. It runs the same workload against krust-gateway
and, for comparison, Envoy Gateway.

Read the numbers as "this proxy, on this machine, with this workload". They
come from one small machine and were measured by this project's author; the
script is there so anyone can measure their own.

## Setup

- One kind node. The proxy, the backend (nginx returning a 3-byte body;
  fortio's ping server for gRPC) and the load generator
  ([fortio](https://fortio.org)) are each limited to 2 CPUs and get CPUs of
  their own from the kubelet's static CPU manager, a whole core (both
  hyperthreads) each. The rest of the cluster, and the node's containerd
  and kubelet, share the remaining core.
- One Gateway with an HTTP, an HTTPS and a gRPC listener, one HTTPRoute and
  one GRPCRoute to the backend. The load generator reaches the Gateway
  through its ClusterIP Service, as a client in the cluster would.
- Both implementations run as their charts install them, with one proxy
  replica and 2 CPUs / 1Gi. Envoy's worker threads are set to 2 to match
  the limit (it defaults to the node's CPUs); krust-gateway sizes its
  threads from the limit itself. Both write an access log line per request.
- 64 connections (16 for the 1 MiB bodies). Every load runs 5 times for
  15 s; the table has the median of each number.

| Run | What it shows |
| --- | --- |
| HTTP, keep-alive, max rate | Throughput of 2 CPUs, and CPU per request. |
| HTTP, keep-alive, 5,000 requests/s | Latency when the proxy is not saturated. |
| HTTPS, keep-alive, max rate | The same with TLS terminated by the proxy. |
| HTTP, new connection per request | Cost of accepting a connection. |
| HTTP/2 over TLS | HTTP/2 from the client, HTTP/1.1 to the backend. |
| 1 MiB responses, 1 MiB requests | Cost of moving bodies. The backend reads the whole request before it answers. |
| gRPC unary | fortio's ping through a GRPCRoute: HTTP/2 on both sides. |
| HTTP, one of 1,000 routes | The first run again after 1,000 more HTTPRoutes, each with its own hostname, to one in the middle. |
| Directly to the backend | The ceiling: what the load generator and backend do without a proxy. |
| New HTTPRoute | Time from `kubectl apply` until its path answers 200, polled every 50 ms, 10 routes. Measured again with the 1,000 routes in place. |
| Last of 1,000 routes | Time from `kubectl apply` of all 1,000 returning until the last one answers 200. |
| Long run | 10 minutes at 5,000 requests/s, the proxy's memory sampled every 30 s. |

"Proxy CPU per request" is the proxy container's CPU time (cgroup
`usage_usec`) during a run, divided by its requests.

## Results

2026-12-05, AMD Ryzen 5 PRO 2400GE (4 cores, 8 threads), 14 GB, Linux 6.5,
kind v0.33.0 (Kubernetes v1.37.0), Gateway API v1.7.0. The project was
called pingora-gateway up to 0.2.3, and those are the versions measured
here. 0.2.3 is 0.2.2 with the [buffered access log](#what-was-tuned); it
was measured as a local build of its source, just before the release.
0.2.2 is the published images.

0.4.0 was measured the same way on 2026-12-06, as a local build of its
source just before the release. From this version the proxy adds
`X-Forwarded-For`, `X-Forwarded-Proto` and `X-Request-Id` to every request,
as Envoy Gateway does; 0.2.3 and 0.2.2 sent a request on with the headers
it came with.

0.4.1, which limits what a client connection may cost, was measured the
same way on 2026-12-07 and is not in the table: no run was slower than
0.4.0's (HTTP with keep-alive 18,341 requests/s at 109 µs of CPU per
request, HTTPS 16,418, a new connection per request 9,885), and its
memory was the same within 7 MiB.

0.5.0, which gives up requests on which nothing moves, was measured the
same way on 2026-12-07 and is not in the table either. It serves 1 to 5%
fewer requests a second than 0.4.1 (HTTP with keep-alive 18,012 at 111 µs
of CPU per request, HTTPS 15,701, a new connection per request 9,605,
gRPC 8,541 against 8,835): the limit on a silent backend sets a timer for
every request, which alone measured 5 µs of CPU per request, and
`GW_STREAM_IDLE_SECONDS=0` takes away with the limit. Its memory is
lower: 47 MiB after the first six runs against 59, and 73 MiB with 1,000
routes against 104.

0.6.0, which normalizes request paths as Envoy Gateway does, was measured
the same way on 2026-12-09, next to 0.5.0's published images measured the
same day, and is not in the table either. Its requests a second are within
about 2% of 0.5.0's in every run (HTTP with keep-alive 17,749 against
17,696, at 112 µs of CPU per request against 113; HTTPS 15,335 against
15,553; a new connection per request 9,720 against 9,700; gRPC 8,544
against 8,471), and so is its memory: 56 MiB after the first six runs
against 59, and 86 MiB with 1,000 routes for both. 1 MiB uploads took
2,401 µs of CPU each against 2,248, at about the same rate; the path is
looked at once per request, before any of the body. That day 0.5.0 took
12 MiB more after the first six runs than on 2026-12-07: memory moved
more between the two days than between the two versions.

| | krust-gateway 0.4.0 | krust-gateway 0.2.3 | krust-gateway 0.2.2 | Envoy Gateway v1.10.0 |
|---|---|---|---|---|
| **HTTP, keep-alive, max rate** | | | | |
| requests/s | 17,463 | 18,979 | 16,957 | 10,483 |
| p50 latency | 3.65 ms | 3.33 ms | 3.71 ms | 6.14 ms |
| p99 latency | 5.88 ms | 5.37 ms | 5.92 ms | 9.27 ms |
| p99.9 latency | 8.49 ms | 10.95 ms | 12.24 ms | 12.56 ms |
| proxy CPU per request | 114 µs | 105 µs | 114 µs | 191 µs |
| **HTTP, keep-alive, 5,000 requests/s** | | | | |
| p50 latency | 0.57 ms | 0.57 ms | 0.57 ms | 0.62 ms |
| p99 latency | 1.00 ms | 1.00 ms | 1.00 ms | 2.96 ms |
| p99.9 latency | 10.34 ms | 3.54 ms | 4.68 ms | 12.00 ms |
| proxy CPU per request | 140 µs | 130 µs | 142 µs | 191 µs |
| **HTTPS (TLS terminated), keep-alive, max rate** | | | | |
| requests/s | 15,183 | 16,404 | 14,697 | 10,043 |
| p50 latency | 4.14 ms | 3.89 ms | 4.20 ms | 6.35 ms |
| p99 latency | 6.78 ms | 6.14 ms | 6.83 ms | 8.81 ms |
| p99.9 latency | 13.85 ms | 14.96 ms | 13.58 ms | 19.12 ms |
| proxy CPU per request | 131 µs | 122 µs | 131 µs | 200 µs |
| **HTTP, new connection per request, max rate** | | | | |
| requests/s | 9,544 | 9,595 | 9,216 | 5,940 |
| p50 latency | 6.55 ms | 6.42 ms | 6.54 ms | 10.72 ms |
| p99 latency | 12.35 ms | 13.85 ms | 13.87 ms | 24.08 ms |
| p99.9 latency | 15.93 ms | 20.84 ms | 27.46 ms | 27.95 ms |
| proxy CPU per request | 206 µs | 196 µs | 205 µs | 330 µs |
| **HTTP/2 over TLS, max rate** | | | | |
| requests/s | 13,481 | 14,544 | 13,198 | 8,675 |
| p50 latency | 4.64 ms | 4.31 ms | 4.61 ms | 7.29 ms |
| p99 latency | 9.52 ms | 9.15 ms | 9.82 ms | 10.95 ms |
| p99.9 latency | 16.98 ms | 13.11 ms | 24.35 ms | 15.14 ms |
| proxy CPU per request | 146 µs | 135 µs | 144 µs | 232 µs |
| **1 MiB responses, 16 connections** | | | | |
| requests/s | 882 | 893 | 897 | 706 |
| p50 latency | 18.34 ms | 17.94 ms | 17.92 ms | 22.62 ms |
| p99 latency | 31.26 ms | 31.81 ms | 32.19 ms | 30.37 ms |
| p99.9 latency | 36.94 ms | 38.43 ms | 46.01 ms | 50.57 ms |
| proxy CPU per request | 2,264 µs | 2,234 µs | 2,220 µs | 2,815 µs |
| **1 MiB requests, 16 connections** | | | | |
| requests/s | 824 | 799 | 813 | 700 |
| p50 latency | 19.83 ms | 19.58 ms | 20.16 ms | 22.83 ms |
| p99 latency | 37.41 ms | 41.15 ms | 37.93 ms | 37.81 ms |
| p99.9 latency | 50.94 ms | 73.35 ms | 47.42 ms | 53.42 ms |
| proxy CPU per request | 2,298 µs | 2,408 µs | 2,300 µs | 2,811 µs |
| **gRPC unary, max rate** | | | | |
| requests/s | 8,388 | 9,401 | 8,431 | 7,458 |
| p50 latency | 7.51 ms | 6.68 ms | 7.13 ms | 8.41 ms |
| p99 latency | 14.92 ms | 13.49 ms | 14.78 ms | 15.14 ms |
| p99.9 latency | 26.23 ms | 19.54 ms | 141.95 ms | 25.54 ms |
| proxy CPU per request | 234 µs | 208 µs | 220 µs | 265 µs |
| **HTTP, keep-alive, max rate, one of 1,000 routes** | | | | |
| requests/s | 16,894 | 18,484 | 16,481 | 9,995 |
| p50 latency | 3.77 ms | 3.43 ms | 3.81 ms | 6.40 ms |
| p99 latency | 5.94 ms | 5.63 ms | 5.99 ms | 9.21 ms |
| p99.9 latency | 10.07 ms | 8.09 ms | 14.63 ms | 14.79 ms |
| proxy CPU per request | 117 µs | 108 µs | 117 µs | 200 µs |
| **Other** | | | | |
| proxy memory after the first six runs | 52 MiB | 47 MiB | 43 MiB | 23 MiB |
| proxy memory over 10 minutes at 5,000 requests/s | 69 → 65 MiB | 58 → 56 MiB | 47 → 51 MiB | 25 → 26 MiB |
| proxy memory with 1,000 routes | 109 MiB | 90 MiB | 77 MiB | 95 MiB |
| new HTTPRoute serving, median (max) | 200 ms (240 ms) | 180 ms (210 ms) | 180 ms (220 ms) | 200 ms (260 ms) |
| the same with 1,000 routes | 330 ms (1,130 ms) | 290 ms (650 ms) | 290 ms (380 ms) | 490 ms (1,550 ms) |
| last of 1,000 routes serving, after `kubectl apply` returned | 150 ms | 130 ms | 150 ms | 880 ms |

No run had a failed request, and the 10 minute run had none in 3.0 million.
Directly to the backend, the load generator reached about 101,000
requests/s with keep-alive, 11,100 with a new connection per request,
23,400 with HTTP/2 (h2c), 2,400 with 1 MiB responses, 1,300 with 1 MiB
requests and 25,000 with gRPC, in all four measurements.

## What to make of it

- **Throughput and CPU per request are the solid numbers.** Between the 5
  repetitions of a run the request rate varied by 1 to 11%.
- **Three headers cost 8% of the throughput of a small request.** 0.4.0
  forwards 17,500 requests/s where 0.2.3 did 19,000, at 114 µs of CPU for
  a request instead of 105: the price of `X-Forwarded-For`,
  `X-Forwarded-Proto` and `X-Request-Id`. The load generator's request has
  two headers, so the proxy now handles more than twice as many; a
  request with the 10 to 20 headers a browser sends pays the same 9 µs,
  which is less of its total. Latency below saturation and the runs with
  1 MiB bodies did not change.
- **Read the p99.9 values with care.** The machine also ran another
  Kubernetes cluster during the measurement. The static CPU manager keeps
  the kind cluster's own pods off the measured CPUs, but not the machine's
  other processes, and a scheduling trace showed them taking a measured CPU
  for some milliseconds a few times a minute. At 5,000 requests/s that
  moved one run's p99.9 anywhere between 2 and 100 ms, for the same proxy.
  The medians above still carry some of it: 0.4.0's 10 ms at 5,000
  requests/s was 2.1 and 2.6 ms in two shorter measurements of the same
  code. The one p99.9 that is the
  proxy's own doing is 0.2.2's 142 ms with gRPC; see
  [the access log](#what-was-tuned) below.
- **Most of a request's CPU is not the proxy's code.** A profile of
  krust-gateway at the maximum rate has 46% of the proxy's CPU time in
  the kernel (the pod network: veth, conntrack, packet filtering), about
  40% in Pingora, tokio, the allocator and the HTTP parser, and about 5%
  in this project's routing and filters. A different CNI or node moves
  every number here.
- **Large bodies cost the same in both.** A 1 MiB body takes 2.2 to 2.8 ms
  of proxy CPU either way, most of it copying in the kernel, and the two
  proxies are 15 to 25% apart in requests/s instead of 60 to 80%. What a
  proxy does per request matters less the bigger the request.
- **The number of routes does not slow requests down.** With 1,000 more
  HTTPRoutes, a request to one of them costs 3% more CPU than with a single
  route. Each 1,000 routes cost the krust-gateway proxy about 35 to
  45 MiB, and a new route takes about 0.1 s longer to serve.
- **Memory stays flat under steady load.** Over 10 minutes and 3 million
  requests the proxy's memory moved by a few MiB up or down and did not
  keep growing. With one route krust-gateway uses about twice Envoy's
  memory, which is mimalloc's per-thread caches (see below); with 1,000
  routes the two are within 15 MiB of each other. Its memory also differs by about 10 MiB
  between measurements of one build (0.2.2 had 41 to 53 MiB after the
  first six runs), so 0.2.3 and 0.2.2 do not differ in memory: a second,
  shorter measurement of both had them the other way round. 0.4.0 was 5
  to 19 MiB above 0.2.3 here, and 39 to 55 MiB after the first six runs
  in other measurements of it and of 0.3.0; how much of that is the
  release's and how much the measurement's is not known.
- **Some ceilings are close.** The backend and load generator do five
  times the rate of the fastest keep-alive run, so they are not what is
  measured there. With a new connection per request they reach 11,100
  requests/s on their own, and with 1 MiB requests 1,300, not far above
  what goes through the proxies, so those runs may understate the faster
  proxy.
- **HTTP/2 and gRPC numbers are the load generator's too.** fortio uses
  Go's HTTP/2 client for them, which is slower than its own HTTP/1.1
  client: compare these runs between the proxies, not with the HTTP/1.1
  runs.
- **This is still a narrow workload.** No filters, one backend pod, 2
  CPUs, a pod network on one node. WebSocket, many backends, and TLS to
  the backend are not covered.
- **Envoy Gateway is not Envoy at its best**, only Envoy Gateway as
  installed by its chart with the thread count matched. Its proxy is
  configured for much more than this test uses.

## What was tuned

A profile of v0.2.1 pointed at two things that cost nothing to change.
With them, v0.2.2 forwards 17,000 requests/s at 114 µs of CPU each where
v0.2.1, measured the same way, did 14,500 at 134 µs.

- **Allocator.** 14% of the proxy's CPU time was in glibc's malloc and
  free, part of it waiting for locks: Pingora moves requests between
  worker threads, so memory is often freed on another thread than the one
  that allocated it. The proxy now uses mimalloc. That is +8% requests/s,
  and costs about 20 MiB of memory: mimalloc keeps freed memory per thread.
- **Link-time optimization.** A request passes through Pingora, tokio,
  the HTTP crates and this project's crates; with `lto = "fat"` and one
  codegen unit the compiler optimizes across them. Another +10%. The
  release build takes longer.

The gRPC run then showed a third, changed in v0.2.3:

- **Access log.** Up to 0.2.2 a request wrote its access log line to
  stdout itself. Stdout is a pipe to the container runtime, and when the
  runtime reads it late, the write blocks: a packet capture and a
  scheduling trace of the gRPC run showed both worker threads asleep in
  that write for 50 to 390 ms, a few times a minute, with every request
  waiting. (In this setup the runtime shares one core with the rest of the
  cluster, which makes it late more often than usual; a busy node or a
  log rotation does the same.) Requests now only append their line to a
  queue, and a thread of its own writes the queue to stdout every 10 ms.
  gRPC's p99.9 went from 142 to 20 ms, and with one `write` per batch
  instead of one per request, throughput went up 4 to 12% in the runs
  with small bodies. If nothing reads stdout at all, the proxy keeps
  serving, keeps at most 4 MiB of lines and counts the ones it drops in
  `gw_access_log_dropped_total`. A proxy that is killed, rather than shut
  down, can lose its last 10 ms of lines.

An earlier attempt at this woke the writing thread for every line, and was
4% slower than writing on the request path. Waking it once per batch is
what makes it cheaper.

## Run it

Needs docker, kind, kubectl, helm, python3, and a machine with 8 CPUs.

```sh
test/bench/run.sh krust-gateway   # the release in KRUST_VERSION (0.3.0 or later)
test/bench/run.sh envoy-gateway    # Envoy Gateway in EG_VERSION
test/bench/report.py .bench/krust-gateway.json .bench/envoy-gateway.json
```

To measure a checkout instead of a release, build its proxy image and pass
it:

```sh
docker build -f build/proxy.Dockerfile -t krust-gateway-proxy:next .
PROXY_IMAGE=krust-gateway-proxy:next test/bench/run.sh krust-gateway
```

Each run takes about 35 minutes and deletes its cluster afterwards (`SOAK=0
ROUTES=0` skips the long run and the 1,000 routes). If the
machine runs anything else, keep it off the measured CPUs for the duration
(the script prints which they are), for example with systemd's
`AllowedCPUs=` on the other services, or expect the tail latencies to
carry it.
