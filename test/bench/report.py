#!/usr/bin/env python3
"""Prints the results of test/bench/run.sh side by side, as Markdown.

    test/bench/report.py .bench/krust-gateway.json .bench/envoy-gateway.json
"""
import json
import sys

# Each run through the proxy, its title, and the run that sends the same
# load straight to the backend.
RUNS = [
    ("http-max", "HTTP, keep-alive, max rate", "direct-max"),
    ("http-rate", "HTTP, keep-alive, fixed rate", None),
    ("https-max", "HTTPS (TLS terminated), keep-alive, max rate", None),
    ("http-new-connections", "HTTP, new connection per request, max rate", "direct-new-connections"),
    ("h2-max", "HTTP/2 over TLS, max rate", "direct-h2-max"),
    ("download-1m", "1 MiB responses, 16 connections", "direct-download-1m"),
    ("upload-1m", "1 MiB requests, 16 connections", "direct-upload-1m"),
    ("grpc-max", "gRPC unary, max rate", "direct-grpc-max"),
    ("http-max-many-routes", "HTTP, max rate, one of many routes", None),
]
FIELDS = [
    ("requests/s", "qps", "{:,.0f}"),
    ("p50 latency", "p50_ms", "{:.2f} ms"),
    ("p99 latency", "p99_ms", "{:.2f} ms"),
    ("p99.9 latency", "p999_ms", "{:.2f} ms"),
    ("proxy CPU per request", "proxy_cpu_us", "{:.0f} µs"),
    ("failed requests", "errors", "{}"),
]


def row(label, cells):
    print(f"| {label} | " + " | ".join(cells) + " |")


def main(paths):
    results = [json.load(open(p)) for p in paths]
    names = [f'{r["implementation"]} {r["version"]}' for r in results]
    runs = [{run["name"]: run for run in r["runs"]} for r in results]

    print("| | " + " | ".join(names) + " |")
    print("|---|" + "---|" * len(names))
    for key, title, direct in RUNS:
        if not any(key in r for r in runs):
            continue
        print(f"| **{title}** |" + " |" * len(names))
        for label, field, fmt in FIELDS:
            row(label, [fmt.format(r[key][field]) if key in r else "" for r in runs])
        if direct:
            row("requests/s without a proxy", [f"{r[direct]['qps']:,.0f}" if direct in r else "" for r in runs])

    print("| **Other** |" + " |" * len(names))
    row("proxy memory after the first six runs", [f'{r["proxy_memory_mib"]} MiB' for r in results])
    row("new HTTPRoute serving, median (max)",
        [f'{r["route_propagation_ms"]["median"]} ms ({r["route_propagation_ms"]["max"]} ms)' for r in results])
    if any(r.get("soak") for r in results):
        def soak(r):
            s = r.get("soak")
            if not s:
                return ""
            m = s["memory_mib"]
            return f'{m["before"]} → {m["after"]} MiB (max {m["max"]}), {s["errors"]} failed'
        row(f'proxy memory over the long run ({next(r["soak"]["duration"] for r in results if r.get("soak"))})',
            [soak(r) for r in results])
    if any(r.get("many_routes") for r in results):
        n = next(r["many_routes"]["routes"] for r in results if r.get("many_routes"))
        many = [r.get("many_routes") for r in results]
        row(f"last of {n:,} routes serving, after kubectl apply returned",
            [f'{m["serving_after_apply_ms"]} ms' if m else "" for m in many])
        row(f"proxy memory with {n:,} routes", [f'{m["proxy_memory_mib"]} MiB' if m else "" for m in many])
        row(f"new HTTPRoute serving with {n:,} routes, median (max)",
            [f'{m["route_propagation_ms"]["median"]} ms ({m["route_propagation_ms"]["max"]} ms)' if m else ""
             for m in many])


if __name__ == "__main__":
    main(sys.argv[1:])
