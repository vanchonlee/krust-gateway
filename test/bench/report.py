#!/usr/bin/env python3
"""Prints the results of test/bench/run.sh side by side, as Markdown.

    test/bench/report.py .bench/pingora.json .bench/envoy-gateway.json
"""
import json
import sys

RUNS = [
    ("http-max", "HTTP, keep-alive, max rate"),
    ("http-rate", "HTTP, keep-alive, fixed rate"),
    ("https-max", "HTTPS (TLS terminated), keep-alive, max rate"),
    ("http-new-connections", "HTTP, new connection per request, max rate"),
]


def main(paths):
    results = [json.load(open(p)) for p in paths]
    names = [f'{r["implementation"]} {r["version"]}' for r in results]
    runs = [{run["name"]: run for run in r["runs"]} for r in results]

    print("| | " + " | ".join(names) + " |")
    print("|---|" + "---|" * len(names))
    for key, title in RUNS:
        print(f"| **{title}** |" + " |" * len(names))
        for label, field, fmt in [
            ("requests/s", "qps", "{:,.0f}"),
            ("p50 latency", "p50_ms", "{:.2f} ms"),
            ("p99 latency", "p99_ms", "{:.2f} ms"),
            ("p99.9 latency", "p999_ms", "{:.2f} ms"),
            ("proxy CPU per request", "proxy_cpu_us", "{:.0f} µs"),
            ("non-200 responses", "errors", "{}"),
        ]:
            cells = [fmt.format(r[key][field]) if key in r else "" for r in runs]
            print(f"| {label} | " + " | ".join(cells) + " |")
    print("| **Other** |" + " |" * len(names))
    print("| proxy memory after the runs | " + " | ".join(f'{r["proxy_memory_mib"]} MiB' for r in results) + " |")
    print("| new HTTPRoute serving, median (max) | " + " | ".join(
        f'{r["route_propagation_ms"]["median"]} ms ({r["route_propagation_ms"]["max"]} ms)' for r in results) + " |")
    print()
    print("Directly to the backend, without a proxy (the ceiling of this setup):")
    print()
    for r, name in zip(runs, names):
        d, n = r.get("direct-max"), r.get("direct-new-connections")
        if d and n:
            print(f"- in the {name} run: {d['qps']:,.0f} requests/s keep-alive, "
                  f"{n['qps']:,.0f} requests/s with a new connection per request")


if __name__ == "__main__":
    main(sys.argv[1:])
