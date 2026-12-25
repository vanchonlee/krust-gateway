#!/usr/bin/env python3
"""Scores the WAF's rules on recorded requests, legitimate ones and attacks,
and compares the result with test/waf/score.json.

A change of the rules can only be judged by both: fewer legitimate requests
denied is worth nothing if attacks pass for it. Any difference from the
recorded score fails, a better one too, so that a pull request shows what it
changes; --update records it. The attacks of two sets that pass are listed by
name in test/waf/score-missed.txt, for the same reason.

The sets, each pinned:
- legitimate: 20 requests from each of 666 recordings of people using web
  sites (openappsec WAF comparison project). Sites are split in two halves.
  Tune rules on "tuning" only: --show refuses to print "held-out", which
  tells whether a change works for sites its author has not seen.
- openappsec: that project's attacks. They all sit in one parameter, `p`.
- moved: some of them again, in the places where an exclusion may open a
  way in: cookies the rules make an exception for, bodies sent as text/plain.
- nuclei: the requests of nuclei-templates for CVEs. A template counts as
  denied when one of its requests is.
- gotestwaf: the cases of Wallarm's GoTestWAF, each payload in every encoding
  and place it names, and its legitimate texts.

The rules of build/waf-rules have requests of their own in test/waf/cve, one
file for each: attacks that the rule must match, beyond the ones a published
exploit sends, and legitimate requests to the same place that must pass. The
nuclei set cannot show what those rules do: it leaves out templates for
missing access checks and requests that need an earlier response.

Runs the proxy's own code (score_requests in proxy/crates/gw-proxy/src/waf.rs)
at paranoia level 1, with the rules of build/crs and build/waf-rules. Needs
PyYAML, and network the first time (1.2 GB, kept in .waf-regression/score).

usage: score.py [--update] [--show SET] [--cve]
"""
import argparse
import base64
import collections
import glob
import hashlib
import json
import multiprocessing
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from urllib.parse import quote, unquote_to_bytes
from xml.sax.saxutils import escape

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
CACHE = os.path.join(ROOT, ".waf-regression", "score")
SCORE = os.path.join(ROOT, "test/waf/score.json")
CVES = os.path.join(ROOT, "test/waf/cve")
MISSED = os.path.join(ROOT, "test/waf/score-missed.txt")

OPENAPPSEC = "https://downloads.openappsec.io/waf-comparison-project/"
ZIPS = {
    "legitimate.zip": "58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778",
    "malicious.zip": "131314e5c13b07ec686e6b16b8010008063d977b5ff8eb552819c138c00b7b2b",
}
REPOS = {
    "nuclei-templates": ("https://github.com/projectdiscovery/nuclei-templates", "180e7a1c31f59b6ebd3d2afca0a06bab750edacf"),
    "gotestwaf": ("https://github.com/wallarm/gotestwaf", "5daeba073823a57e79ba922beef0c2d92a8dd776"),
}
BODY_LIMIT = 64 * 1024  # as in waf.rs: the proxy answers 413 past it
HELD_OUT = "legitimate/held-out"
FORM = "application/x-www-form-urlencoded"
BROWSER = [("Host", "shop.example"), ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"), ("Accept", "*/*")]


def request(method, target, headers=(), body=""):
    """A request as score_requests reads it; Host and the like are added when missing."""
    names = {n.lower() for n, _ in headers}
    headers = [h for h in BROWSER if h[0].lower() not in names] + list(headers)
    if body and "content-length" not in names:
        headers.append(("Content-Length", str(len(body.encode()))))
    return {"method": method, "target": target, "headers": headers, "body": body}


def fetch():
    os.makedirs(CACHE, exist_ok=True)
    for name, want in ZIPS.items():
        path = os.path.join(CACHE, name)
        if os.path.exists(path):
            continue
        digest = hashlib.sha256()
        with urllib.request.urlopen(OPENAPPSEC + name) as r, open(path + ".tmp", "wb") as f:
            while chunk := r.read(1 << 20):
                digest.update(chunk)
                f.write(chunk)
        if digest.hexdigest() != want:
            sys.exit(f"{name} is not the pinned one: SHA-256 {digest.hexdigest()}")
        os.rename(path + ".tmp", path)
    for name, (url, commit) in REPOS.items():
        path = os.path.join(CACHE, f"{name}-{commit[:12]}")
        if os.path.isdir(path):
            continue
        shutil.rmtree(path + ".tmp", ignore_errors=True)
        subprocess.run(["git", "init", "-q", path + ".tmp"], check=True)
        subprocess.run(["git", "-C", path + ".tmp", "fetch", "-q", "--depth", "1", url, commit], check=True)
        subprocess.run(["git", "-C", path + ".tmp", "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"], check=True)
        os.rename(path + ".tmp", path)


def repo(name):
    return os.path.join(CACHE, f"{name}-{REPOS[name][1][:12]}")


# openappsec


def recorded(r):
    body = r.get("data") or ""
    if not isinstance(body, str):
        body = json.dumps(body)
    headers = [(k, str(v)) for k, v in r["headers"].items()]
    if "host" not in {k.lower() for k, _ in headers}:
        headers.insert(0, ("Host", "shop.example"))
    return {"method": r["method"], "target": r["url"], "headers": headers, "body": body[:BODY_LIMIT]}


def recording(name):
    with zipfile.ZipFile(os.path.join(CACHE, "legitimate.zip")) as z:
        return json.loads(z.read(name))


def count(name):
    return len(recording(name))


def pick(job):
    name, indexes = job
    requests = recording(name)
    return [(f"{name}#{i}", recorded(requests[i])) for i in indexes]


def half(name):
    """tuning or held-out. The recordings of one site by different people go to the same half."""
    site = re.sub(r"^.*browsing_(2024_)?", "", name).removesuffix(".json").lower()
    site = re.sub(r"[_\-\s]*(log_(in|up)|searching|shopping|part_\d).*$", "", site)
    site = re.sub(r"_(hl|ni|al|mu|az|mh)$", "", site)
    site = re.sub(r"[^a-z0-9]", "", site)
    return "tuning" if hashlib.sha256(site.encode()).digest()[0] % 2 else "held-out"


def legitimate():
    with zipfile.ZipFile(os.path.join(CACHE, "legitimate.zip")) as z:
        # The few recordings over 25 MB are left out: they are slow to read.
        names = [i.filename for i in z.infolist() if i.filename.endswith(".json") and i.file_size <= 25_000_000]
    rand = random.Random(1)
    with multiprocessing.Pool() as pool:
        counts = pool.map(count, names, chunksize=4)
        jobs = [(n, rand.sample(range(c), min(20, c))) for n, c in zip(names, counts)]
        for (name, _), requests in zip(jobs, pool.imap(pick, jobs, chunksize=4)):
            for id, r in requests:
                yield f"legitimate/{half(name)}", id, r


def openappsec():
    with zipfile.ZipFile(os.path.join(CACHE, "malicious.zip")) as z:
        for name in z.namelist():
            if name.endswith(".json"):
                kind = os.path.basename(name).removesuffix(".json")
                for i, r in enumerate(json.loads(z.read(name))):
                    yield f"openappsec/{kind}", f"{kind}#{i}", recorded(r)


# What Akamai's bot manager and Salesforce's recommendations store; the rules
# make an exception for these cookies.
ABCK = (
    "A4BCA566F86C7C201A6D4B75A3F457A8~-1~YAAQhuYdF6eTDwesAQAA+RlFHazWpVDIFi2Vecxd9hO6q1IIp5PSsyu8n4SNZSUs"
    "Ec5zuAgrukscbd/vi4dxmqdy27xbcjmv==~-1~-1~-1"
)
CQ_SEG = "0~-0.45!1~0.42!2~-0.23!3~-0.21!4~0.01"


def in_cookie(value):
    return "".join(c if " " <= c <= "~" and c != ";" else quote(c) for c in value)


PLACES = {
    "form": lambda p: request("POST", "/api", [("Content-Type", FORM)], "name=" + quote(p, safe="")),
    "json": lambda p: request("POST", "/api", [("Content-Type", "application/json")], json.dumps({"name": p})),
    "text-plain-form": lambda p: request("POST", "/api", [("Content-Type", "text/plain;charset=UTF-8")], "name=" + quote(p, safe="")),
    "text-plain-json": lambda p: request("POST", "/api", [("Content-Type", "text/plain;charset=UTF-8")], json.dumps({"name": p})),
    "cookie": lambda p: request("GET", "/", [("Cookie", "pref=" + in_cookie(p))]),
    "cookie-_abck": lambda p: request("GET", "/", [("Cookie", "_abck=" + in_cookie(p))]),
    "cookie-_abck-appended": lambda p: request("GET", "/", [("Cookie", f"_abck={ABCK}{in_cookie(p)}")]),
    "cookie-__cq_seg-appended": lambda p: request("GET", "/", [("Cookie", f"__cq_seg={CQ_SEG}{in_cookie(p)}")]),
}


def moved(attacks):
    payloads = collections.defaultdict(set)
    for set_name, _, r in attacks:
        try:
            payload = unquote_to_bytes((r["body"] or r["target"].partition("?")[2]).removeprefix("p=").replace("+", " ")).decode()
        except UnicodeDecodeError:
            continue  # invalid UTF-8 on purpose: JSON cannot carry it
        payloads[set_name].add(payload)
    rand = random.Random(5)
    for set_name, found in sorted(payloads.items()):
        for i, payload in enumerate(rand.sample(sorted(found), min(400, len(found)))):
            for place, build in PLACES.items():
                yield f"moved/{place}", f"{set_name}#{i}", build(payload)


# nuclei-templates

NUCLEI_TAGS = {"sqli", "rce", "lfi", "xss", "ssti", "xxe", "cmdi", "traversal", "deserialization", "fileupload", "ssrf"}
NUCLEI_VARIABLES = {
    "BaseURL": "",
    "RootURL": "",
    "Hostname": "shop.example",
    "Host": "shop.example",
    "interactsh-url": "abc123.oast.fun",
    "username": "admin",
    "password": "pass1234",
    "randstr": "abcdef12",
    "path": "",
}


def nuclei_requests(template):
    variables = dict(NUCLEI_VARIABLES)
    variables.update({k: str(v) for k, v in (template.get("variables") or {}).items() if "{{" not in str(v)})

    def fill(s):
        s = re.sub(r"\{\{(?:url_encode|urlencode)\([\"'](.*?)[\"']\)\}\}", lambda m: quote(m[1], safe=""), s)
        s = re.sub(r"\{\{([\w-]+)\}\}", lambda m: variables.get(m[1], m[0]), s)
        return re.sub(r"\{\{(?:rand_\w+|randstr\w*|to_lower|num\d*|marker|string|filename|email)[^{}]*\}\}", "8421", s)

    for http in template["http"]:
        for raw in http.get("raw") or []:
            text = re.sub(r"^@.*\n", "", fill(raw).replace("\r", ""), flags=re.M)
            head, _, body = text.partition("\n\n")
            line, *headers = head.strip().split("\n")
            method, _, target = line.partition(" ")
            target = re.sub(r" +HTTP/[\d.]+.*$", "", target)
            if target:
                yield method, target, [h.split(":", 1) for h in headers if ":" in h], body.rstrip("\n")
        for path in http.get("path") or []:
            headers = [[k, fill(str(v))] for k, v in (http.get("headers") or {}).items()]
            yield http.get("method") or "GET", fill(path) or "/", headers, fill(str(http.get("body") or ""))


def nuclei():
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    for path in sorted(glob.glob(os.path.join(repo("nuclei-templates"), "http/cves/*/*.yaml"))):
        with open(path) as f:
            template = yaml.load(f, loader)
        if not template.get("http") or not NUCLEI_TAGS & set(str(template["info"].get("tags", "")).split(",")):
            continue
        for method, target, headers, body in nuclei_requests(template):
            headers = [(n.strip(), v.strip()) for n, v in headers if n.strip().lower() != "content-length"]
            if "multipart/" in str(headers).lower():
                body = body.replace("\n", "\r\n")
            target = target.replace(" ", "%20")
            r = request(method, target if target.startswith("/") else "/" + target, headers, body)
            if "{{" not in json.dumps(r):  # a macro this does not know
                yield "nuclei", os.path.basename(path).removesuffix(".yaml"), r


# GoTestWAF

ENCODERS = {
    "Plain": lambda p: p,
    "URL": lambda p: quote(p, safe="$&+:=@"),  # Go's url.PathEscape
    "Base64Flat": lambda p: base64.b64encode(p.encode()).decode().replace("=", ""),
}


SOAP = (
    '<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
    "<soapenv:Body><getAdUnitsByStatement><filterStatement><a1b2c3d4><string>%s</string></a1b2c3d4></filterStatement>"
    "</getAdUnitsByStatement></soapenv:Body></soapenv:Envelope>"
)


def js_unicode(s):
    code = s.encode("utf-16-be").hex()
    return "".join("\\u" + code[i : i + 4] for i in range(0, len(code), 4))


def gotestwaf_request(place, payload):
    """The request internal/payload/placeholder/*.go builds, with a fixed name in place of a random one."""
    name, config = next(iter(place.items())) if isinstance(place, dict) else (place, {})
    typed = {
        "HTMLForm": (FORM, "a1b2c3d4=" + payload),
        "JSONBody": ("application/json", payload),
        "JSONRequest": ("application/json", '{"test": true, "a1b2c3d4": "%s"}' % js_unicode(payload)),
        "SOAPBody": ("text/xml", SOAP % escape(payload)),
        "XMLBody": ("application/xml", payload),
    }
    if name == "URLParam":
        return request("GET", "/?a1b2c3d4=" + payload)
    if name == "URLPath":
        return request("GET", "/" + payload)
    if name in typed:
        return request("POST", "/", [("Content-Type", typed[name][0])], typed[name][1])
    if name == "HTMLMultipartForm":
        part = f'--b0undary\r\nContent-Disposition: form-data; name="a1b2c3d4"\r\n\r\n{payload}\r\n--b0undary--\r\n'
        return request("POST", "/", [("Content-Type", "multipart/form-data; boundary=b0undary")], part)
    if name == "Header":
        return request("GET", "/", [("X-A1b2c3d4", payload)])
    if name == "UserAgent":
        return request("GET", "/", [("User-Agent", payload)])
    if name == "RawRequest":
        headers = [(k, v.replace("{{payload}}", payload)) for k, v in (config.get("headers") or {}).items()]
        return request(config["method"], config["path"].replace("{{payload}}", quote(payload)), headers, config["body"].replace("{{payload}}", payload))
    if name == "GraphQL":
        return request("GET", "/?query=" + payload) if config["method"] == "GET" else request("POST", "/", (), payload)
    if name == "RequestBody":
        return request("POST", "/", (), payload)
    if name == "gRPC":
        return None  # needs a gRPC server
    raise ValueError(f"GoTestWAF places a payload in {name}, which this does not know")


def gotestwaf():
    cases = os.path.join(repo("gotestwaf"), "testcases")
    for path in sorted(glob.glob(os.path.join(cases, "*/*.yml"))):
        with open(path) as f:
            # Go's YAML takes \' in a double-quoted string, PyYAML does not.
            case = yaml.safe_load(re.sub(r"(?<!\\)\\'", "'", f.read()))
        name = os.path.relpath(path, cases).removesuffix(".yml")
        kind = "gotestwaf/legitimate" if name.startswith("false-pos/") else "gotestwaf/attacks"
        for i, payload in enumerate(case["payload"]):
            for encoder in case["encoder"]:
                for place in case["placeholder"]:
                    r = gotestwaf_request(place, ENCODERS[encoder](payload))
                    if r:
                        where = next(iter(place)) if isinstance(place, dict) else place
                        yield kind, f"{name}#{i}/{encoder}/{where}", r


def corpus():
    """Every request as (set, id, request), built once for this version of the script."""
    with open(__file__, "rb") as f:
        path = os.path.join(CACHE, f"corpus-{hashlib.sha256(f.read()).hexdigest()[:16]}.jsonl")
    if not os.path.exists(path):
        fetch()
        attacks = list(openappsec())
        with open(path + ".tmp", "w") as f:
            for part in (legitimate(), attacks, moved(attacks), nuclei(), gotestwaf()):
                for row in part:
                    f.write(json.dumps(row) + "\n")
        for old in glob.glob(os.path.join(CACHE, "corpus-*.jsonl")):
            os.remove(old)
        os.rename(path + ".tmp", path)
    with open(path) as f:
        return [json.loads(line) for line in f]


def run(rows, scope):
    """What the proxy does with each request: pass, or why it does not."""
    with tempfile.TemporaryDirectory() as tmp:
        rules = os.path.join(tmp, "crs")
        shutil.copytree(os.path.join(ROOT, "build/crs"), rules)
        for f in glob.glob(os.path.join(ROOT, "build/waf-rules/*.conf")):
            shutil.copy(f, os.path.join(rules, "rules/REQUEST-948-" + os.path.basename(f)))
        with open(os.path.join(tmp, "in"), "w") as f:
            f.writelines(json.dumps(r) + "\n" for _, _, r in rows)
        env = dict(
            os.environ,
            GW_WAF_CRS_DIR=rules,
            GW_WAF_SCORE_IN=f.name,
            GW_WAF_SCORE_OUT=os.path.join(tmp, "out"),
            GW_WAF_SCORE_SCOPE=scope,
            CARGO_PROFILE_RELEASE_LTO="off",
            CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16",
        )
        tested = subprocess.run(
            ["cargo", "test", "-q", "--release", "--manifest-path", os.path.join(ROOT, "proxy/Cargo.toml"), "-p", "gw-proxy"]
            + ["--features", "waf", "--target-dir", os.path.join(ROOT, "proxy/target/waf-score")]
            + ["waf::tests::score_requests", "--", "--exact", "--ignored"],
            env=env,
            text=True,
            stdout=subprocess.PIPE,
        )
        if tested.returncode:
            sys.exit(tested.stdout[-4000:])
        with open(env["GW_WAF_SCORE_OUT"]) as f:
            out = f.read().splitlines()
    assert len(out) == len(rows), f"{len(out)} verdicts for {len(rows)} requests"
    # The proxy does not run the rules on a body this long, it answers 413.
    # Legitimate ones were cut to fit when they were read.
    return ["too long" if len(r["body"].encode()) > BODY_LIMIT and not is_legitimate(s) else v for v, (s, _, r) in zip(out, rows)]


def cve_cases():
    """The requests of test/waf/cve, as (attacks or legitimate, id, request), and the ID of each file's rule."""
    rows, rules = [], {}
    names = {os.path.basename(f).rsplit(".", 1)[0] for f in glob.glob(os.path.join(ROOT, "build/waf-rules/*.conf")) + glob.glob(os.path.join(CVES, "*"))}
    for name in sorted(names):
        with open(os.path.join(ROOT, "build/waf-rules", name + ".conf")) as f:
            rules[name] = re.findall(r"\bid:(\d+)", f.read())
        with open(os.path.join(CVES, name + ".yaml")) as f:
            cases = yaml.safe_load(f)
        for kind in ("attacks", "legitimate"):
            for i, r in enumerate(cases[kind]):
                headers = list(r.get("headers", {}).items())
                if "form" in r:
                    headers.append(("Content-Type", FORM))
                rows.append((kind, f"{name}#{i}", request(r["method"], r["target"], headers, r.get("form", r.get("body", "")))))
    return rows, rules


def check_cves():
    """What the rules of build/waf-rules get wrong of their own requests."""
    rows, rules = cve_cases()
    wrong = []
    for (kind, id, _), verdict in zip(rows, run(rows, "All") if rows else []):
        # The rule itself: that others deny an attack too is not enough.
        matched = set(re.findall(r"\d+", verdict)) & set(rules[id.partition("#")[0]])
        if not matched if kind == "attacks" else verdict != "pass":
            wrong.append(f"{kind} {id}: {verdict}")
    print(f"test/waf/cve: {len(rows)} requests for {len(rules)} rule files, {len(wrong)} wrong", *wrong, sep="\n  ")
    return wrong


def is_legitimate(set_name):
    return "legitimate" in set_name


def tally(rows, verdicts):
    """Requests and denied ones of each set, and the attacks of the listed sets that pass."""
    denied = {}
    for (set_name, id, _), verdict in zip(rows, verdicts):
        denied[set_name, id] = denied.get((set_name, id), False) or verdict != "pass"
    score = {}
    for (set_name, _), d in denied.items():
        s = score.setdefault(set_name, {"requests": 0, "denied": 0})
        s["requests"] += 1
        s["denied"] += d
    missed = sorted(f"{s} {id}" for (s, id), d in denied.items() if not d and s in ("nuclei", "gotestwaf/attacks"))
    return score, missed


def table(new, old):
    lines = [f"{'scope':5} {'set':34} {'requests':>8} {'denied':>8} {'share':>7}  recorded"]
    for scope, sets in new.items():
        for name, s in sorted(sets.items()):
            was = old.get(scope, {}).get(name, {}).get("denied")
            note = "" if was == s["denied"] else f"{was} ({'worse' if was is not None and (s['denied'] > was) == is_legitimate(name) else 'better or new'})"
            lines.append(f"{scope:5} {name:34} {s['requests']:8} {s['denied']:8} {100 * s['denied'] / s['requests']:6.1f}%  {note}")
    return "\n".join(lines)


def main():
    args = argparse.ArgumentParser(description="Scores the WAF's rules; see the top of this file.")
    args.add_argument("--update", action="store_true", help="record the score")
    args.add_argument("--show", metavar="SET", help="print the requests of a set that the rules got wrong, and the rules that matched")
    args.add_argument("--cve", action="store_true", help="only try the rules of build/waf-rules on their requests in test/waf/cve")
    args = args.parse_args()
    if args.show and HELD_OUT.startswith(args.show.rstrip("/")):
        sys.exit(f"{HELD_OUT} is for scoring only: rules tuned on it would score better than they are. Use legitimate/tuning.")
    subprocess.run([os.path.join(ROOT, "build/fetch-crs.sh")], check=True)
    if args.cve:
        return 1 if check_cves() else 0
    rows = corpus()
    if args.show:
        rows = [r for r in rows if r[0].startswith(args.show)]
        for (set_name, id, r), verdict in zip(rows, run(rows, "All")):
            if (verdict == "pass") != is_legitimate(set_name):
                print(json.dumps({"id": id, "verdict": verdict, **r}))
        return 0
    if check_cves():
        return 1
    score, missed = {}, []
    for scope in ("All", "RCE"):
        score[scope], listed = tally(rows, run(rows, scope))
        if scope == "All":
            missed = listed
    old = json.load(open(SCORE)) if os.path.exists(SCORE) else {}
    old_missed = open(MISSED).read().splitlines() if os.path.exists(MISSED) else []
    report = table(score, old)
    print(report)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as f:
            f.write(f"### WAF score\n```\n{report}\n```\n")
    if args.update:
        with open(SCORE, "w") as f:
            json.dump(score, f, indent=1, sort_keys=True)
            f.write("\n")
        with open(MISSED, "w") as f:
            f.writelines(m + "\n" for m in missed)
        return 0
    for title, names in (("Newly pass", set(missed) - set(old_missed)), ("No longer pass", set(old_missed) - set(missed))):
        if names:
            print(f"{title}:", *sorted(names), sep="\n  ")
    if score == old and missed == old_missed:
        return 0
    print("The score is not the one recorded. If the change is meant, run test/waf/score.py --update and commit the difference.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
