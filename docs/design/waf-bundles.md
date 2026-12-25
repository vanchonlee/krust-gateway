# Design: WAF rules updated while the proxy runs

Status: experimental, released in v0.8.0.

## Goal

The Core Rule Set is part of the proxy image, so a newer one, or a rule for
a CVE published this morning, took a new image and a rollout. Proxies
should take new rules while they run, without trusting whoever serves them,
and without a bad set of rules taking the routes down.

Not goals: rules written by route owners (see
[Who writes what](waf.md#who-writes-what)); updating the engine, which is
code and stays in the image.

## The bundle

One file, so that the rules and their signature cannot be fetched apart:

```
krust-waf-bundle v1
sig <Base64 of an Ed25519 signature>      (1 to 4 of these)
                                          (an empty line)
<gzip of JSON>
```

```json
{"version": "4.25.3-2", "created": 1798164000, "urgent": true,
 "files": {"VERSION": "4.25.3\n", "crs-setup.conf": "...", "rules/REQUEST-901-INITIALIZATION.conf": "..."}}
```

- The signature covers the first line and the compressed payload. The proxy
  verifies it before it decompresses or parses anything.
- **Ed25519** with keys the operator names, rather than Sigstore or an OCI
  registry: a proxy needs one small public key and no other service. Up to
  four keys and four signatures, so that a key can be replaced: add the new
  public key everywhere, sign with both, then drop the old one.
- The payload is the whole rule set, not a difference: what is in force
  follows from one file. The files are text by name, not an archive: no
  links, modes or paths to get wrong. Names are checked against a fixed
  pattern; sizes are limited to 8 MiB, and 32 MiB unpacked.
- `created` is when it was signed, and gives the order.
- Rules of one's own (`gw-waf-bundle sign -add`) become
  `rules/REQUEST-948-<name>.conf`: after the detection rules and before
  949, which compares the anomaly score. They can add to the score or deny
  by themselves.

## In the proxy

A thread of its own (`waf_bundle.rs`) fetches the URL every `pollInterval`
(give or take 10%, so that proxies do not ask together), with the last
`ETag`. The proxies fetch it rather than the controller: the controller
does not become a way to change rules, and rules stay current while it is
down. Redirects are followed.

A bundle is refused, and the rules in force stay, unless

1. one of the keys signed it;
2. it was signed after the rules in use, and not in the future (5 minutes
   for clocks that differ). A replayed old bundle does not bring an old hole
   back;
3. its Core Rule Set is not older than the image's: after an upgrade of the
   proxy a forgotten bundle would otherwise undo the image's fixes;
4. every WAF profile in use compiles with it. Otherwise their routes would
   be answered 503;
5. it does what any rules must: every `@rx` pattern compiles (the engine
   loads one that does not as a rule that never matches, which for a CVE
   rule would be a false sense of safety), a plain request passes, and a
   `UNION SELECT` in the query does not.

A refused one is looked at again at the next poll, so that a cause that
goes away needs nobody.

The profiles of a configuration are shared slots (`waf::Slot`), each
holding the profile compiled with the rules in force. On the bundle thread
new rules are first compiled for every profile, to see that they do, and
then compiled and swapped in for one after the other, one pointer a
profile, so that only one is in memory twice: compiling all of them before
the first was swapped took a proxy with 8 profiles and a limit of 256 MiB
over it. For a few seconds profiles can have different rules. Requests in
progress finish with the rules they started with. No worker thread waits. A configuration from the controller that
arrives meanwhile waits for the compiling to end (100 to 200 ms a profile).

### The trial

Rules that work can still deny requests they should not. Unless the bundle
is `urgent`, for `trialPeriod` after it was signed its rules only run next
to those in force: requests the old rules have decided go to one thread
that runs the new rules on a copy, and logs and counts the verdicts that
differ. The request does not wait. The thread rests nine times as long as
it worked, so that a trial takes at most a tenth of a core, and requests
that come while 64 wait are left out. Memory is needed for both sets: the
in-flight limit allows for it, and where all sets would take more than half
of the container's memory limit (40 MiB and 20 MiB for each), only as many
profiles as fit take part, the log says how many, and the others get the
rules untried when the trial is over. A limit of 256 MiB has
room for every profile of a Gateway with up to two, 512 MiB with up to
five, 1 GiB with all 8. A request that the old rules denied by its
headers alone is not compared, as its body was never read.

The end of the trial is reckoned from `created`, not from when a proxy saw
the bundle, so that all proxies switch at the same time and a pod that
starts later does not begin a trial of its own.

Nobody has to approve: rules are put in force when the trial is over, since
a WAF that waits for a person falls behind. Proxies do not stop a trial by
themselves when the new rules deny more, either: during an attack that a
new rule is there to stop, that is what it looks like. Alert on
`gw_waf_trial_requests_total{result="newly_denied"}`, and publish a
replacement if the denials are wrong.

### Starting

The last bundle in force is kept in the pod's `emptyDir`, and a restarted
container starts with it (its signature is checked again). A new pod waits
up to 5 seconds for its first fetch, then starts with the image's rules: a
server of bundles that is down does not stop the gateway from scaling.

## The project's bundles

`.github/workflows/waf-rules.yaml` signs the pinned Core Rule Set and the
rules in `build/waf-rules` when either changes on `main`, and uploads the
bundle to the GitHub release `waf-rules`, a prerelease whose address stays
the same. GitHub signs rather than a person with a key at home, so that a
new Core Rule Set or CVE rule goes out when its pull request is merged.

What that costs: whoever can push to `main` can sign rules. The key is a
secret of the GitHub environment `waf-rules`, which only workflows on `main`
get, so a branch or a fork cannot. `build/waf-rules-key.sh` sets it up.

While an upload replaces the last bundle its address answers 404 for a
moment; proxies that ask then keep their rules and ask again.

## What it does not do

- **A new pod during a trial** has the image's rules until the trial ends,
  not the previous bundle's, which it cannot get any more. Rules added in
  the previous bundle are missing there for up to `trialPeriod`. If that
  matters, sign as `-urgent` or keep the image current.
- **Whoever controls the URL** can hold new bundles back, and give a new
  pod, which has no bundle to compare with, an older signed one. Use https,
  and alert on `gw_waf_rule_set_created_timestamp_seconds`.
- **Changing `spec.waf.bundle`** itself (URL, keys, times) is a rollout, as
  any change of GatewayParameters is.
- **A private URL** that needs credentials is not supported.

## Tests

`test/waf/bundle.sh` (`make e2e-waf`) runs one proxy through an urgent rule,
a trial, four kinds of bundle it must refuse, a restart without the server
and a new pod, with requests going through it all the while, none of which
may fail.
