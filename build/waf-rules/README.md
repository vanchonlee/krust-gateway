# Rules the project adds to the Core Rule Set

One `.conf` file for each, such as `cve-2026-1234.conf`, with rule IDs from
1 to 99,999 that no other file here uses. They go into the published
[rule bundle](../../docs/configuration.md#rules-updated-without-a-restart),
not into the proxy image.

Each has a file of requests in [test/waf/cve](../../test/waf/cve): attacks the
rule must match, written differently from the published exploit, and ordinary
requests to the same place that must pass. `test/waf/score.py --cve` tries
them in seconds; without `--cve` it also scores the rules on recorded traffic.

A rule looks for the cause, not for one exploit's text: a parameter that must
be a MAC address and is not, rather than the command in it. A CVE that only
lacks an access check gets no rule when its requests look like allowed ones.

A pull request's CI compiles them with the Core Rule Set and checks that
ordinary requests still pass. Merging it publishes them with a trial. For a
rule that cannot wait, run the `waf-rules` workflow by hand with `urgent`.
Remove a file once the Core Rule Set covers it.
