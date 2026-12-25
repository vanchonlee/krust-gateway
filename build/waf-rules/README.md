# Rules the project adds to the Core Rule Set

One `.conf` file for each, such as `cve-2026-1234.conf`, with rule IDs from
1 to 99,999 that no other file here uses. They go into the published
[rule bundle](../../docs/configuration.md#rules-updated-without-a-restart),
not into the proxy image.

A pull request's CI compiles them with the Core Rule Set and checks that
ordinary requests still pass. Merging it publishes them with a trial. For a
rule that cannot wait, run the `waf-rules` workflow by hand with `urgent`.
Remove a file once the Core Rule Set covers it.
