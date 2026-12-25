# Configuration

Controller flags (`gw-controller -h` lists them all; the chart sets them from its values):

| Flag | Default | What |
| --- | --- | --- |
| `-controller-name` | `github.com/vanchonlee/krust-gateway` | `spec.controllerName` of the GatewayClasses it owns. |
| `-proxy-image` | the proxy image of the same release | Image of the proxy Deployments. |
| `-proxy-image-pull-secrets` | none | imagePullSecrets of proxy pods. |
| `-xds-address` | `https://krust-gateway-controller.krust-gateway-system:18000` | How proxies reach the controller. |
| `-gateway-namespaces`, `-backend-namespaces` | all | Limit what is watched, so RBAC can be Roles. |
| `-proxy-replicas` | 2 | Proxy pods per Gateway. |
| `-check-reachable` | true | Report a new Gateway Programmed only once the controller can connect to its proxy Service's cluster IP, so clients that use the address at once are not dropped while kube-proxy catches up; given up 30 s after the proxy is available. |
| `-leader-elect`, `-leader-election-id` | true, `krust-gateway-controller` | With several controller replicas, the holder of this Lease writes proxies and status; all serve xDS. |
| `-proxy-cpu`, `-proxy-memory`, `-proxy-node-selector` | none | Proxy pod resources and placement. |
| `-xds-insecure` | false | Plaintext xDS without token checks; see [xDS security](architecture.md#xds-security). |

Each Gateway's proxies keep serving through rollouts, node drains and the
loss of a pod: a rollout starts a new pod before stopping an old one, a
PodDisruptionBudget lets one go at a time, pods are spread over nodes and
zones where possible, and a stopping proxy keeps accepting for 5 s after
SIGTERM while it leaves the endpoints, then gives requests in flight 15 s.

## Per Gateway: GatewayParameters

The flags above apply to every Gateway. A `GatewayParameters`
(`gateway.krust.io/v1alpha1`, CRD in the chart) changes them for the
Gateways of a GatewayClass (`spec.parametersRef`, with its namespace) or for
one Gateway (`spec.infrastructure.parametersRef`, same namespace). A
Gateway's parameters override its class's field by field.

```yaml
apiVersion: gateway.krust.io/v1alpha1
kind: GatewayParameters
metadata: {name: public-edge, namespace: web}
spec:
  replicas: 3
  resources:
    requests: {cpu: 500m, memory: 256Mi}
    limits: {memory: 1Gi}
  nodeSelector: {pool: edge}
  tolerations: [{key: edge, operator: Exists}]
  priorityClassName: system-cluster-critical
  service:
    type: LoadBalancer            # ClusterIP (default), NodePort, LoadBalancer
    externalTrafficPolicy: Local  # keeps client addresses
    annotations: {service.beta.kubernetes.io/aws-load-balancer-type: nlb}
  path:
    escapedSlashesAction: UnescapeAndRedirect  # the default; see below
    disableMergeSlashes: false
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: web}
spec:
  gatewayClassName: krust
  infrastructure:
    parametersRef: {group: gateway.krust.io, kind: GatewayParameters, name: public-edge}
  listeners: [{name: http, port: 80, protocol: HTTP}]
```

A reference to anything else, or to a GatewayParameters that does not
exist, sets Accepted False (InvalidParameters) on the Gateway, or on the
GatewayClass, whose Gateways are then not handled. A Gateway with invalid
parameters keeps being served with its proxies' last settings, so a typo
does not take its traffic down. Helm installs the CRD with the chart but
does not upgrade it: apply `charts/krust-gateway/crds` after an upgrade.

`path` is how the proxies normalize a request's path before routing it,
with Envoy Gateway's names and defaults. `.` and `..` segments are always
resolved and escaped unreserved characters (`%61`) decoded; repeated
slashes are merged unless `disableMergeSlashes` is true. A path with an
escaped slash or backslash (`%2F`, `%5C`) is answered 307 with the
normalized path (`UnescapeAndRedirect`), so that a route for `/public`
cannot hand `/public/..%2Fadmin` to a backend that reads it as `/admin`;
gRPC requests are answered 400 instead. `RejectRequest` answers 400 to
all, `UnescapeAndForward` routes the decoded path, and `KeepUnchanged`
leaves the escapes alone, for backends that need `%2F` kept as data, at
the cost of that protection.

## WAF (experimental)

`spec.waf: {ruleSet: CoreRuleSet}` in a Gateway's GatewayParameters lets `WAFPolicy` objects apply
to it. A WAFPolicy targets the Gateway, a listener (`sectionName`), an
HTTPRoute or GRPCRoute, or a named rule, in its own namespace; for each
route rule the most specific policy applies whole, and of two for the same
target the older one:

```yaml
apiVersion: gateway.krust.io/v1alpha1
kind: WAFPolicy
metadata: {namespace: shop, name: api}
spec:
  targetRefs:
  - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: shop, sectionName: api}
  mode: Enforce          # or DetectionOnly, Disabled
  paranoiaLevel: 1
  scope: All             # or RCE: only the rules against remote code execution
  technologies: [SQL, Java, Unix]   # leave out the rules for the others
  exclusions:
  - {tags: [attack-sqli], target: "ARGS:q"}
```

The request line, headers and a body of at most 64 KiB, chunked or not,
are inspected. In Enforce a longer body is answered 413; `bodyLimitAction:
Pass` forwards one that says its length uninspected instead.

A body that the WAF cannot read, or that backends may read differently, is
answered 400 (403 by 200004): JSON or XML that does not parse, or that has
more than 4,096 values or 64 levels, XML with a DTD, a
`multipart/form-data` body that is cut short or malformed. The access log
has the rule: 200002 (does not parse, or past those limits), 200003, 200004
or 200016 (multipart).
For a route whose clients send such bodies, exclude it:
`exclusions: [{ruleIDs: [200003]}]`.

Size the proxies for it: inspection takes CPU in proportion to the headers
and body, most of all cookies. On a 2.3 GHz core a request took 0.15 ms
with the whole rule set and no cookies, and 0.94 ms with 10 KiB of cookies
(0.66 ms with `scope: RCE`), against 0.06 and 0.11 ms without a policy.
`gw_waf_inspection_duration_seconds` shows what yours take. Design,
measurements and what other WAFs do: [design/waf.md](design/waf.md).

### Rules updated without a restart

The Core Rule Set comes with the proxy image. `spec.waf.bundle` lets the
proxies fetch newer rules, or a rule of yours against a new CVE, and put
them in force while they run:

```yaml
apiVersion: gateway.krust.io/v1alpha1
kind: GatewayParameters
metadata: {namespace: infra, name: edge}
spec:
  waf:
    ruleSet: CoreRuleSet
    bundle:
      url: https://rules.example.com/waf.bundle
      publicKeys: ["<what keygen printed>"]
      pollInterval: 5m   # the default
      trialPeriod: 1h    # the default; 0s: no trial
```

The project signs its own bundles, with the Core Rule Set that `main` pins
and rules against new CVEs (`build/waf-rules`):

- `url`: `https://github.com/vanchonlee/krust-gateway/releases/download/waf-rules/waf.bundle`
- `publicKeys`: what `build/waf-rules.pub` holds. While that file is not
  there, none has been published yet.

Whoever can push to `main` there decides what your WAF lets through. To
decide it yourself, make and host your own. Any web server will do, and the
proxies must be able to reach it. From a checkout of this repository:

```sh
make build crs                                  # bin/gw-waf-bundle and build/crs
bin/gw-waf-bundle keygen -out waf.key           # once; prints the public key
bin/gw-waf-bundle sign -key waf.key -rules build/crs -version 4.25.3-1 -out waf.bundle
# With a rule of your own, in force as soon as a proxy fetches it:
bin/gw-waf-bundle sign -key waf.key -rules build/crs -add cve-2026-1234.conf -urgent \
  -version 4.25.3-2 -out waf.bundle
```

Keep `waf.key` out of the cluster and off the web server: whoever has it
decides what the WAF lets through. Sign when you publish: the trial counts
from then. Replace the file in one step (`mv`), and see what the proxies
made of it with `gw_waf_rule_set_created_timestamp_seconds` and
`gw_waf_bundle_fetches_total` ([metrics](metrics.md#web-application-firewall)).

- **During the trial** the old rules decide. The new ones run on requests
  the old ones have decided, and each difference is logged
  (`waf trial: would newly deny GET /search: rules 942100,949110`) and
  counted. This takes memory for both sets of rules: with a memory limit
  below 1Gi, a Gateway with many different WAFPolicies tries them out for
  some of these only ([how many](design/waf-bundles.md#the-trial)). After
  it they are put in force **by themselves**: to stop them, sign and
  publish the rules you want instead, with `-urgent`.
- **Going back** is a new bundle with the old rules: proxies refuse one
  that was signed before the one they use.
- **Every bundle is the whole rule set.** Keep adding your own rules with
  `-add` for as long as you need them.
- **A new image** whose Core Rule Set is newer than the bundle's uses its
  own rules, without the ones you added, until you sign a bundle made from
  that version.
- **A rule of your own** has an ID of 1 to 99,999, which ModSecurity keeps
  for local rules. It runs with every WAFPolicy that is not `Disabled`; a
  Core Rule Set tag such as `attack-sqli` on it makes `technologies` and
  `scope` apply to it too. Its regular expressions cannot use look-around
  or back-references.

How it works and what it does not cover: [design/waf-bundles.md](design/waf-bundles.md).

The proxy is configured by the controller through `GW_*` environment
variables, documented at the top of `proxy/crates/gw-proxy/src/main.rs`.
