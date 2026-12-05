# Kyverno Authz production readiness

| | |
|---|---|
| Status | Proposed. Seeking agreement on the problem, the goals, and the proposals. |
| Author | Jim Bugwadia |
| Last updated | 2026-12-05 |

## How to review this proposal

This proposal asks maintainers to agree on three things, in this order:

1. **The findings.** Each finding has evidence in the code, so you can check it independently.
2. **The goals and the definition of done.** These describe what "production ready" means for Kyverno Authz.
3. **The proposals.** Each proposal lists alternatives and names who decides it. Nothing in this document is decided yet. Proposals that change `kyverno/api` or `kyverno/kyverno` need agreement from those maintainers, and each one gets its own issue in that repository.

Detailed designs, such as the decision reports design, come later in separate proposals, after the direction is agreed.

## Problem

Kyverno Authz works for demos, but several gaps block production use:

- Requests that match no policy are allowed, including while policies are still loading.
- Decision records can contain credentials.
- Any user who can create a `PolicyException` in any namespace can exempt any authorization policy.
- Reports grow with the number of pods, not with a fixed budget.
- The Agent Router work (https://github.com/kyverno/kyverno-authz/pull/249 and https://github.com/kyverno/kyverno-authz/pull/250) adds `ext_proc` support and fixes, but the two branches implement some of the same features in different ways.

## Goals

- Combine the Agent Router features into one supported implementation.
- Support Envoy, Envoy Gateway, Istio, and agentgateway through the `ext_authz` and `ext_proc` gRPC protocols.
- Run the same binary and configuration as a central Deployment or as an injected sidecar.
- Select policies and policy exceptions from the cluster, as well as from files and OCI artifacts.
- Write authorization decision reports to the cluster with a bounded size.
- Coexist with the Kyverno admission controller in the same cluster.

## Non-goals

- A full audit log. Reports give a bounded, recent view of decisions. For a complete audit trail, export decisions to a log pipeline.
- Replacing the MCP authorization built into agentgateway.

## Definition of done

Kyverno Authz is production ready when all of these are true:

- There are no open P0 findings.
- The server doesn't evaluate requests before its policies load, and its readiness probe reflects that.
- Decision logs, events, and reports never contain credentials or request bodies.
- Report storage has a documented upper bound that doesn't grow with replica count.
- Kyverno and Kyverno Authz can run in the same cluster, and a CI job tests that.
- The e2e suite runs with every chart default that ships.
- The supported gateways and deployment models each have an e2e test.

## Findings

Severity: **P0** blocks production use, **P1** is needed for GA, and **P2** can follow GA.

### Security

| # | Sev | Finding | Evidence | Status |
|---|---|---|---|---|
| S1 | P0 | Requests that match no policy are allowed. That includes an empty or unsynced cache, a deleted policy, and an exception that skips a policy. | `pkg/authz/envoy/service.go`; HTTP authorizer `if result == nil` | Partly addressed. https://github.com/kyverno/kyverno-authz/pull/259 handles the empty or unsynced cache. The other cases stay allowed until P2 is decided. |
| S2 | P0 | Credentials leak into stdout, Kubernetes Events, and reports, because the whole request is serialized, including `authorization`, cookies, and the body. | `pkg/events/writer.go`, `pkg/events/openreports.go` | https://github.com/kyverno/kyverno-authz/pull/262 |
| S3 | P0 | Any user who can create a `PolicyException` in any namespace can exempt any authz policy. | `pkg/engine/sources` exception handling | Open |
| S4 | P0 | `spec.expiresAt` on exceptions is never enforced, and an exception with no `matchConditions` exempts every request. | No references to `ExpiresAt` under `pkg/` | Open |
| S5 | P0 | You can bypass `ext_proc` response policies: multi-chunk and compressed bodies skip evaluation, body buffering has no cap, and policies can rewrite any header. | `pkg/authz/extproc` on the Agent Router branches | Open |
| S6 | P1 | JWKS is fetched on every evaluation, with no cache and no timeout. | `pkg/cel/libs/jwk/impl.go` | Open |
| S7 | P1 | Policies that call the API server, such as SubjectAccessReview, run with the authz service account's permissions. | `resource.Post` in the CEL libraries | Open |
| S8 | P1 | The HTTP authorizer reads the request body with no size limit. | `pkg/cel/libs/authz/http/types.go` | Open |

### Correctness

| # | Sev | Finding | Status |
|---|---|---|---|
| C1 | P0 | The kube source deadlocks when it fetches a missing policy, because it returns while still holding the lock. | https://github.com/kyverno/kyverno-authz/pull/256 |
| C2 | P1 | An exception that arrives before its policy is dropped, and references removed by an update are never unlinked. | https://github.com/kyverno/kyverno-authz/pull/256 |
| C3 | P1 | The report ring buffer has a data race. | Fixed in https://github.com/kyverno/kyverno-authz/pull/257 |
| C4 | P1 | One policy that fails to compile fails every request. | https://github.com/kyverno/kyverno-authz/pull/259 |
| C5 | P1 | The kube source ignores `ext_proc` policies, so you can only load them from files or OCI. | Open |
| C6 | P2 | `NewResultAccessor.MustGet` panics on an unknown result type. | Open |

### Operations

- The gRPC server has no TLS, keepalive, or message-size settings.
- Metric labels include the raw `path` and `host`, so the number of label values has no limit.
- There is no OpenTelemetry tracing.
- RBAC is broader than needed: the server can patch every `ValidatingWebhookConfiguration` and has full access to reports and Secrets.
- The chart has no values for TLS or `ext_proc`, and no PodDisruptionBudget, ServiceMonitor, or NetworkPolicy.
- The `install-vpol` Makefile target, which the e2e jobs use, installs the `ValidatingPolicy` CRD from the `kyverno/kyverno` `main` branch instead of a released version. Several examples and docs do the same.

## Proposals

Each proposal names who decides it. "Kyverno Authz maintainers" means this repository's maintainers can agree here. Other owners need an issue in their repository.

| # | Proposal | Decided by | Tracking |
|---|---|---|---|
| P1 | Gate request evaluation on policy readiness | Kyverno Authz maintainers | https://github.com/kyverno/kyverno-authz/pull/259 |
| P2 | Default decision for requests that match no policy | Kyverno Authz maintainers | Open question |
| P3 | Allow-list redaction for decision records | Kyverno Authz maintainers | https://github.com/kyverno/kyverno-authz/pull/262 |
| P4 | Exception namespace | Kyverno Authz maintainers, aligned with Kyverno | Needs an issue |
| P5 | Each controller manages only its own policies | Kyverno and Kyverno Authz maintainers | Kyverno side merged in https://github.com/kyverno/kyverno/pull/18645. Authz side needs an issue. |
| P6 | Evaluation mode names | `kyverno/api` maintainers | Proposal in https://github.com/kyverno/kyverno/issues/18611#issuecomment-6864534858. Needs an issue in `kyverno/api`. |
| P7 | Bounded decision reports | Kyverno Authz maintainers, with reports-server maintainers | Needs a design proposal |
| P8 | `ext_proc` as a supported feature | Kyverno Authz maintainers | Needs an issue |
| P9 | Deployment and sidecar models | Kyverno Authz maintainers | Needs an issue |
| P10 | Optional install from the Kyverno chart | `kyverno/kyverno` maintainers | Needs an issue in `kyverno/kyverno` |
| P11 | Convert demos to samples with runbooks | Kyverno Authz maintainers | Needs an issue |

### P1: Gate request evaluation on policy readiness

The server doesn't evaluate requests until every configured policy source completes its first load. Until then, readiness fails, the gRPC health service reports `NOT_SERVING`, and `Check` returns `UNAVAILABLE`, so the gateway's own failure mode applies. Requests evaluate against an immutable policy snapshot, and a policy that fails to compile is excluded instead of failing every request.

**Alternative:** keep the current behavior and document it. That leaves S1 and C4 open.

### P2: Default decision for requests that match no policy

Add `--default-decision=allow|deny`. The open question is the default.

| Option | Pros | Cons |
|---|---|---|
| Keep `allow` and make `deny` opt-in | No breaking change | An empty or misconfigured policy set allows everything |
| Change the chart default to `deny` | Fails closed | Breaking change. An exception that skips the only matching policy also denies, so you need a fallback allow policy. |
| `allow` for one release with a warning, then `deny` | Gives users time to migrate | Two releases of migration work |

https://github.com/kyverno/kyverno-authz/pull/259 keeps `allow` as the default. Before any change to the default, the e2e suite needs a job that runs with `deny`.

### P3: Allow-list redaction for decision records

Decision logs, events, and reports record only an allow-list of request properties, such as method, host, path, and a configurable set of headers. Credential headers can't be added to the list. Stdout decision logs are off by default.

**Alternative:** a deny-list of sensitive fields. A deny-list misses fields that you don't know about, such as JWT claims in `metadata_context`.

### P4: Exception namespace

Accept authorization exceptions only from a configured namespace, like Kyverno's `--exceptionNamespace` flag. Also enforce `spec.expiresAt`, and reject exceptions that have no `matchConditions` unless you allow them explicitly.

| Option | Pros | Cons |
|---|---|---|
| Separate namespace from Kyverno's | RBAC can give authz exceptions different approvers | Two places to audit |
| Shared namespace with Kyverno | One place to audit | RBAC can't separate admission exceptions from authz exceptions without an extra admission policy |

**Recommendation:** a separate namespace by default, with a shared namespace as an option.

### P5: Each controller manages only its own policies

Kyverno and Kyverno Authz both read `ValidatingPolicy` and `PolicyException` objects. Each controller should select, validate, and report on only the modes it owns, so neither can block or change the other's policies.

The Kyverno side is done. https://github.com/kyverno/kyverno/pull/18645 makes Kyverno process only policies and exceptions with an empty, `Kubernetes`, or `JSON` mode, and scopes its webhooks with `matchConditions`.

The remaining work is in Kyverno Authz:

- The authz validation webhook matches every `ValidatingPolicy` with `failurePolicy: Fail`, so an authz outage blocks writes of Kyverno admission policies. Scope it with `matchConditions` on the modes Kyverno Authz owns.
- Validate `PolicyException` objects for the authz modes.
- Treat an empty exception `evaluationMode` as `Kubernetes`, as Kyverno does, so authz never applies an exception without a mode.
- Add a CI job with both controllers installed.

### P6: Evaluation mode names

The `ext_proc` branches add a new mode, `EnvoyProcessor`. Current values:

| Value | Defined in | Used by |
|---|---|---|
| `Kubernetes` | `kyverno/api` | Kyverno |
| `JSON` | `kyverno/api` | Kyverno, `kyverno-json` |
| `Envoy` | `kyverno-authz` `apis/constants.go` | Kyverno Authz (`ext_authz`), Kyverno CLI |
| `HTTP` | `kyverno-authz` `apis/constants.go` | Kyverno Authz, Kyverno CLI |
| `EnvoyProcessor` | Agent Router branches only | Kyverno Authz (`ext_proc`) |

Options for the `ext_proc` mode:

- **Prefix proxy-specific modes with the proxy name:** `EnvoyExtAuthz` (keeping `Envoy` as a deprecated alias) and `EnvoyExtProc`, with `HTTP` unchanged. This is proposed in https://github.com/kyverno/kyverno/issues/18611#issuecomment-6864534858, along with moving all mode constants to `kyverno/api`. agentgateway speaks the Envoy protocols, so it uses these modes too.
- **Name modes after the protocol only:** `ExtAuthz` and `ExtProc`. These are shorter, but they don't say which protocol family they come from.
- **Keep `Envoy` and add `EnvoyExtProc`.** This needs no rename, but `Envoy` stays ambiguous once there are two Envoy protocols.
- **Keep `Envoy` and add a phase field.** This avoids a new mode, but mixes two protocols with different inputs and outputs.

Mode constants belong in `kyverno/api`, so its maintainers decide. Avoid merging `EnvoyProcessor` until then.

### P7: Bounded decision reports

Requirements:

- A total size bound that doesn't grow with replica count.
- Recent decisions, filtered by result (`fail` and `error` by default), attributed to a policy.
- No credentials or request bodies (P3).
- No added latency on the request path.

Options:

| Option | Pros | Cons |
|---|---|---|
| Per-pod report with a ring buffer (current) | Simple | Total size grows with replicas, and reports are orphaned when pods go away |
| One summary report per policy, written by a leader | Fixed size, survives pod churn | Holds counts and a few recent denials, not a log |
| Store reports in reports-server | Removes the etcd size limit, already an optional part of the Kyverno chart | Needs reports-server installed. Must confirm it serves `openreports.io`. |
| An append-only log API in reports-server | Best fit for a log | Needs a new API in reports-server |

**Suggested direction:** start with per-policy summaries, and use reports-server for storage when it's installed. A separate design proposal covers the details, after maintainers agree on the direction.

### P8: `ext_proc` as a supported feature

Support response-path policy through `ext_proc`. The Agent Router implementation needs rework before it merges, to fix S5: support streamed bodies up to a size limit, deny oversize or compressed bodies by default, protect headers such as `authorization` and pseudo-headers, and load `ext_proc` policies from the cluster (C5).

**Alternative:** keep `ext_proc` in the samples only, and support only `ext_authz`.

### P9: Deployment and sidecar models

Run the same binary as a Deployment (gRPC over TCP, with TLS) or as a sidecar (a Unix domain socket by default). An open question is the sidecar's identity: it runs as the app's service account, which then needs permission to read policies.

### P10: Optional install from the Kyverno chart

The Kyverno chart already installs its CRDs through optional sub-charts, including `kyverno-api` for `policies.kyverno.io`. Kyverno Authz could become an optional dependency, off by default. Kyverno Authz would never install `policies.kyverno.io` CRDs itself, so uninstalling it never removes CRDs that Kyverno uses.

This changes the `kyverno/kyverno` chart, so its maintainers decide. Until then, Kyverno Authz stays a separate chart.

### P11: Convert demos to samples with runbooks

Move the Agent Router demos to `samples/`, remove the slides, keep demo-specific code out of `pkg/`, and add a runbook to each sample that you can follow step by step. CI runs the runbooks on a schedule so they don't drift.

## Suggested order

This order assumes agreement on the proposals. Each item gets an issue before any PR.

1. Fix the correctness and security bugs that don't need a design decision: C1, C2, C3, and S2.
2. Readiness gating (P1), then the default decision (P2) once there's agreement.
3. Exception rules (P4) and authz webhook scoping (P5).
4. Mode names (P6), after `kyverno/api` maintainers agree.
5. The decision reports design proposal (P7).
6. The reworked `ext_proc` (P8), and agentgateway and Envoy Gateway e2e tests.
7. TLS, tracing, chart hardening, and the sidecar model (P9).
8. Samples (P11), and the Kyverno chart integration (P10).

## Open questions

1. **Default decision:** keep `allow`, switch to `deny`, or warn for one release first? (P2)
2. **Exception namespace:** separate from Kyverno's, or shared? (P4)
3. **Mode names:** `EnvoyExtAuthz` and `EnvoyExtProc`, protocol-only names, or a phase field? (P6)
4. **Reports:** are per-policy summaries enough, or do users need a recent decision log? (P7)
5. **`ext_proc`:** a supported feature, or samples only? (P8)
6. **Sidecar identity:** bind RBAC to the app's service account, or use a dedicated one? (P9)
7. **reports-server:** does the version in the Kyverno chart serve the `openreports.io` APIs? (P7)
