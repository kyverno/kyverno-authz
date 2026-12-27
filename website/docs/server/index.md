# Authz Server

The **Kyverno Authz Server** provides programmable and flexible, policy-based authorization for **Envoy proxies** and **HTTP services**.

It uses **Kyverno policies** written in **CEL (Common Expression Language)** to deliver fine-grained, context-aware access control and make a decision given an input request description.

!!! info
    The Kyverno Authz Server runs seamlessly in Kubernetes or as a standalone service outside Kubernetes environments.

## Key Capabilities

- **Dual-mode operation** – Works with Envoy (gRPC) or standalone HTTP services
- **Programmable** – Adapts to the underlying protocol (NGINX, Traefik, ...)
- **Policy-driven authorization** – Write policies using CEL with your decision logic for fast evaluation
- **External data integration** – Query HTTP services, fetch Kubernetes resources or OCI images data for decision-making
- **Lightweight sidecar model** – Low-latency local enforcement with centralized policy management

## Running Modes

- [Envoy Support](./envoy/index.md)
- [HTTP Support](./http/index.md)

## Choose event fields

Both servers accept `--log-fields` to select the fields in each JSON decision message.
The same message goes to stdout, Kubernetes Events and OpenReports when those outputs are enabled.
For example, to show which policy denied a payment request, use
`--log-fields=method,path,decision,policy` or set `config.logFields: [method, path, decision, policy]` in Helm.

```json
{"decision":"Denied","method":"POST","path":"/payment","policy":"payment-access"}
```

You can also select `timestamp`, `host` and `auditAnnotations`. Missing values are omitted.
The path excludes the query string and fragment. The server limits each request field to 256 bytes.
Omit `path` if a path segment contains sensitive data.

Without `--log-fields`, the server keeps the existing text format. You can customize that format with
`--log-msg-format` using the timestamp, request JSON and result in that order.
The two flags are mutually exclusive. Neither flag changes authorization or which results `--reports-filter` stores.

### Audit annotations

Include `auditAnnotations` in `--log-fields` to add values from matching policies to the message.
For example, add this to the `spec` of an HTTP policy named `payment-access`.

```yaml
auditAnnotations:
  - key: action
    valueExpression: 'object.attributes.method + " payment"'
```

A POST request adds `"auditAnnotations":{"payment-access/action":"POST payment"}`.
For Envoy, use `object.attributes.request.http.method` instead.

Audit expressions can read `method`, `host` and `path` through these attributes, even when you omit
those fields from the message. Headers, bodies, policy variables and external lookups are unavailable.
The server skips invalid keys and expressions, empty strings, nulls and non-string values.
The first value for each policy and key wins.

Only matching, non-exempt policies that the server evaluates can add annotations.
Evaluation stops at the first authorization response. To ensure an annotation accompanies a
decision, put it on the policy that makes that decision. A policy with only audit annotations
can add context if the server reaches it first.
