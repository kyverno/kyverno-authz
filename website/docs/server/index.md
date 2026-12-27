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

## Skipped requests

When every policy misses its match conditions, HTTP and Envoy still allow the request by default. Logs and Kubernetes events show `Skipped`. For example, if every policy applies only to the host `admin.example.com`, a request for `public.example.com` is skipped.

An empty policy set, a matching policy that returns `null`, or a policy exception does not count as a match-condition miss.

When OpenReports is enabled, set `--reports-filter=fail,error,skip` to include skipped requests alongside the default results. They count toward `summary.skip`. Authorization metrics still record a default allow.

## Running Modes

- [Envoy Support](./envoy/index.md)
- [HTTP Support](./http/index.md)