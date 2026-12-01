# Captain communication channels (bosun v0.102.0 / Captain v1.72.0)

`panel.captain.connection_mode` accepts `auto`, `websocket`, `http`, `pull`.
Omission starts automatic capability negotiation. Captain's per-node policy is
then authoritative. Existing strict YAML configurations are preserved by the
installer; old binaries must not be given the new key.

Auto uses authenticated HTTP bootstrap and attempts WebSocket only after the panel
advertises channel version 1. It falls back to the existing HTTP long poll, then
five-second conditional Pull requests after long-poll network/server failures.
Higher-priority channels are retried after about two minutes with jitter. Fixed
modes do not silently downgrade. Every mode is outbound, including on NAT hosts.
No new public management listener is needed. Pairing, downloads, diagnostic
streaming and migration proofs retain HTTP and their existing identity rules.

WebSocket uses one bounded multiplexed connection for state/report/beat/feedback,
with request correlation, read/write deadlines and a 20-second state wait. A
missing reply cannot determine whether a write committed: do not replay it on a
second transport. Durable reports retain the original journal receipt and ACK
rules. Revoked credentials are never treated as transport failure.

Proxy/custom HTTP transport behavior is not silently bypassed. Where it cannot
be reproduced by the WebSocket dialer, auto retains HTTP and reports that reason;
fixed WebSocket reports unavailable. TLS certificate verification remains on.

Execution feedback is a separate bounded channel. It reports freshly generated
configuration/Doctor evidence without reading or resetting counters. Startup
requests its first regular report promptly; normal traffic cadence is unchanged.
Doctor runs on the main loop after application rather than concurrently with it.

Installation prints seven named stages, stages service downloads before binary
replacement, preserves existing configuration, and distinguishes running service,
authenticated state, first confirmed report and actual proxy readiness. The local
`bosun installer-status /etc/bosun/config.yaml` prints only those non-secret
installation booleans via the root-private application socket. The installer
checks this on supported managed agents, without creating a second
service or re-pairing an existing identity. Web-enabled managed installations expose the same local evidence.

A separate authenticated HTTP policy read remains available when a forced WebSocket channel fails. It carries only the administrator-selected mode/revision, never desired configuration, subscriber credentials or usage. This lets an operator select Auto again without SSH. Monotonic policy revisions fence delayed responses and prevent old replies from restoring a previous choice.
