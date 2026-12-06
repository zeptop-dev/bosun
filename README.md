# Bosun

Single-server node agent. Runs upstream proxy cores as child processes and is
driven either by its own built-in web panel (`panel.driver: local`, the
default) or headless by a management panel (Captain, or Xboard's UniProxy
API). Changes per release: [CHANGELOG.md](CHANGELOG.md).

- **Monitor-only mode (bosun 0.66 / Captain 1.18):** Captain can install bosun with
  `--monitor-only` and switch eligible idle nodes between monitoring and full
  service. Monitor mode skips core downloads/startup and proxy system helpers,
  rejects proxy state/core jobs, and keeps resources, traffic probes and updates.
  Mode changes persist across restart/read-only Docker config mounts; existing
  installations remain full nodes. Requires Captain v1.18.0 or newer.

- **Captain connection migration (bosun v0.98.1 / Captain v1.67):** verify and persist a new control endpoint while keeping pairing, running proxy cores and accounting journal identity. Supports read-only Docker configuration; automatic node-side detection is available with Captain1.69/bosun0.100, with explicit final confirmation for trusted CDN/proxy paths and advanced manual overrides. [Migration and recovery](docs/AGENT_CONNECTIONS.md).

## Status

Bosun v0.95.0 keeps reporting and management available while proxy cores prepare or retry. Preparation errors are separate from active/applied status; native Captain-source updates check the verified target before replacing the running binary. Upgrade Captain to v1.63.0 first when adopting the new shared catalog. [Recovery and preflight boundaries](docs/CORE_BOOTSTRAP_RECOVERY.md).

Verified end to end against the manifest's tested releases (sing-box
1.14.1, Xray 26.3.27, mita 3.37.0, Hysteria 2.12.3; see the table under
"Run"):

- Direct standalone page links under static section headings on desktop and mobile, searchable settings pages, protected drafts and responsive forms in six languages, with credentials and tokens under My account. [Console navigation](#console-navigation).

- On-demand passive host diagnostics (bosun v0.86 / Captain v1.51) use a short process-bound lease, one sampler and explicit unknown measurements. Frozen traffic batches retain counter-read provenance; current persisted backlog is observed separately. Existing monitoring, configuration and billing stay independent. [Live diagnostics](docs/REALTIME_DIAGNOSTICS.md), [traffic provenance](docs/TRAFFIC_HISTORY.md).

- Durable Captain reporting journals, structured Linux exit diagnostics with a separately rebuilt MIT GeoCheck tool (reviewed Go 1.26.10 download and renewed cache identity), and named typed inbound/outbound/route presets with change previews. [Operation and failure boundaries](docs/DIAGNOSTICS_AND_PRESETS.md).

- Panel drivers: Captain (`bosun/pkg/agentproto`: one-time pairing, ETag state, one combined report per interval, immediate pull when the panel signals a change) and Xboard's UniProxy v1 API.
- Captain configuration-application confirmation (v0.81): report the exact revision successfully applied by both proxy and forwarding paths, separately from the latest received revision. Preserve unknown state across failures/restarts and retry failed nft changes; confirmation still requires runtime observations before it can support a service-status result. [Semantics and version compatibility](docs/CORE_MANAGEMENT.md#received-and-successfully-applied-revisions).
- Reliable Captain operation (bosun v0.84 / Captain v1.49): session-bound structural configuration receipts, asynchronous report delivery, optional bounded offline recovery and local traffic protection. Fresh application confirmation is separate from end-to-end connectivity. Recovery is disabled by default; the current built-in update/rollback floor is v0.98.1. [Recovery and authorization limits](#optional-captain-offline-recovery), [configuration receipts](docs/CORE_MANAGEMENT.md#session-bound-configuration-receipts) and [offline traffic policy](docs/SERVICE_CONTROL.md#optional-offline-automatic-policy).
- Complete-path handshake health (bosun v0.85 / Captain v1.50): observe supported TLS/HTTP/SOCKS5 handshakes through real TCP relay candidates. Optional failover uses fresh confirmed healthy candidates and refuses new connections when none remain. No proxy credentials, extra health listeners or user billing are introduced. [Supported handshakes and limits](docs/PATH_HEALTH.md).
- Carrier monitoring (bosun v0.82 / Captain v1.43): select TCP/ICMP and IPv4/IPv6/dual independently, preserve four target lists, and keep per-family measurements and Prometheus series separate. Permission and routing failures stay explicit without a protocol/family fallback. [Configuration and compatibility](#carrier-monitoring-compatibility).
- Managed server controls (bosun v0.83 / Captain v1.48): pause managed services or apply a shared upload-plus-download limit without blocking management access. Persist and verify owned enforcement; existing user quotas and speed limits stay separate. [Prerequisites and recovery](docs/SERVICE_CONTROL.md).
- Per-node connection IP family policies in the shared subscription library (v0.93): IPv4-only, IPv6-only, dual stack or unchanged legacy behavior. Captain can select a policy for each published node; supported clients receive native fields, while formats that cannot preserve a strict hostname policy omit it. This does not add a standalone node-policy editor or change server listeners. [Client support and limits](docs/SUBSCRIPTION_IP_VERSION.md).
- Optional Mihomo dual-stack connection selection (v0.83): generate client IPv6 and concurrent dialing settings while preserving DNS AAAA policy and explicit per-node overrides. Existing templates change only when reapplied; native Snell retains its existing IPv4 listener default. [Protocol and listener boundaries](docs/DESIGNER_DUAL_STACK.md).
- Automatic private-access enforcement (v0.74): independent adapter/runtime capability reports, prerequisite checks, and acknowledged core-only authorization for sing-box/Extended exits. Existing dual-layer policies remain compatible. [Details](#automatic-private-access-enforcement).
- Default-off per-inbound private destination access for supported sing-box/Xray configurations, with CIDR/protocol/port scopes, UID/socket-mark nft enforcement and independent managed Reverse exit permissions. Existing user tc classes are retained; unsupported proxy chains and overrides are rejected. [Usage and support boundaries](#per-inbound-private-access-bosun-063--captain-114).
- Per-inbound user lists (`spec.Inbound.ScopedUsers`): an inbound restricted to a user group only provisions that group; the mita adapter runs one instance per inbound because mita users are global to a process.
- WARP outbounds reuse existing account credentials across official and Extended sing-box; distribution-specific rendering avoids unsupported fields while preserving stored credentials. [WARP compatibility and live checks](docs/CORE_MANAGEMENT.md#warp-outbound).
- sing-box adapter: renders VLESS, VMess, Trojan, Shadowsocks (incl. 2022), Hysteria2, TUIC, AnyTLS, SOCKS, HTTP, Naive; TLS, REALITY, ws/grpc/httpupgrade/http transports, multiplex, custom outbounds with chaining, route rules.
- Xray adapter: VLESS, VMess, Trojan, Shadowsocks (AEAD), SOCKS, HTTP over raw/ws/grpc/httpupgrade/xhttp, TLS and REALITY; **hot user add/remove** on VLESS/VMess/Trojan through HandlerService, restart otherwise; per-user stats via StatsService; config validated with `xray run -test`. Verified e2e: REALITY traffic, hot add and hot remove, per-user push.
- Hysteria adapter (official Hysteria 2 server): users live in bosun, not in the config. Hysteria calls bosun's HTTP auth endpoint per connection, so adds are instant and removals are enforced with a kick through the traffic stats API; only listener changes restart the process. Per-user stats from `/traffic?clear=1`. One hysteria2 inbound per node with this core; sing-box serves several. Verified e2e with the official client.
- mita adapter (official mieru server): config file + `mita run` as a child, gRPC over a unix socket for hot user reload, proxy restart on port change, and per-user counters (deltas computed by bosun). Verified with the official mieru client. Inbounds carry the client knobs too: `mieru_mtu` (server `mtu` and the link's `mtu=`), `mieru_multiplexing` (`MULTIPLEXING_OFF|LOW|MIDDLE|HIGH`), `mieru_handshake` (`HANDSHAKE_NO_WAIT|STANDARD`), and `mieru_transport: BOTH` binds TCP at the port and UDP at port+1 in one inbound (the `mierus://` link lists both).
- Snell: served by sing-box (bosun >= 0.41; its snell server speaks v5, which is v4's wire protocol without the QUIC mode nobody implements) with one server `psk`, optional `obfs` http, and — with `snell_multi_user` — a key per user (the user's password) so traffic is accounted per user like every other sing-box inbound. Only sing-box's own client (1.14+) can present a user key, so the sing-box subscription carries such lines with `user_key` while Surge, Stash and mihomo documents leave them out; shared-psk lines reach every client. Surge's closed-source `snell-server` stays as the `snell` core for `obfs` tls or when sing-box is disabled: one process per inbound, everyone shares the PSK, no per-user accounting. The share "link" is a Surge proxy line (`NAME = snell, host, port, psk=…, version=5`), which Surge, Loon and mihomo import.
- Per-user traffic via each core's own control plane, hand-encoded protobuf, no generated stubs (`internal/core/grpcraw`).
- Built-in relay (`internal/forward`): TCP and UDP port forwarding to the next hop with per-rule byte and connection counters and a TCP probe of the target (5 s retry while down, 30 s while up); a rule may list further targets for failover or weighted round-robin (see "Several targets"). Rules come from the config file with Xboard; a panel that manages forwarding (Captain) supplies them through the `panel.ForwardSource` interface. Two more backends per rule: nftables kernel DNAT and a supervised realm process (see "Forwarding chains"). Verified e2e: mihomo connecting to the relay port reaches an Xray REALITY landing behind it.
- Online devices: cores that know which IPs a user connects from report them (Xray via its online-IP stats API, Hysteria from auth callbacks); the panel uses them for device limits. Upstream sing-box and mita expose no per-user connection info, so inbounds on those cores do not count toward device limits.
- Prometheus endpoint (`metrics_listen`, `/metrics`): core running state, provisioned users, and per-forward up/rtt/connections/bytes. No client library.
- Supervised child process: log relay, restart with backoff, graceful stop.
- Core installer with a tested-version manifest (`internal/coreinstall`): leave `binary` empty and bosun downloads the newest release it has verified, checks its sha256, and installs it under `<data_dir>/cores/<core>/<version>/`. Releases known to break deployments are marked `broken` and only installed when named explicitly. sing-box is downloaded from bosun's own CI build of the upstream tag with the stats API tag (GitHub pre-release `singbox-<version>`); when that build is missing it is built from source, which needs a Go toolchain on the node.
- Every inbound passes `spec.Inbound.Validate()` (the shape check Captain, the local panel and the agent share: keys, TLS/REALITY fields, ciphers, transports) before rendering; an invalid one is skipped with the reason in the doctor instead of breaking the core's config. Config validated with `sing-box check` before every start or apply.
- Failed applies are retried on the next pull. Captain and standalone drivers persist collected traffic before reporting and before reload/disable/switch/graceful shutdown; unacknowledged batches remain immutable and lifecycle checkpoints wait separately. See [traffic accounting and existing systemd installations](docs/CORE_MANAGEMENT.md#traffic-accounting-during-changes) for shutdown setup and crash/in-flight counter limits.

Core selection: `cores.order` in the config is the preference; an inbound goes to the first core that supports its protocol, transport and cipher. XHTTP only runs on Xray, HTTP/2 transport and Shadowsocks 2022 multi-user only on sing-box, mieru only on mita. Hysteria2 runs on sing-box (default) or the official server when `hysteria` is listed first.
The standalone panel and Captain filter the selector by the same adapter
capabilities. Compatible cores not enabled in `config.yaml` are greyed out;
an enabled but idle core remains available. Automatic mode previews the
configured priority (REALITY prefers Xray), while an incompatible manual pin
requires an explicit new choice. Selection does not install or enable a core.
Reports advertise capabilities and priority separately from process liveness,
and only confirm inbound assignments after a successful apply on a running
core. Captain keeps availability unknown for older or offline nodes.


## Uninstalling or leaving Captain

The installer and `bosun uninstall --yes` remove installer-managed binary or Docker deployments:

```sh
curl -fsSL https://raw.githubusercontent.com/zeptop-dev/bosun/master/scripts/install.sh | sh -s -- uninstall --yes
```

Append `--keep-data` to retain configuration, data and backups. Default uninstall
also removes service drop-ins, Docker resources and bosun-owned network rules.
See [upgrade and removal](docs/LIFECYCLE.md) for scope and shared-resource handling.

Starting with v0.55.0, Captain's node deletion dialog can also request a switch
to standalone mode or an uninstall. This requires a new Captain with the removal
API and a standard root Linux installation: systemd/OpenRC, executable
`/usr/local/bin/bosun`, config `/etc/bosun/config.yaml`, data `/var/lib/bosun`,
and the default token/local-state paths. Containers and custom installations
must be handled on the host. Only bosun-owned network rules are cleaned up by
the remote uninstall; OS packages, SSH and host network configuration remain.

Standalone conversion preserves the currently provisioned credentials, inbound
access/limits, routing, certificates and forwards. Captain's subscription URLs,
plans, billing, history and expiry schedules are not transferred; set ongoing
quotas and expiry locally. Editing an imported user locally replaces its imported
per-inbound limits with the local user's settings. An existing local administrator
keeps its login; a headless installation gets a panel at `127.0.0.1:2053`. Set a
password over SSH with `bosun admin set -user admin -password 'NEW_PASSWORD'`
then restart bosun and use a tunnel or reverse proxy to reach it. The managed files are restored
and the original service is restarted if conversion/startup fails.

An independent worker survives the stop of bosun and reports completion before
Captain deletes its record. It stages credentials and, if delivery fails, the
result in `/var/tmp/bosun-removal-JOB_ID/` with root-only permissions. See
[Captain node removal](https://github.com/zeptop-dev/captain/blob/master/docs/NODES.md#removing-a-node)
for retry and recovery. Selecting record-only deletion does not convert or stop
bosun; its cached configuration can keep serving traffic.

## Installer connectivity checks (v0.90.0)

Before install or upgrade downloads, a supporting installer checks the configured
Captain URL anonymously and reports DNS, connection, TLS, redirect or proxy
failures. Both the dedicated Agent health route and older main health route are
supported. No-Captain GitHub installations and offline uninstall skip the check.
The initial script download happens before these checks; a passed health check
is not proof that all later packages are available. See [lifecycle checks](docs/LIFECYCLE.md#captain-connectivity-preflight).

## Captain package delivery

With bosun v0.89.0 or newer and a Captain that supports agent downloads, the
server installer can use `--download-source captain`. The configured
`panel.captain.url` is the complete reachable HTTPS endpoint, including a custom
port when needed; it is used for both control traffic and package delivery.
The reverse proxy must already serve that endpoint with a valid certificate.

```yaml
panel:
  driver: captain
  captain:
    url: https://captain.example.com:18443
    pair_code: ABCD-EFGH
    download_source: captain
```

Captain supplies the native installer, service definition, bosun release and
checksums. Native self-updates, managed sing-box/Extended, Xray, Mieru, Hysteria,
Snell and realm downloads, and the optional GeoCheck/NextTrace diagnostic tools
use the same endpoint. Before pairing downloads use the short-lived pairing
code; afterwards they use the stored node token. Credentials never follow
redirects, and the node continues checking artifact hashes. When upstream has
no independent checksum, Captain's content digest only verifies transport
integrity; it does not establish an independent upstream authenticity claim.

Captain mode never falls back to GitHub or a Go source build. An unavailable
package or unsupported prebuilt platform produces an error. Existing installed
cores continue to be reused. Native upgrade backups and rollback floors remain
in force; Captain mode raises the floor to v0.89.0 so a downgrade cannot silently
ignore the configured download source. Empty or `github` preserves the existing
upstream behavior for old configurations and standalone/Xboard deployments.

OS packages and Docker registries are separate. Captain mode supports native
installation and native upgrades; it refuses Docker installation/image upgrades
and skips automatic apt/apk/dnf dependency installation by default.
`--system-packages install` explicitly permits installation from the configured
OS repositories, independently of the bosun download source; `skip` disables it
even with GitHub downloads. See [network dependencies and LXC](docs/LXC_NETWORK_DEPENDENCIES.md). Certificate issuance and diagnostics' actual network
checks still contact their destinations directly.

Re-running the installer preserves the existing configuration. It refuses a
conflicting Captain endpoint before sending a stored credential, and refuses
inconsistent saved source settings before replacing binaries or service files.
Change the existing configuration explicitly when migrating a deployed node.
A fresh pairing installer uses its supplied pairing code instead of a token
left on disk by an older installation.

## Layout

```
cmd/bosun/            entry point: run | render | core list|install | admin set|reset-password | doctor | backup create|restore | version
pkg/spec/             core-agnostic (public, imported by Captain) node / inbound / user model
pkg/agentproto/       wire types between Captain and bosun (pair, state, report, beat, jobs)
pkg/subscription/     subscription renderers per client (Clash/mihomo, Stash, sing-box, Surge, Surfboard, Loon, QX, Egern, URI list, WireGuard), used by Captain too
pkg/subdesign/        visual subscription designer: proxy groups + ACL4SSR rules -> every template
pkg/selfupdate/       GitHub Releases check, atomic binary swap, rollback, restart (shared with Captain)
pkg/wg/               WireGuard key helpers shared by node and panel
internal/core/        Core interface, registry, inbound -> core assignment, per-core config overrides
internal/core/subprocess/   child process supervisor
internal/core/grpcraw/      raw gRPC invoke for hand-encoded protobuf
internal/core/v2stats/      V2Ray-lineage StatsService client (sing-box and Xray)
internal/core/singbox/      sing-box renderer, stats client, process driver
internal/core/xray/         Xray renderer, HandlerService hot user updates, process driver
internal/core/mita/         mieru server (mita) renderer, RPC client, process driver
internal/core/hysteria/     Hysteria 2 renderer, auth endpoint, stats client, process driver
internal/core/snell/        Surge snell-server driver, one process per inbound
internal/coreinstall/ tested-version manifest, download + sha256 check, source builds
internal/panel/       Driver interface (and ForwardSource for panels that manage forwarding)
internal/panel/captain/     Captain driver: pairing, ETag/long-poll state, reports, beats, jobs
internal/panel/xboard/      Xboard UniProxy v1 driver
internal/local/       standalone mode: inbounds, users, forwards and settings in <data_dir>/local.json
internal/ui/          built-in web panel: JSON API over the local store + embedded SPA (read-only under a panel)
web/                  the panel frontend (web/ui, Vite) embedded via web/embed.go
internal/authutil/    password hashing and random identifiers for the panel login
internal/agent/       managed-mode loop: pull -> render -> apply, stats -> push
internal/forward/     TCP/UDP userspace relay with probes and counters; nftables and realm backends
internal/ingressguard/ nftables input guard for cores that cannot bind one address (mita behind a line)
internal/firewall/    opens bosun's own ports in ufw / firewalld and closes them again
internal/certs/       ACME certificates for inbounds and the panel (HTTP-01 / Cloudflare DNS-01), pushed PEM pairs
internal/dns/         Cloudflare records for the panel domain, decoy site and TLS inbound names
internal/decoy/       the node's own HTTPS site on loopback for REALITY to steal
internal/realityscan/ REALITY target scanner with CDN and TLS record size checks
internal/warp/        Cloudflare WARP registration and WireGuard outbound
internal/shaper/      per-user bandwidth limits with nft connmark + tc
internal/probe/       latency checks for the panel's status page (carrier probe points, icmp/tcp/http/download tasks), attached to every beat
internal/netdiag/     bounded on-demand DNS, service, download and route diagnostics
internal/doctor/      read-only self-check (listeners, certs, ports, firewall, disk, panel, clock)
internal/backup/      standalone backup archive and restore
internal/telegram/    Bot API client for the standalone panel (doctor alerts, /status)
internal/logring/     recent log records in memory for the panel's log view
internal/metrics/     Prometheus text exposition
internal/config/      YAML config
internal/sysinfo/     host status snapshot
```

## Install on a node (Linux: systemd, OpenRC or OpenWrt monitoring)

Standalone, with the built-in web panel on port 2053:

```sh
curl -fsSL https://raw.githubusercontent.com/zeptop-dev/bosun/master/scripts/install.sh | sh
```

The installer prints the generated login. Open `http://<server>:2053/`, add inbounds
and users, hand out subscription links. Put the panel behind Caddy or reach it over
an SSH tunnel; or set `web.cert`/`web.key` for TLS.

Managed by Captain from the start (no local panel edits):

```sh
curl -fsSL https://raw.githubusercontent.com/zeptop-dev/bosun/master/scripts/install.sh | sh -s -- \
  --captain https://captain.example.com --pair ABCD-EFGH
```

"Add node" in Captain prints this ready to paste as
`curl -fsSL https://<captain>/api/agent/install.sh?pair=CODE | sh`, and a Docker
installer command with `--mode docker --web-upgrade`. This creates a Compose
installation and registers its host updater for future panel-requested upgrades.
For manual Docker-run deployments, `BOSUN_CAPTAIN` and `BOSUN_PAIR` still select the
Captain driver; the pair code is only used until its token is stored.
The pair code is used once. The native installer verifies release checksums,
writes `/etc/bosun/config.yaml`, and starts the `bosun` service. Docker mode
creates a Compose deployment under `/opt/bosun` with persistent storage.
Cores are downloaded on first start. Use `... | sh -s -- upgrade` to upgrade without changing settings;
`... | sh -s -- uninstall --yes` removes the installation and data.
`--keep-data` retains configuration and data. Piped through
`sh` the script itself never lands on disk.

### OpenWrt observation point

OpenWrt native installation supports **Captain-managed monitor-only mode** on
x86-64 and ARM64, starting with bosun v0.89.0. Other router architectures do
not have official release binaries. Use a device with enough persistent storage
for the binary, its upgrade backup and monitoring state; small flash-only routers
may need an operator-configured persistent overlay first.

```sh
curl -fsSL https://raw.githubusercontent.com/zeptop-dev/bosun/master/scripts/install.sh | sh -s -- \
  --monitor-only --captain https://captain.example.com --pair ABCD-EFGH
```

The router needs `curl` with trusted CA certificates and `sha256sum`. The installer
does not install OS packages, proxy cores, proxy accounts or firewall rules.
OpenWrt procd starts bosun at boot and restarts it after self-updates. Manage it
with `/etc/init.d/bosun start|stop|restart|enable|disable`; read logs with
`logread -e bosun`. Full-server mode and transitions into it are refused on OpenWrt.

Configuration remains at `/etc/bosun/config.yaml`; data and the pairing token live
under `/etc/bosun/data`, because OpenWrt `/var` is normally volatile. Native CLI
upgrade preserves this layout and stores its backup under `/etc/bosun-updater`.
Panel-requested binary updates use the existing self-update path and procd respawn.
Local `uninstall --yes` stops/disables only bosun and removes its owned files;
`--keep-data` preserves configuration, identity and backups. Panel-requested remote
removal/conversion is not supported for this router layout; use local uninstall.

A monitor-only router provides ICMP/TCP/HTTP observation, not a proxy client.
A successful TCP connection is not proof of proxy authentication or a complete
Internet path. Explicit interface binding constrains the observation socket but
does not rewrite third-party transparent-proxy policy: verify routing and proxy
exclusions on the router before interpreting results as direct-WAN measurements.

### Docker Compose

Docker installed (`curl -fsSL https://get.docker.com | sh`), then:

```sh
mkdir -p /opt/bosun && cd /opt/bosun
curl -fsSLO https://raw.githubusercontent.com/zeptop-dev/bosun/master/deploy/docker-compose.yml
docker compose up -d
docker compose logs bosun 2>&1 | grep 'web panel login'   # first-start login, printed on stderr once
```

Open `http://<server>:2053/` (or reach it over an SSH tunnel:
`ssh -L 2053:127.0.0.1:2053 root@<server>`). `network_mode: host` is required:
the proxy cores bind the node's ports directly and forwards use the real
interfaces. Cores are downloaded into the `bosun-data` volume on first use.

To start already managed by Captain, or to change the panel port or add TLS
certificates for inbounds, put a `config.yaml` next to the compose file (start
from `config.example.yaml`) and uncomment the mount lines in the compose file.

Day-to-day:

```sh
docker compose logs -f bosun
docker compose pull && docker compose up -d   # manual deployment without the optional host updater
```

## Online devices

Captain's device limit needs each node to report which client IPs a user is
connected from. Xray (stats API, sampled every 10 s and kept for 3 minutes
because Xray forgets an address 20 s after its last connection), Hysteria
(auth callback) and sing-box (joined from its per-connection log lines;
sing-box always runs at log level `info` for this, the configured
`log_level` only filters what reaches bosun's own log) report them. mieru
(mita) exposes sessions without user names, so mieru inbounds do not count
toward device limits.

Traffic is counted per user *and inbound*: each inbound's users get their
own identity in the core (Xray email / sing-box name `NAME|TAG`,
`spec.InboundUser`), and the report carries one entry per user and inbound
so a panel can charge the inbound's own group. Panels that only know users
(Xboard, the local panel) receive one summed entry per user.

### Forward WireGuard device identities (bosun 0.77)

Native WireGuard identifies a peer by its public key. Importing the same
legacy user configuration on independent devices makes them share that
identity; their endpoint roaming can interrupt each other. Registered
devices instead receive stable independent keys and unique `10.67.0.0/16`
host addresses, separate from the legacy `10.66.0.0/16` user pool. A device
must be present in the server's desired state before its subscription is
issued. Device identities are never reused; Captain may reuse a freed address
slot only with a new independently generated device identity.

`spec.User.wireguard_peers` adds these registered peers. The legacy peer is
retained unless `wireguard_legacy_disabled` is explicitly set. Missing new
fields preserve old configurations. Each device's key includes both the
parent account's UUID and its device UUID, so rotating account credentials
also changes all device keys. Other proxy protocols keep the account's usual
credentials. A selected `subscription.Line.wireguard_peer` controls only
that line's WireGuard client identity; invalid selections fail instead of
silently returning the shared legacy identity.

This feature requires bosun 0.77 and Xray's reported `wireguard_devices`
capability. The adapter checks the actual executable version: upstream
26.6.27 introduced source-address-to-user attribution for WireGuard.
Earlier versions, including the default 26.3.27 build, **ignore peer email**
and cannot supply the per-user WireGuard traffic accounting or user-routing
marks described here. Legacy connectivity remains available on those
cores, but new device fields are rejected until a capable core is selected.
The version threshold identifies the feature, not a recommendation to
install any later release; check the core catalog's compatibility status.
The optional `26.7.28-r2` build uses Go 1.27.3 and vetted dependency security
updates. It remains **caution** and requires explicit selection; the default
core is unchanged. Bosun preserves its explicit private-access policies on
this core, and rejects removed or incompatible outbound settings instead of
silently changing their meaning.

On capable cores, legacy and registered peers all use the parent's
`NAME|INBOUND` billing identity and the same user shaping mark. They share
the account's traffic allowance and speed limit rather than gaining an
allowance per device. Peer changes replace the running WireGuard config,
including revocations; they require a core restart and can briefly interrupt
other inbounds on that core. The upstream email-based hot removal API is
not used, since several keys intentionally share one account email.

An opt-in local integration test checks concurrent independent clients,
shared account accounting, separate inbound accounting, legacy coexistence
and revocation against a real Xray binary, without changing OS networking:

```sh
BOSUN_XRAY_WG_TEST_BINARY=/path/to/xray go test ./internal/core/xray -run '^TestWireGuardDevicesLiveXray$' -count=1
```

Linux root can additionally verify both devices against the real shared
2 Mbps shaper with `BOSUN_WG_SHAPING_TEST=1` and the same binary variable,
running `TestWireGuardDevicesSharedLimitLinux`. The test creates private
network namespaces; it never edits the host's networking. Updating device
support raises the built-in bosun update/rollback floor to v0.77.0.

## Resource detail (v0.56)

The standalone Overview and Captain node detail show logical CPU utilization,
all discovered NIC counters/rates, local filesystem capacity/inodes, disk I/O
throughput/IOPS, and CPU/RSS for bosun and supervised proxy/realm processes.
Process CPU uses 100% per logical core. Missing readings and first/reset
rate samples are null, displayed as **—**; measured zero is still zero.
Sampling is serialized and cached for one second across reports, UI and
external exporters; no second monitoring agent is required.

Host facts keep `cpu_cores` as the logical CPU count for compatibility. Since
**v0.76.0**, Linux agents additionally report `cpu_physical_cores` and `cpu_sockets` when online
CPU topology is complete and consistent in sysfs and virtualization detection
finds no guest environment. Counts cover cores/packages with online threads;
they do not assume two threads per core or include fully offline processors.
`virtualization_role` is `guest` (including containers), `host`, or `none`
(detection found neither a VM nor a container); omitted means unknown.
The existing gopsutil guest result takes precedence. For other results the
optional `systemd-detect-virt` command must complete successfully, including
its explicit `none` result, before physical counts are exposed. A hypervisor
module alone does not prove bare metal because VMs can run nested hypervisors.
Missing tools, failed detection and incomplete topology leave physical counts
unknown; no packages are installed. This is OS-reported topology, not hardware
attestation. Unknown virtualization or incomplete non-guest topology is retried
at most once every five minutes, so a temporary failure does not remain unknown
until restart. Old agents and panels continue to use the logical CPU count.
In containers this is the OS-visible CPU count, not a cgroup CPU-time quota.

In standalone Probe settings, set exact interface include/exclude lists for
host traffic totals. Empty includes use the default loopback/Docker/veth/bridge
filter and exclude bosun's reverse WireGuard interfaces (`bwg1`–`bwg16383`)
and shaping interfaces (`ifb-bosun`, `ifb-bosun-up`): their packets are already
counted on the underlying interfaces. Their individual counters remain visible.
Explicit includes can select these interfaces; explicit exclusions always win.
Other custom WireGuard, TUN and IFB names keep their existing defaults.
Captain controls this per managed node.
The corresponding standalone YAML is `probe.resources.include_interfaces`
and `probe.resources.exclude_interfaces` (lists). Selection only affects
monitoring totals, never proxy-user billing.

Since **v0.76.0**, filesystem capacity is collected independently in the background every 15
seconds, with mount discovery once per minute. Linux uses the collector's own
mount namespace, includes local mounted filesystems (including RAID/LVM-backed
filesystems, Btrfs subvolumes and ZFS datasets) and explicitly supports
`fuse.mergerfs`. Other FUSE and remote filesystems remain excluded; the root
filesystem retains compatibility even in containers. Repeated bind mounts are
deduplicated when their filesystem identity is known; non-root subdirectory or
file binds are excluded, so container configuration-file binds do not appear as
additional host disks. Shared pools/subvolumes
are never summed into a machine capacity: the legacy disk summary still means
the root filesystem only.

Root capacity has its own worker slot and at most three other filesystem reads
run concurrently. A stuck syscall keeps its slot until it actually returns,
even after the three-second deadline, so unavailable mounts neither block
heartbeats nor spawn unbounded retries. The first readings are briefly unknown;
failures, timeouts and samples older than 90 seconds have null counters.
`filesystems[].sampled_at` is the last successful read time in Unix milliseconds,
not the enclosing heartbeat time. Consumers must preserve that clock when
displaying or storing repeated cached samples.

Each filesystem also has an opaque `id`. A Linux mergerfs mount has `pool: true`;
`member_mounts` is included only when the documented read-only
`user.mergerfs.branches` xattr on `<mount>/.mergerfs` completely matches currently
mounted filesystem roots. Subdirectory branches, missing mounts and unavailable
xattrs leave membership unknown; names and equal capacities are not evidence.
Only mountpoints discovered locally are queried. Device capacities and disk
I/O are shown separately because partitions and virtual devices can overlap.
Only supervised processes are inspected, without command-line enumeration.
Detailed resources are private to management pages, not Captain's public page.

GPU sampling is opt-in through the same resource settings, or
`probe.resources.gpu: true`. Linux NVIDIA (`nvidia-smi`) and AMD (amdgpu
sysfs/hwmon) provide utilization, VRAM, temperature and power where supported.
Missing fields remain unknown; driver tools are not installed automatically.
Other GPU vendors and operating systems are not supported in this batch.
One asynchronous worker samples at most every 15 seconds, with a two-second
command deadline, 64 KiB output and 32-device limit. A blocked driver cannot
block host heartbeats or accumulate workers, even after disable/re-enable.
The UI distinguishes disabled, pending, unavailable, failed and stale samples.
Captain deduplicates GPU sample sequences for private resource history;
standalone bosun shows current readings. GPU process enumeration is not enabled.

## Probe beats

When Captain's probe collection is on, the node sends a light host sample every
few seconds (`POST /api/agent/beat`): CPU, memory, swap, disk, load, network
rate and totals, TCP/UDP/process counts, uptime, IPv4/IPv6 reachability,
static host facts, plus latency results: TCP or ICMP checks against the
carrier probe points (Zstatic province presets for TCP, NextTrace Beijing for ICMP;
Captain can name its own), with independent IPv4 and IPv6 series, and panel-defined tasks (icmp, tcp, http,
download). High-frequency beats and latency tasks stop when collection is off;
minute host reports continue. Captain can disable its public page separately.

Without Captain (local or Xboard driver) a `probe:` section in config.yaml
runs the same checks and exposes them on `/metrics` as
`bosun_probe_latency_seconds` / `bosun_probe_loss_ratio`:

```yaml
probe:
  enabled: true
  carrier_probe:
    protocol: icmp                # tcp or icmp; default tcp
    family: dual                  # ipv4, ipv6 or dual; default ipv4
    tcp_province: bj              # TCP preset province; default Beijing
    # Empty TCP lists use Zstatic in this province; empty ICMP lists use
    # NextTrace Beijing CT AS4134 / CU AS4837 / CM AS9808.
    # All four lists are saved independently: tcp_ipv4, tcp_ipv6,
    # icmp_ipv4 and icmp_ipv6. TCP targets require a port.
    icmp_ipv4:
      - { name: example, addr: 192.0.2.10 }
    icmp_ipv6:
      - { name: example, addr: "2001:db8::10" }
  tasks:
    - { name: cf, type: tcp, target: 1.1.1.1:443, interval_seconds: 30 }
    # a dedicated line measured from its own NIC (all task types honour source_ip)
    - { name: IPLC, type: tcp, target: 198.51.100.20:17701, source_ip: 10.10.0.2 }
```

Carrier probes run every 10 seconds. ICMP requires raw ICMP permission or an
available unprivileged ping socket; failures never fall back to TCP or another IP
family. IPv4 and IPv6 records have independent windows and opaque series IDs,
which change when protocol, family, label or target changes. Prometheus carrier
metrics include `family` and `series` labels so dual-stack targets cannot collide.
These checks follow the server route to the selected target, not a proxy chain.
The legacy `carrier_ping` / `carriers` settings remain readable; without an
explicit `carrier_probe`, omitted targets use Zstatic Beijing TCP IPv4 defaults.
An explicit `carrier_probe` supersedes those legacy runtime settings. The local
UI keeps its carrier enable switch and preserves all four target lists.

TCP presets use the [Zstatic province catalogue](https://www.zstaticcdn.com/):
`{province}-{ct|cu|cm}-v{4|6}.ip.zstaticcdn.com:80`. The 31 mainland province-level
codes are `bj tj he sx nm ln jl hl sh js zj ah fj jx sd ha hb hn gd gx hi cq sc gz yn
xz sn gs qh nx xj`. The selected province is shared by both TCP address families;
dual mode measures each family independently. A nonempty custom list takes
precedence for its own family and is never overwritten by changing province.
The UI identifies custom lists and offers an explicit restore-preset action.
ICMP keeps its separate NextTrace defaults and custom lists; the TCP province
is remembered while ICMP is selected. Province changes produce distinct target
series, so previous target samples are not included in the new target's window.

The province field is additive. Updated Captain expands preset lists into explicit
addresses before delivery, so existing agents supporting `carrier_probe` can use
them even if they do not recognize `tcp_province`. Older settings clients omitting
that field preserve the saved province; send `bj` explicitly to reset it. This
compatibility does not upgrade older panels or reinterpret their custom targets.

### Carrier monitoring compatibility

Managed protocol/family selection requires bosun v0.82.0 and Captain v1.43.0
or newer. The new panel suppresses legacy carrier checks on older agents rather
than presenting old TCP measurements as the requested ICMP or IPv6 series;
their proxy services and ordinary monitoring tasks continue. An older Captain
can keep using the legacy carrier fields with a new agent, but cannot select or
interpret the new independent modes.

Legacy custom IPv6 literals retain IPv6; legacy custom hostnames have no stored
family and use IPv4. Select IPv6 explicitly for an IPv6-only hostname. TCP
connection refusal counts as host reachability under the existing carrier
policy, not as an open service port. A target may answer ICMP while
timing out on TCP, so compare the selected protocol and family when interpreting
readings. No subscriber routing, traffic accounting or proxy cores are changed.

**中文说明：** bosun v0.82.0 / Captain v1.43.0 支持三网 TCP/ICMP 与
IPv4/IPv6/双栈选择，四套目标分别保存，双栈结果独立统计；无权限、不可达和超时
保持各自含义，不自动换协议或地址族。新面板对旧节点提示升级，不会把旧 TCP
结果当成 ICMP 或 IPv6；代理服务和普通监控任务继续运行。旧配置中的 IPv6
字面地址保持原地址族，自定义域名默认 IPv4，只有 IPv6 的域名需明确选择 IPv6。
TCP 拒绝连接仅证明目标主机有响应，不证明端口开放；ICMP 可达也不代表 TCP 可达。
TCP 默认目标改用 Zstatic 省级三网，默认北京，可搜索选择 31 个省级地区，
IPv4/IPv6 共用所选省份、双栈独立探测。手填目标按地址族优先生效，选省份不会
覆盖它；需要时明确点击“恢复省份预设”。ICMP 仍使用独立的 NextTrace 北京或
自定义目标。切换省份后的统计与原目标隔离。新版 Captain 将省份预设展开为
明确地址后下发，已有支持 carrier_probe 的节点无须为省份选择单独升级。
本次不改变用户代理路由、计费、订阅或默认内核。

## Network quality (v0.56)

Standalone **Probe** and Captain's node monitoring detail show the latest real
attempt, its failure reason, HTTP status where applicable, and a rolling window
of the last 30 attempts: failure ratio, min/max, P50/P95 and jitter. Jitter is the
mean absolute difference between adjacent successful latencies; a failed attempt
breaks the pair. Unsupported or incomplete phases display **—**.

Periodic checks make one attempt per sample, with no best-of-retries filtering.
ICMP sends one echo. Ordinary TCP checks require a successful connection; a
refused carrier/line target still proves host reachability and is explicitly labelled
as such. HTTP accepts 200–399 without following redirects; downloads require a
2xx response and a nonempty body. HTTP timing separates DNS, TCP connection, TLS
handshake and the wait from sending the request to its first response byte.
Latency is measured to response headers; download throughput excludes that setup.
These are probe-attempt failure ratios, not inferred network packet-loss rates.

Captain beats carry up to 60 unacknowledged attempts per target. A successful
beat acknowledges only that batch; readers of the local UI or exporters do not
consume it. Reconfiguration starts a new sequence epoch and discards the old
configuration's pending results. Captain 1.7 deduplicates these attempts and
provides history; older panels retain their previous aggregate behavior. The
standalone UI shows current/rolling results without a persistent history store.

### On-demand diagnostics (v0.56)

Standalone **Probe** also runs DNS A/AAAA lookup (optional resolver IP/port), TCP
connection checks, HTTP status/phase timing, bounded download throughput and
MTR/traceroute reports. `POST /api/diagnostics/network` takes a typed request
(`type`, `target`, optional `source_ip`, DNS-only `resolver`), requires the local
administrator and rejects cross-origin requests. Managed nodes use Captain's
node detail instead; Captain >= 1.7 queues the same checks for bosun >= 0.56.

One check runs at a time per node, for at most 35 seconds. Downloads read at most
64 MiB or 8 seconds of body transfer, require nonempty 2xx responses, verify TLS
and do not follow redirects. The result measures that download, not total link
capacity. Diagnostic traffic affects NIC totals, not proxy-user billing.

Route checks require installed `mtr` / Linux `traceroute`; bosun reports missing
tools without installing them. Fixed arguments cap routes at 20 hops (five rounds
for MTR). A resolved literal IP is passed directly to the executable, never to a
shell. Output is bounded at 32 KiB and rendered as escaped text. Successful tool
exit means a completed report, not proof of destination reachability or loss.
Captain tasks expire after two minutes; both ends check expiry. Node restarts may
repeat an unexpired task before its result reaches Captain. Captain stores up to
20 recent results from 24 hours; standalone keeps only the current page result.

## Retired external monitoring integrations

Komari and DStatus registration, reporting and scrape endpoints have been removed.
Use the built-in resource/network monitoring and status page. Captain's Glassmorphism
React theme remains available and does not need a Komari server.

Legacy settings API paths retain their response shapes but return disabled settings;
enabling them is rejected. Protocol fields and old database migrations are retained
for compatibility. Captain no longer sends exporter configurations, so older managed
agents stop exporting after their next successful state pull. Upgrade standalone
agents to stop their exporters. Existing stored credentials are inert and are not
used for exporter connections; removing this feature does not delete remote monitoring accounts.

## Certificates

Inbounds that need TLS (Hysteria2, Trojan, AnyTLS, VLESS/VMess over TLS) can
tick "Automatic certificate": bosun obtains a Let's Encrypt certificate for the
inbound's server name and renews it a month before expiry, then restarts the
core so it picks the new files up. Two challenge types:

- **HTTP** (default): port 80 on this machine must be reachable from the
  internet for the few seconds of the challenge; bosun listens on it only then.
- **DNS**: for wildcards and for boxes that only expose a port range (IPLC
  entrances). Needs a Cloudflare API token with `Zone.DNS` edit permission,
  entered once in Settings (or pushed by Captain).

Set the Let's Encrypt account email in Settings. The same mechanism serves the
panel over HTTPS: enter a panel domain in Settings and restart. Certificates and
the ACME account live in `<data_dir>/certs/`. Certificates you manage yourself
still work through `certs:` in config.yaml; an inbound whose certificate cannot
be obtained is skipped (shown on the overview) and retried on the next pull,
so one broken domain never takes the other inbounds down.

### Pushed certificates

Captain can push PEM pairs (uploaded by the operator or delivered by a
certificate manager such as Certimate through Captain's webhook) in
`node.certificates`. bosun validates each pair, writes it under
`<data_dir>/certs/custom/<domain>/` and uses it for every standard-TLS
inbound whose server name it covers (exact or `*.wildcard`), ahead of ACME
and the local `certs:` config. They are reported with method `custom`.

## Updating

Settings → Backups and maintenance → "Version and updates" checks GitHub Releases (cached 20 minutes; a
red dot on the version badge means a newer release exists). "Update and
restart" downloads `bosun-linux-<arch>` for the running platform, verifies it
against the release's `SHA256SUMS`, swaps the binary atomically (the previous
one stays as `bosun.backup` for "Roll back") and exits; systemd's
`Restart=always` starts the new version. Cores restart with it, so users drop
for a few seconds. Managed nodes can also be upgraded from Captain's node list,
one at a time or all at once: the request rides on the next report and the node
applies it the same way. Captain can also roll a node back (a `rollback` job):
bosun puts `bosun.backup` back, reports the version and restarts.

Docker deployments can use the optional host updater for the same web and
Captain-managed upgrade controls. Install with `--mode docker --web-upgrade`, or
run the installer `upgrade` action once for an existing Compose installation.
The host pulls and replaces the image; the web process never receives the Docker
socket. See [lifecycle operations](docs/LIFECYCLE.md) for backup and failure handling.
`bosun` also logs a notice every six hours when a newer release exists.

## Console navigation

The standalone console groups its pages into Overview, Services, Users and
Monitoring and diagnostics. Section labels group directly visible page links
on desktop and mobile, without a second click to expand common tools. Settings
stays at the bottom of the sidebar, with
categories for node identity and pairing, network access, traffic policies,
subscription output, notifications and integrations, and maintenance. Each
editor has its own URL, such as `/settings/network`; directory search uses only
navigation metadata. My account, in the avatar menu, contains the administrator
login name/password, TOTP and personal API tokens.

Only the selected settings editor loads its data and polls its status. Unsaved
changes are protected when navigating away, and status refreshes do not replace
an edited form. Settings still use the existing whole-document API: before
saving, the console reads the current document and overlays only changed fields
from the current section. Blank write-only secrets retain their existing values.
This preserves other sections but is not a server-side concurrency lock.
Managed and fixed-driver restrictions still come from the same backend; moving
an editor does not make a protected operation locally editable.

## Standalone vs managed

`panel.driver: local` (the default) keeps inbounds, users and forwards in
`<data_dir>/local.json`, edited through the web panel. Every save applies at once:
cores are reconfigured or restarted as needed. Users get per-user quota and expiry,
traffic counters, share links and a `/sub/<token>` subscription whose format follows the client (Clash/mihomo YAML, sing-box JSON, Surge, Loon, Quantumult X, Stash, Surfboard, else a base64 URI list; `?client=` forces one). The renderers live in `pkg/subscription`, which Captain imports too.

The shared renderer also accepts a typed per-line `IPVersion` policy, used by
Captain v1.59.0 for published nodes. The standalone panel retains its existing
subscription controls; updating a managed bosun process alone does not change
published node policies. See [connection IP version](docs/SUBSCRIPTION_IP_VERSION.md).

**中文说明：** bosun v0.93.0 的共享订阅库支持逐节点选择 IPv4、IPv6、双栈或
保留原客户端行为，由 Captain v1.59.0 的节点设置调用。严格的单地址族策略只在
能准确表达的客户端格式中输出；双栈不保证并发竞争。此功能不修改服务端监听、
DNS 记录或出站，也没有给 bosun 独立面板新增逐节点选择器。

SSH proxy entries are available in Mihomo and sing-box subscriptions with a
pinned host public key and TCP-only transport. NekoBox Android's explicit
`?client=nb4a` alias selects sing-box; client import/version limits are described
under [SSH proxy](docs/CORE_MANAGEMENT.md#ssh-proxy).

Users → Edit → Change ID assigns an unused positive integer (up to
9007199254740991), preserving credentials, subscription URLs and traffic
counters. The API is `PUT /api/users/{id}/id` with `{"id":42}`; it returns
the new ID. A separate immutable accounting ID keeps delayed core traffic
with the same user even if the old visible ID is reused. In managed mode,
change user IDs in Captain instead.

Standalone accounts are separate objects in `local.json`, not SQL tables:
`admin` is the single console login and `users` contains subscribers. The
administrator has no numeric ID and does not consume user numbers. Its
username can be changed under My account without creating a subscriber.

The standalone panel carries the same node-side features as Captain's node
page: NAT / IPLC ingresses and port mappings (inbounds and forwards bind to the
address, share links advertise the provider's entry or its domain on the
mapped port, and dedicated lines get an RTT task from their NIC), landing
outbounds and route rules (paste a share link, chain exits, pick a default
exit), operator certificates (PEM pairs used ahead of ACME for the names
they cover) and the probe (carrier latency targets, tasks with an optional
source address; results on the overview and `/metrics`). In local mode the
panel's probe settings win; the `probe:` section of config.yaml only applies
to the Xboard driver.

Ingresses support either a continuous local port range with a public-port
offset or explicit local ranges mapped to public ranges (equal start/end for a
single port). Explicit mappings replace the continuous range, cannot overlap,
and apply equally to TCP and UDP. Reserved ports are local ports, such as the
provider's SSH mapping. Both inbound and forward edits reject reserved or
unmapped ports, including the extra UDP port of mieru BOTH. An explicit listen
address must match the selected ingress's local address; blank inherits it.

Enable **Require an ingress on this node** for a NAT-only server to prohibit
direct inbound/forward listeners. Existing configurations retain the previous
default (off); the new NAT form defaults to on. Enabling the policy or changing
ranges checks existing configurations first, and used ingresses cannot be
deleted. These restrictions apply to managed proxy/relay listeners, not SSH or
other system services. They record the provider's mappings; they do not create
NAT mappings upstream. The local JSON persists `kind`, `port_mappings`,
`require_ingress` and each forward's `ingress_id`; runtime configuration uses
resolved bind addresses rather than editor references.

The installer asks for the panel username, password and port when run on a
terminal (blank keeps `admin`, a generated password and `:2053`; `r` picks a
random port); `--yes` skips the questions, `--user`, `--password` and
`--web-listen` answer them up front. `bosun admin set -user U -password P`
changes the login later; `bosun admin reset-password` generates a new one.

Settings → Node and pairing → Mode → "Hand over to Captain" takes a pair code, snapshots the local
objects, and restarts the agent on the Captain driver; the panel turns read-only.
"Detach" comes back to local mode, restoring the snapshot or keeping the last
state the panel pushed. `bosun admin reset-password` recovers a lost login.

`panel.driver: captain` or `xboard` pins headless managed mode from the config
file; `web:` may still be set for read-only diagnostics. `panel.captain.url`
has to be https (`panel.captain.allow_insecure: true` allows plain http for a
lab, where the node token and every pushed config travel in clear).
`web.trusted_proxies` names the reverse proxies whose `X-Forwarded-For` the
panel's login limiter and allow-list believe.

### Doctor

Doctor is a read-only self-check: cores running, every inbound answering a
TCP connect on its bind address (UDP-only inbounds are skipped), bind
addresses present on an interface, forward listeners and targets, certificate
presence and expiry, port clashes across inbounds and forwards, a
best-effort firewall look (a default-drop input policy without an accept
rule for an inbound port), disk and swap, contact with the panel,
reporting and NTP sync. The agent runs it 30 s after start and every 10
minutes and sends the result to Captain when it changed (at least every 30
minutes) as `report.doctor`; the panel page "Doctor" (`GET /api/doctor`)
runs it on demand with a 30 s cache. `bosun doctor -c config.yaml` runs the
same checks outside the service and exits 1 when one failed; because that
process does not run the cores, the core check is skipped there.

### Backup and restore (standalone)

Settings → Backups and maintenance → Backup downloads `bosun-backup-<date>.tar.gz` with `local.json`,
its traffic history, legacy backup data and operator certificates
(`certs/custom`); ACME storage and panel TLS files are not included and are
obtained again. Restore (`POST /api/backup/restore`, local mode only)
validates the archive, refuses one taken while managed, writes the files
atomically and reloads the store in place, so cores reconfigure at once;
the archive's admin login wins and existing sessions end when it differs.
The archive carries every node secret (admin hash, TOTP, API-token hashes,
user credentials, WARP key, Cloudflare and Telegram tokens), so it can be
sealed with a passphrase (AES-256-GCM under an argon2id key) and the panel
asks for one by default; restore takes the same passphrase.
`bosun backup create [-o FILE] [-passphrase P]` and
`bosun backup restore FILE [-passphrase P]` do the same from the shell
(restore wants the service stopped, or `--force`).

## Run

```sh
make build
cp config.example.yaml /etc/bosun/config.yaml   # edit panel settings
bin/bosun core list                              # manifest + what is installed
bin/bosun core install xray                      # optional; run installs missing cores itself
bin/bosun render -c /etc/bosun/config.yaml       # print what would be applied
bin/bosun run    -c /etc/bosun/config.yaml
```

Current manifest:

| core | version | status | note |
|---|---|---|---|
| singbox | 1.14.1-r3 | tested | compatible default: upstream 1.14.1 with Go 1.26.10, security dependency pins, stats and WARP |
| singbox | 1.14.4-r1 | caution | optional parser upgrade with the same security pins; repeated group members require correction before explicit activation |
| singbox | 1.14.1-r2 | broken | legacy Go 1.26.8 and dependencies have reachable vulnerabilities; use 1.14.1-r3 |
| singbox | 1.14.1-r1 | broken | legacy Go 1.26.0 and dependencies have known vulnerabilities; use 1.14.1-r3 |
| singbox | 1.14.0-r2 | tested | upstream 1.14.0 built with `with_v2ray_api` and `with_wireguard` (WARP) |
| singbox | 1.14.0 | caution | first build without `with_wireguard`; WARP outbounds fail |
| xray | 26.3.27-r1 | tested | upstream 26.3.27 rebuilt by bosun CI with Go 1.26.8 (the official binary is Go 1.26.1); REALITY works with mihomo and sing-box clients |
| xray | 26.7.28-r3 | caution | optional WG device accounting; Go 1.26.10 and security dependency updates; REALITY compatibility requires bosun 0.77.1 or newer; explicit selection required |
| xray | 26.7.28-r2 | broken | Go 1.27.3 TLS buffer layout is incompatible with this upstream version's Vision implementation |
| xray | 26.3.27 | tested | official binary; REALITY works with mihomo and sing-box clients |
| xray | 26.9.9 | broken | REALITY rejects mihomo/sing-box clients |
| mita | 3.37.0 | tested | official mieru server; line-bound inbounds bind natively (`listenIPAddress`) |
| mita | 3.36.1 | tested | official mieru server; line-bound inbounds need the nft ingress guard |
| hysteria | 2.12.3 | tested | official Hysteria 2 server |
| hysteria | 2.12.2 | tested | official Hysteria 2 server |
| snell | 5.0.0 | caution | Surge snell-server v5 (official zip, digest pinned); not verified end to end |
| snell | 4.1.1 | caution | Surge snell-server v4 for older clients |
| realm | 2.9.6 | caution | zhboner/realm for the `realm` forward backend; not verified end to end |

## sing-box and Xray binaries, and CI

Official sing-box release builds do **not** include the V2Ray stats API, which
per-user accounting needs. `scripts/build-singbox.sh` builds fixed upstream
commits with the extra tags
(`with_v2ray_api` among them) and reviewed security dependency pins. Upstream Go
source is unchanged; only `go.mod` and `go.sum` differ, and module checksums are
verified by the Go toolchain. Each package includes corresponding source and
its original GPL license. No upstream implementation is vendored into bosun.

Xray's official binaries are fine feature-wise but trail Go's security
releases (26.3.27 is Go 1.26.1, which misses the crypto/tls and net/http fixes
since), so `scripts/build-xray.sh` rebuilds the unmodified upstream tag with
upstream's own release flags and the Go toolchain pinned in bosun's `go.mod`.
Every Go binary bosun ships or builds — bosun itself, sing-box, Xray — uses
that one toolchain line, and a weekly `govulncheck` run says when it is due.

GitHub Actions (`.github/workflows/`) run tests on every push, and on a `v*`
tag cross-build bosun for linux amd64/arm64 and attach the binaries plus
`SHA256SUMS` to the GitHub Release, and push the container image. The `singbox`
workflow builds both reviewed packages in separate jobs, tests
both real cores, and publishes immutable pre-releases only when explicitly
requested or during a product tag release. CI and manual product rehearsals
consume the compatible default artifact without publishing. The `xray` workflow
accepts its reviewed version and rebuild suffix:

```
releases/download/singbox-1.14.1-r3/sing-box-1.14.1-r3-linux-{amd64,arm64}  + SHA256SUMS
releases/download/singbox-1.14.4-r1/sing-box-1.14.4-r1-linux-{amd64,arm64}  + SHA256SUMS
releases/download/xray-26.3.27-r1/xray-26.3.27-r1-linux-{amd64,arm64}      + SHA256SUMS
releases/download/<tag>/bosun-linux-{amd64,arm64}                     + SHA256SUMS
```

The installer downloads sing-box and Xray from there and verifies them against
the published SHA256SUMS. If a sing-box download is not available (workflow not
run for that version yet), the installer falls back to building from source,
which needs a Go toolchain on the node; for Xray, name an older release in
`cores.xray.version` instead. `cores.registry_token` in config.yaml is
a leftover from the GitLab package registry days: it is sent as a
`Deploy-Token` header, and only to bosun's own release downloads on GitHub,
which are public and need no token, so leave it unset (the comment next to
it in `config.example.yaml` still describes the GitLab setup). Note sing-box has no runtime user API: every
user or inbound change is a config rewrite plus restart, batched per pull interval.

## Xray binary and REALITY interop

Since bosun 0.77.1, managed Xray REALITY inbounds explicitly set
`minClientVer: "0.0.0"`, preserving the previous admission policy across core
upgrades. Xray 26.7.11 introduced a default floor of 26.3.27, which also rejects
Mihomo's REALITY version identity (1.8.2). This compatibility setting does not
change credentials, fallback limits or an explicitly supplied raw policy.
Upstream introduced the floor over client-fingerprint concerns; accepting a
client does not establish that its TLS fingerprint matches a current browser.
See [core compatibility](docs/CORE_MANAGEMENT.md) for the separate Vision build
restriction.

Tested: Xray 26.3.27 serves REALITY to mihomo 1.19.30 and sing-box 1.14.0
clients. **Xray 26.9.9 does not**: xtls/reality commit 8cdf7bf (2026-09-08,
"Reject outdated/strange Client Hello that doesn't have X25519MLKEM768 before
optional X25519") makes the server treat those clients' handshakes as
unauthenticated and forward them to the real target; Xray's own client
offers the post-quantum group first and still connects. Until
the client ecosystem catches up, pin Xray at 26.3.x for REALITY nodes or let
sing-box serve them. This is the reason bosun keeps a tested version list per
core instead of tracking the newest upstream release blindly.

Outbounds come in two forms. `remote` is core-agnostic (host, port,
credentials and the same TLS/transport vocabulary as inbounds, e.g. parsed
from a share link) and bosun renders it in each core's dialect: sing-box takes
every protocol, Xray takes vless/vmess/trojan/shadowsocks/socks/http. Raw
`settings` are passed through untranslated in the serving core's own layout.
Route rules match `inbound:<tag>` besides domain/ip/protocol/port, and
`default_outbound` on the node sends unmatched traffic through a landing
server (sing-box `route.final`; Xray puts it first).

## mita binary

Any official `mita` release works (3.36.x tested). Bosun runs it with
`MITA_CONFIG_JSON_FILE`, `MITA_UDS_PATH` and `MITA_INSECURE_UDS` pointing into
its own data dir, so it does not touch a system-installed mita's config or
socket. Unix socket paths are limited to ~100 bytes; bosun falls back to the
temp dir automatically when the data dir path is too long.

## License

MIT, see `LICENSE`. bosun runs sing-box, Xray, mita, Hysteria, snell-server
and realm as separate processes from their upstream release binaries and talks to them over their
own APIs and config files; none of their code is linked or copied, so their
licenses (GPL-3 for sing-box and mieru) do not extend to bosun. The sing-box
stats client re-implements the wire format from the public proto definition.

## Forwarding chains

A chain such as `client -> entry -> relay -> landing` is one `forwards` rule on
each hop, pointing at the next hop. The landing node serves the real protocol
(REALITY, Hysteria2, mieru, ...) and does the per-user accounting; hops in
front of it relay raw bytes and report bytes, connections and probe results.
Clients get the landing node's protocol settings with the entry host and port,
which Xboard's separate `host`/`port` vs `server_port` fields already express.

### Several targets: failover and round-robin

A rule can name further next hops in `targets` (`[{target, weight}]`, at
most eight hops in all) — a backup line for when the first one is down, or
more lines to spread connections over. `balance` picks per new connection:

- `failover` (the default): the first hop whose TCP probe is up. A dial
  that fails moves on to the next hop at once, before the client has sent
  a byte, and marks the failed hop down without waiting for its next probe;
  a recovered hop takes new connections again. Built-in relay only.
- `roundrobin`: connections spread over the hops that are up, in
  proportion to `weight` (`weight` on the rule is the first target's),
  interleaved rather than in runs. Built-in relay and realm (realm's
  `extra_remotes` + `balance = "roundrobin: …"`; realm does not retry a
  failed hop, which is why it offers no failover).

One connection always uses one hop: this spreads and survives lines, it does
not make a single download faster. nftables DNAT forwards to one address and
refuses extra targets. The report carries per-hop health, RTT and
connection counts (`targets` in each forward status; bosun ≥ 0.49), and an
older agent ignores the extra fields and keeps using `target`.

### Firewall (ufw / firewalld)

With a firewall active, bosun opens what it listens on and closes it again
when the inbound or forward goes away (`firewall_auto_open`, default on;
state in `<data_dir>/firewall.json`, doctor check "Firewall auto-open").
That covers every inbound port, every forward, the standalone panel's own
port, and **80/tcp whenever something on the node gets its own certificate
over HTTP-01** — an inbound with `auto_cert` that is not set to `dns`, or
the decoy site. Without that last one the first issuance succeeds on a
fresh machine and a renewal fails two months later.

Synchronization runs after configuration/forward changes and retries every minute.
Rules are keyed by TCP/UDP plus local port, retaining every listener reference.
Remote outbound ports do not open local listeners. UFW rules carry a private
ownership comment; firewalld uses distinct journal-owned rich rules in the
recorded default zone (positive priority 20000–29999), in both runtime and
permanent configuration, without a global reload. Existing plain allowances
are retained, not adopted. Unknown legacy records and externally edited or
conflicting rules require manual review; deleting a service cannot safely
remove those old allowances. Backend/zone changes are reported for review.

Captain's **Node → Host management → Firewall** shows rule sources and the last
synchronization result with bosun v0.72.0+. Refresh host state to update it.
A synchronized rule does not prove public connectivity: earlier deny rules,
non-default firewalld zones, cloud firewalls and NAT mappings can still block
traffic. This listener manager does not alter WG forwarding policy; the separate
[WG forwarding option](#automatic-forwarding-and-domain-preference)
requires an explicit choice for each connection. SSH rules remain explicitly
managed by the operator. Disabling `firewall_auto_open` stops listener reconciliation;
it does not delete existing listener rules. The updater floor is v0.72.0 because older
binaries cannot preserve the ownership ledger and may adopt manual rules.

### PROXY protocol (real client addresses behind a relay)

A relay hides the client: the landing node sees the relay's address, so
device counting and access logs lump everyone behind it together. A rule
with `proxy_protocol: true` (built-in relay or realm, not nft) prefixes each
TCP connection with a PROXY protocol v2 header, and an inbound with
`accept_proxy_protocol: true` (xray only, `sockopt.acceptProxyProtocol`)
reads the client's address from it. Such an inbound must be reached only
through relays that send the header: direct connections fail. Captain sets
both ends when a forward targets one of its own inbounds that expects it.

### nftables backend

A forward rule with `backend: nft` is relayed by the kernel instead of
bosun's userspace relay: bosun writes one nftables table (`inet bosun_fwd`,
regenerated on every apply and deleted when the last nft rule goes) with a
prerouting `dnat` per tcp/udp port, a postrouting `masquerade` toward the
target, a `ct status dnat accept` forward rule, and sets
`net.ipv4.ip_forward=1`. `preserve_source: true` drops the masquerade so
the target sees the client's address, which only works when the target
routes its replies back through this node. IPv4 and IPv6 targets are supported
(bosun ≥ 0.62); bracket IPv6 targets, for example `[2001:db8::10]:443`.
An explicit listen address must use the same address family as the target.
Host names resolve once at apply, choosing the listen family or preferring IPv4
when no family is specified. Use the built-in relay or realm for IPv4-to-IPv6
translation. IPv6 rules enable `net.ipv6.conf.all.forwarding=1` and retain RA
acceptance (`accept_ra=2` where it was 1) to preserve learned default routes; the `nft` binary must be installed, otherwise
the rule shows "nftables not installed" and stays down. Byte and connection
counters are not collected for nft rules. TCP health is a connection probe;
UDP health stays **not checked**, including on mixed TCP/UDP rules. A UDP
socket opening successfully is not a service check. TCP probe failure does not
remove a target from UDP selection. Backend installation failure is reported
separately. These health semantics also apply to the built-in and realm backends.

### Realm backend

`backend: realm` hands the rule to a [zhboner/realm](https://github.com/zhboner/realm)
process: bosun installs the pinned release (`coreinstall` manifest, musl
build on Alpine), writes `<data_dir>/realm/realm.toml` with every
realm-backed rule (`[[endpoints]]` with `listen`/`remote`; `both` turns UDP
on, `udp` turns TCP off) and supervises one `realm -c` process, restarting
it when the set changes. Host-name targets and UDP work; there are no byte
or connection counters. The doctor fails a realm rule when the process is
not running. Realm 2.9.6 applies `extra_remotes` and weighted round-robin only
to TCP: UDP uses the primary `remote`, including on a `both` endpoint. Changing
any realm rule restarts the shared process and interrupts its existing sessions.
See [forward transport semantics](docs/FORWARD_TRANSPORTS.md) for UDP idle,
backend update boundaries and isolated acceptance commands.

### Egress follows ingress (multi-IP hosts)

With `Node.EgressByIngress` (Captain: node → "Egress follows ingress") an
inbound bound to a specific address (its `listen`) sends its users' traffic
out from that same address: sing-box gets a `direct` outbound with
`inet4_bind_address` / `inet6_bind_address` and a rule per bound inbound,
xray a `freedom` outbound with `sendThrough`, hysteria `bindIPv4` /
`bindIPv6` on its direct outbound. Any-address inbounds keep the default
route, a node with a default landing outbound ignores the option (traffic
leaves through the landing), and speed-limited users keep their marking
exit on sing-box and xray. mita has no per-inbound egress control.

### Server-wide managed service control

Captain can request normal operation, an aggregate rate limit, or pause for
one server. This controls managed proxies and forwards while keeping bosun's
management connection and SSH available. The rate is an upload-plus-download
packet policer, separate from user quotas and per-user shaping. See
[service control](docs/SERVICE_CONTROL.md) for scope, prerequisites, recovery,
and the isolated Linux integration test.

### Per-user speed limits, beside someone else's shaping

A limit becomes an HTB class per user on the egress interface (upload) and
another on an ifb device that mirrors ingress (download), both selected by
the firewall mark the cores stamp on that user's traffic.

The egress interface may already belong to something else — a VPS init
script that paces the line below the provider's policer, a hand-written tc
setup. bosun looks at the root qdisc before touching it:

- an HTB it did not install (its own is the one with `default 0`) is left
  alone, and the per-user classes hang **under** the class that qdisc sends
  unclassified traffic to, so the line shaping still applies above them.
  That class becomes an inner class in the process, and HTB sends what no
  filter matches to its direct queue — unshaped — so everyone without a
  limit gets a leaf class of their own next to the per-user ones, with the
  line's rate and the pacing its leaf qdisc was doing, and a
  lowest-priority filter pointing at it. Removing the limits removes
  bosun's classes and filters and gives the line class its leaf back;
- bosun's own HTB, left over from before a restart, is reused: HTB has no
  qdisc-level change operation, so replacing it would fail and take the
  whole apply down with it;
- anything else — no qdisc, `fq`, `fq_codel`, `mq`, `pfifo_fast` — is
  deleted and replaced with bosun's, as before.

Either way the classes and filters that should no longer be there are
found by reading what the kernel holds, not by what bosun remembers
installing: a restart does not clear the kernel, and the agent's memory of
it is gone.

A line shaper that re-applies itself takes bosun's classes with it — most
of them start by deleting the root qdisc, and the desired limits have not
changed, so nothing would otherwise make bosun look. Every self-check
(ten minutes, and shortly after each apply) therefore lists the classes
and puts the limits back if they are missing. So running such a tool
under a live bosun is safe in both orders; the limits are back within one
self-check. Tested against [tcpfit](https://github.com/Kylin010/tcpfit),
whose `tcpfit shape` installs exactly this shape (`htb default 10` → class
`1:10` → `fq … maxrate`).

The node status and the doctor say which of the two happened
(`nested_under`).

**Upload-only nodes.** Limiting the download direction means mirroring
ingress onto an ifb device, which needs the `act_mirred` and `act_connmark`
tc actions. A container cannot load a module its host has not, so on such a
node (a privileged LXC on a NAT VPS, typically) `tc filter add … action
mirred` fails with "Failed to load TC action module". bosun keeps the
upload classes, which do work, reports `download_error` in the shaper
status, and the doctor's "Per-user speed limits" check warns with
"upload only" instead of failing. The apply counts as done, so the rule set
is not rebuilt on every state change. Nesting is what makes "the line is capped at 500 Mbit and
each user gets 50" work; before it, a limit silently wiped the line
shaping and removing the last limit deleted the root qdisc with it.

### Audit rules

The panel may push audit rules (`Node.AuditRules`): each is a route-rule
match list (`domain:`, `full:`, `keyword:`, `regexp:`, `ip:`, `port:`,
`inbound:`, `geosite:`, `geoip:`, `protocol:`) with action `block` or
`log`. Block rules are prepended to the node's route rules on every core
with routing (sing-box and xray). hysteria and mita cannot route, so a
block rule does not stop their traffic; hysteria still *reports* hits
(its request log feeds the matcher) and the panel marks those hits
"log-only" rather than counting them as blocked. Every hit of either action is matched by bosun
itself on the same log feed the connection log uses (so xray's access log
and hysteria's debug log are switched on while rules exist) and reported
with the next report as user, inbound, client address, destination and
rule; one hit per user and rule per minute, 2000 buffered. A match value
the core would refuse (a bad CIDR, an unknown protocol, an empty pattern)
is dropped here and reported by the doctor check "Panel rules" instead of
being written into a config no core will load.

sing-box writes the client's requested destination into its log without
escaping it, so a crafted destination can forge whole log lines. bosun
therefore believes a line only when it names a user this node actually
serves on that inbound and the destination looks like a host; a forged
line naming somebody else is dropped. xray and hysteria escape their
fields and are not affected. Treat sing-box attribution as advisory
anyway: it comes from a log, not from an API. `geosite`,
`geoip` and `protocol` matches block in the core but cannot be evaluated
for the hit log.

### Connection log

When the panel asks for it (`Node.ConnLog`, Captain's Settings → Connection
log), the agent reports every accepted connection with the next report:
user, inbound, client address, destination host and port, TCP/UDP. The
facts come from the cores' own logs — sing-box and xray at their normal
level (xray's access log is switched on only then), hysteria at debug
(bosun filters those lines out of its own log) — so nothing extra runs on
the node; mita has no per-connection log and is not covered. A bounded
buffer (5000 events) drops the oldest when the panel is slow and reports
how many. Off by default; nothing is recorded until the panel enables it.

### Core isolation: unprivileged cores and the egress guard

With `cores.user: bosun-proxy` in config.yaml (the installer writes it for
new nodes; on an existing node add the line and restart, the account is
created on first start) every core process — sing-box, xray, mita,
hysteria, snell-server, realm — runs as that system account with only
`CAP_NET_BIND_SERVICE`, and supplementary groups are cleared. sing-box
and xray additionally hold `CAP_NET_ADMIN` while a speed limit is really
installed, because the limit marks sockets with `SO_MARK`; no other core
gets it, and the doctor says when it is granted. bosun itself stays root
for nftables, tc and the installers. If the account cannot be created or
used, bosun logs it, runs the cores as itself and fails the doctor's
isolation check rather than refusing to start. The work directories stay owned by bosun
(traversable, not writable, so a core cannot plant a symlink for a later
root-run write) and only the files a core must read change owner: its own
config and the two certificate PEMs of its inbounds. Every one of those
writes refuses to follow a symlink. certmagic's store next to the PEMs,
with the ACME account key and every site key, stays bosun's. All cores
share one account, so they can read each other's configs; nothing else on
the node is readable by a core.

The egress guard (on whenever `cores.user` is set; `cores.egress_guard:
false` disables destination restrictions but retains root-only control APIs)
adds an nftables output rule for that account:
outbound-direction packets from a core to loopback, link-local (`169.254.0.0/16`,
the cloud metadata service), RFC 1918, CGNAT (`100.64.0.0/10`) and the
IPv6 equivalents are dropped, so a subscriber cannot use the node to
reach the provider's internal network, the metadata endpoint, or the
node's own control services. On loopback only the ports a core genuinely
needs stay open: port 53 for a local DNS stub, hysteria's auth callback
and the decoy site a REALITY fallback dials. Nameservers in
`/etc/resolv.conf` that fall inside a blocked range (a VPC or
link-local resolver) are allowed automatically on TCP/UDP port 53, so DNS keeps working on
cloud images. Reply-direction packets are not blocked by destination isolation, so clients
that arrive from private space (relays, line ingresses) keep working.
The older `cores.egress_allow: [10.10.0.0/24]` remains an all-port exception.
Prefer narrow exceptions in standalone **Outbounds → Routing → Private upstream
exceptions**, Captain's node routing section, or the configuration file:

```yaml
cores:
  egress_upstreams:
    - cidr: 10.10.0.2/32
      protocol: tcp
      port: 1080
```

At most 64 exceptions per configuration source; only literal IP/CIDR, `tcp` or
`udp`, and ports 1–65535 are accepted. Local config and panel exceptions are
combined. Saving the panel list applies on the next state update; inspect the
node self-check for actual enforcement, support errors and exception count.
Turning `egress_guard` off after restart removes old destination restrictions
even if Captain is offline; it never removes root-only control API protection.

The default destination policy now includes documentation, benchmarking,
multicast, reserved and selected non-global special-use ranges (IPv4 and IPv6).
Core routing and nft consume `pkg/spec.PrivateRanges`; globally reachable
special allocations such as PCP/TURN anycast and global NAT64 stay available.
This is an explicit policy, not a continuously downloaded bogon list. See the
[IANA IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/) and
[IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/) registries.

**Scope:** these exceptions allow sockets from every core sharing the node's
core account. They are not restricted to one outbound tag or inbound. They do
not add subscriber direct routes, but a core without its own destination
filter (or an unresolved-domain route) may allow users to reach the excepted
endpoint too. Use narrowly scoped addresses/ports and upstream authentication.
Per-inbound private access is a separate, default-off policy described below.

The cores themselves also refuse those destinations for user traffic:
sing-box and xray get a reject rule for loopback, link-local, RFC 1918
and CGNAT ahead of every other rule (`Node.AllowPrivateDest` turns it
off, `Node.PrivateDestAllow` lists exceptions). The nft guard is the
backstop for destinations reached by name, which a route rule on
addresses cannot see.

The cores' own control APIs are the third layer. sing-box's `v2ray_api`
and xray's `api` are unauthenticated gRPC on loopback (127.0.0.1:9101 and
:9102 by default) and can add users, change inbounds and reset counters —
upstream offers no password for either. The guard therefore drops **every
non-root** connection to those ports, not just the core account's, so
neither a compromised core nor any other unprivileged process on the node
can reach them; bosun runs as root and is unaffected. This rule is
installed even when `cores.user` is unset.

The doctor check "Core isolation" shows the account, the guard's state and
the protected control ports, and warns when cores still run as root.

### ShadowTLS

A Shadowsocks inbound can be wrapped in ShadowTLS v3 (`Inbound.ShadowTLS`,
sing-box only — Xray has no ShadowTLS; REALITY is its answer to the same
problem). bosun then renders two inbounds: the public one is the
`shadowtls` listener, which performs a real TLS handshake with a site you
name (`handshake`, e.g. `www.apple.com:443`) and hands only authenticated
clients through to the Shadowsocks inbound, which moves to loopback. A
prober that connects sees that site's certificate and nothing else.

Every user gets their own ShadowTLS password, derived from their UUID
(`spec.ShadowTLSUserKey`), so a client needs two credentials — the
ShadowTLS password and the Shadowsocks key — and revoking a user revokes
both. `strict_mode` is on by default, which makes the listener refuse a
ClientHello the handshake server would not accept.

Subscriptions carry it where the client can express it: mihomo and Stash
as `plugin: shadow-tls` with `plugin-opts`, sing-box as a `shadowtls`
outbound the Shadowsocks outbound dials through (`detour`), Surge and Loon
as the flat `shadow-tls-*` keys, and share links as the
`?plugin=shadow-tls;…` form. The version is always written out because
mihomo, Stash and the link readers default to v2.

The sing-box document asks for a uTLS fingerprint, which is what makes the
handshake look like a browser's rather than Go's. Official sing-box
releases and the build bosun's own CI publishes both include `with_utls`;
a sing-box compiled without that tag refuses the whole document, so build
your own client with it if you build one.

### Strict ingress for mita and firewall auto-open

mita 3.37.0 and later bind a line-bound inbound's address natively
(`listenIPAddress`; bosun runs one mita process per inbound, and an address
change restarts that process because mita's reload keeps the old
listeners). Older mita builds listen on every address, so such an inbound
gets an nftables input rule instead (table `inet bosun_ingress`,
`ip daddr != <bind> tcp dport <port> drop`, one per port, UDP for BOTH's
second port): traffic for that port arriving on any other local address is
dropped, which is nobrand's "strict ingress" fallback. The doctor check
"Strict ingress" shows the state; with a native-binding mita it reports no
rules.

When ufw or firewalld is active, bosun allows the ports it listens on
(inbounds, forwards, the web panel) and removes the openings it made once
the inbound or forward is gone (`<data_dir>/firewall.json` remembers what
it opened; ports the operator opened by hand are never touched). Raw
nftables/iptables policies are only reported by the doctor. Set
`firewall_auto_open: false` in config.yaml to turn it off.

### mita native quotas

With the setting "mita native quotas" on (Settings page, or Captain's node
option), each user's allowance is also written into mita's own
`quotas: [{days, megabytes}]`, so the core keeps enforcing it while the
panel is unreachable. The window is the reset cycle: `days` mode as is, a
calendar-month reset becomes a rolling 31 days, no reset means the
subscription's lifetime. Right after a calendar reset mita may therefore
still block a heavy user for a few days.

### Subscription templates on the standalone panel

The "Sub templates" page is the same editor Captain has: a text template
per client format (`{{proxies}}`, `{{proxy_names}}` with `:tag=`, `:match=` and
`:region=` filters) and the visual designer (`pkg/subdesign`: proxy groups
whose members are all servers, regions, name patterns or other groups,
plus an ordered ACL4SSR rule list with presets). Inspect client-specific
restrictions, explicitly select supported formats, then save the draft and
those templates together; unselected templates remain unchanged.
Under Captain the page is read-only and Captain's templates
apply.

bosun v0.78 adds shared compiler support for Captain's administrator-managed
ACL4SSR preset library and optional regional, DNS, Claude, WebRTC and UDP-443
enhancements. Native rule adapters now cover all seven designer formats;
unrepresentable rules or group options are reported explicitly instead of
being dropped. DNS protection supports Mihomo, Stash, Surge and Egern with
[client-specific constraints](docs/DESIGNER_DNS_ADAPTERS.md).
Loon/QX use local public rule resources to preserve remote-list order; QX also
uses an embedded converter that rejects malformed or unsupported resources.
Surge DNS-protected profiles require verifiable IP-address proxy candidates.
The standalone editor retains its
existing preset controls. New regional selectors include an automatic latency
group and all matching nodes for manual selection. The shared renderer prioritizes
registered regions supplied by Captain; standalone entries use their names.
Generated empty regional groups are omitted,
except when a rule or final/DNS policy explicitly needs them; those and other
empty generated groups reject traffic. Hand-written templates retain their
existing behavior. These are subscription
configuration features, not a guarantee of system-wide leak protection.

The optional node dual-stack enhancement generates Mihomo's IPv6 and concurrent
dialer settings. It keeps explicit per-node address-family overrides and the
client-facing DNS AAAA policy independent. It applies to compatible TCP
protocols and supported QUIC adapters, not only VLESS; WireGuard and Mieru do
not gain a guaranteed peer/connection race. See the
[protocol matrix and prerequisites](docs/DESIGNER_DUAL_STACK.md).
The standalone Snell server keeps its existing IPv4 default when the listen
address is omitted. To use both families, explicitly configure `::` and verify
IPv4 and IPv6 reachability on the actual host; the subscription enhancement
does not automatically rebind server listeners.

Since bosun v0.79, Claude rules may be pinned into a design's
`enhancements.claude_rules` snapshot.
The compiler uses that saved version for both routing and protected DNS, keeping
`domain` suffix matches distinct from `full` exact hosts. Source downloads belong
to Captain's administrator library; rendering never fetches updates. Older designs
without a snapshot retain the ten original built-in rules. Disabling the Claude
option retains the snapshot but stops generating its routing and DNS entries.
Community snapshots carry their pinned source URL and upstream V2Ray MIT notice
through to the rendered subscription, including Captain's adaptation notice.
The shared compiler runs inside Captain for managed subscriptions; this rule
library feature does not require upgrading existing nodes.

## Managed reverse WireGuard (bosun 0.68 / Captain 1.20)

Captain's exit-node editor connects B actively to A over kernel WireGuard.
A authenticates and bills VLESS REALITY subscribers; B provides public egress
and explicitly granted private CIDR/protocol/port access with SNAT. Shared tc
classes enforce each user's limit across ordinary egress and all WG links on A.
No tunnel failure falls back to A's direct exit. Both nodes require Linux,
`wg`, `ip`, `nft`, `tc`, root network privileges and non-root protected cores.
The built-in updater/rollback cannot go below v0.68.0, because older binaries
ignore managed WG routing fields. Unknown backup versions are refused.
New setup reports list missing tools and distinguish a missing binary from a
service PATH that cannot find it. Captain administrators can explicitly request
installation of missing dependencies on native root Debian/Ubuntu, Alpine and
supported dnf systems. This fixed-package job expires after five minutes,
rechecks locally and triggers an immediate report. It does not configure the
host firewall, grant capabilities, change core users or install a kernel.
Containers require dependencies to be supplied in their image; binary upgrades
do not automatically run a package manager. A successful package operation does
not imply that the tunnel or the remaining runtime prerequisites are ready.
The feature requires fresh capabilities on both peers and Xray on A; it is not
an independently editable standalone WireGuard client. See the
[connection guide](https://github.com/zeptop-dev/captain/blob/master/docs/NODES.md#managed-reverse-wireguard-captain-120--bosun-068).

B's host firewall must permit forwarding from the specific `bwg<slot>` interface
to the intended public/LAN interface and allow replies. The listener auto-open
feature does not alter UFW/firewalld forwarding policy. A handshake alone does
not prove that subscriber traffic can pass a host default-drop forwarding chain;
the connection guide includes scoped UFW rules. Bosun's destination restrictions
remain in effect alongside the host firewall.

### Automatic forwarding and domain preference

Managed links add `auto_forwarding`, an explicit request to maintain B's host
forwarding allowances. The new Captain UI enables it for new connections;
existing connections and older API clients remain manual (`false`, preserved by
Captain migration 78). Editing an existing link can opt in. Turning it off,
disabling or deleting the link, startup/shutdown cleanup and uninstall retire
only unchanged, provably owned rules. Manual rules are retained rather than
adopted. Externally edited or conflicting rules remain for administrator review.

The initial automatic backend is active UFW with unambiguous main-table routes.
Rules cover the exact WG/public-or-LAN interface pair, A's tunnel address,
TCP/UDP and the return path. Separate LAN-interface rules include their granted
destination and port scopes; grants using the public interface remain restricted
by the nft ACL. The existing nft ACL continues to deny unauthorized destinations
and cross-tunnel traffic. The private `<data_dir>/wireguard-firewall.json` journal durably
records ownership intent before changing UFW, allowing recovery and cleanup
after a restart. Synchronization is retried while managed WG is active, without
changing the host's default forwarding policy or disabling its firewall.

Adding or deleting rules through the official UFW CLI normally synchronizes
UFW's user chains. Preserved manual rules are those persistently created through
UFW; temporary iptables edits inside UFW-managed chains are outside the supported
ownership model and may be replaced during that synchronization.

Firewalld, simultaneous firewall backends, custom policy routing and ambiguous
outgoing interfaces or private routes are unsupported and fail explicitly. This
includes a host that acts as B for one link and A for another: A's source-routing
rules require manual forwarding management. Global `firewall_auto_open: false`
also makes an explicitly automatic link fail; it does not silently become
manual. Failed application freezes the managed WG data path and attempts to
retire partial owned allowances. To use manual rules on such a host, disable
the per-connection option and configure forwarding yourself. No active UFW or
firewalld means no supported firewall was found, not that Docker or other
iptables/nftables rules permit the traffic.

`domain_preference` accepts `"ipv4"`, `"ipv6"` or `""`. New Captain connections
prefer IPv4; the empty default preserves the old IPv6-first order. A applies
the preference when a domain has answers in both families. IPv6 literals and
AAAA-only domains remain IPv6. There is no translation, automatic creation of
IPv6 egress, or retry in the other family after a connection fails; no failure
falls back to A's direct exit. Choose a preference appropriate to B's actual
connectivity.

The additive report advertises `domain_preference_supported` for A and
`forwarding_supported` for B, with a separate timestamped forwarding result.
Captain gates saving and delivery on fresh support. When required support is
missing, expired or lost after a downgrade, it withholds both endpoint
configurations and the managed subscriber inbound. A saved setting, synchronized
host rules and a recent handshake are separate observations, none of which
replaces a real subscriber connectivity test.

These additions set built-in update/rollback floors to bosun `v0.75.0` and
Captain `v1.28.0`: older binaries cannot safely ignore the new options or
ownership journal. Manual binary replacement remains outside that protection.

## Managed VLESS Reverse

Captain manages multi-transit VLESS Reverse connections with Xray; authentication and accounting stay on the transits, and the exit connects actively. The current tc per-user speed limits do not apply to this multiplexed path. See [the node guide](https://github.com/zeptop-dev/captain/blob/master/docs/NODES.md#node-connections-vless-reverse).

Since v0.61.0, REALITY target scans include TLS record size screening. Scans
run from the selected transit and are also available in
the standalone inbound editor. In addition to TLS 1.3, h2, X25519, certificate
and CDN checks, the scanner measures incoming TLS wire records, including
encrypted overhead and stapled OCSP. A record over the conservative 8192-byte
limit of the pinned Xray is rejected as a candidate. Older agents without
record measurements show **Not checked**. This is screening, not an end-to-end
REALITY test: accumulated records and differences in ClientHello or destination
edge still require validation with the actual core and client. New result
fields are additive; existing API clients remain compatible.

### Per-inbound private access (bosun 0.63 / Captain 1.14)

In the inbound editor, use **Private access** (under **Advanced** in the
standalone editor and reverse wizard). The default is
**Off**. **Internal networks** allows RFC 1918 and IPv6 ULA; **Custom addresses**
accepts 1–64 literal IP/CIDR rules, optionally restricted to TCP/UDP and a
single destination port or range. Blank protocol means both; port 0 means all
ports. CGNAT needs a custom rule. Loopback, link-local, core control APIs and
known cloud metadata endpoints remain protected even inside a broader grant.
Prefer a narrow address and port for a single internal service.

The permission applies to every authorized user of that inbound. Use the
existing user/group assignment to keep it internal. Full Captain administrators
alone can enable or edit an inbound granting this access. The standalone
administrator can configure it in the same editor. It grants destinations,
not a new exit: existing split routes, audit blocks and bound direct exits
still apply. OS WireGuard routes work as ordinary system routes. For managed
VLESS Reverse, edit the user inbound through the exit node's connection wizard;
the corresponding reverse client on B enforces its own policy, independently
of other transits. A continues tunnelling to B. Authentication and accounting
remain on A; the existing reverse-path per-user tc limitation is unchanged.

This requires bosun ≥ 0.63.0 advertising `private_access`, Linux nftables,
a non-root core account, enabled egress protection and sing-box or Xray.
Capabilities reflect the node's runtime prerequisites. Native Hysteria, mita
and snell-server, WireGuard inbounds, shared-key Snell and Xray SOCKS/HTTP
inbounds do not support this policy. Hysteria2 may use sing-box instead.
For dual-layer enforcement, the whole node must use direct/freedom outbounds: proxy chains,
remote proxies, WARP, balancers, GeoIP split rules, global private grants and
raw overrides of routing, DNS, policy, inbounds or outbounds are rejected.
This restriction avoids claiming enforcement when a remote proxy or override
controls the final socket. Node-wide upstream exceptions remain a separate
feature; private grant sockets cannot borrow their broader exceptions.

Changing the effective permission/mark set restarts supervised proxy cores to
close old sockets before installing the new grants; existing connections will
reconnect. Installation failure stops those cores and reports an apply error.
Ordinary limited users' private socket marks share their existing tc class.
A known older/unsupported node cannot save an enabled policy, and delivery
withholds such inbounds/clients after a capability downgrade. Do not downgrade
a node while relying on this feature.

The additive `private_access` object lives in the existing inbound settings:

```json
{"private_access":{"mode":"custom","rules":[{"cidr":"10.10.0.2/32","protocol":"tcp","port_start":8080}]}}
```

Use `{"mode":"internal"}` for the preset and `{"mode":"off"}` to disable.
Older API clients that omit or send null for this field preserve an existing
policy. Templates do not export private permissions; applying a preset retains
the destination inbound's current permission. No database migration is needed.

### Download and switch proxy cores

Use **Overview → Core management** in standalone mode, or the corresponding card in Captain's node details. Download and activation are separate; versions come from the node's reviewed catalog. Official sing-box and sing-box Extended can coexist. Extended Mieru and SSH proxy support, subscription caveats and rollback behavior are documented in [Core management](docs/CORE_MANAGEMENT.md).

### Public address observations (Captain 1.21 / bosun 0.69)

Captain-managed full and monitor-only nodes independently probe outbound public
IPv4 and IPv6 every 30 seconds for the first three minutes after startup, then
every five minutes. Repeated startup samples let minute-spaced reports carry
independent observations without waiting a full five minutes. Two HTTPS
responders must agree per family;
connections bypass environment HTTP proxies and force the requested family.
Probes run separately from configuration pulls and traffic reports. Unknown or
failed probes never mean that an address should be deleted. Captain receives the
sample timestamp and treats repeated cached reports as one observation.

Captain displays these observed addresses separately from manually configured
public entry addresses. Existing entries stay fixed unless an administrator opts
that family into automatic following; explicit NAT/line entries and WG endpoints
are not overwritten. OS-level routing/VPNs can affect the observed exit address,
which is not proof that a public listener is reachable there. See Captain's node
guide for confirmation, freshness and automatic-DNS requirements.

When the normal HTTPS sources fail, current bosun builds also try an anonymous
`/cdn-cgi/trace` request on the configured Captain HTTPS origin, preserving its
port (for example `https://example.com:2096`). This works when that origin is
proxied by Cloudflare; a direct Captain or another reverse proxy may return 404.
No extra setting, port scan, or external fallback URL is needed. The request uses
normal TLS verification, forces IPv4 or IPv6, ignores environment proxies, and
never sends Captain credentials or follows redirects.

A successful trace remains a **single-source observation**, displayed separately
with its source and time. bosun v0.92.0 reports whether it conflicts
with any successful normal source and attaches a random per-family `run_id` to
each uninterrupted sequence. Failure, conflict, changed source/address and driver
restart break continuity even if an intermediate sample is replaced before a
panel report. Single-source results never enter the original dual-source IPv4/IPv6
fields.

Captain v1.58.0 or later can explicitly allow that family to follow the fallback after
repeated confirmation across at least 120 seconds. The option defaults to off;
the normal automatic-follow switch must also be enabled. Older agents without
the new evidence remain observation-only, and older Captains ignore the extension.
Missing IPv6 connectivity remains unknown, and an OS VPN can still affect the
observed exit. Fallback observations belong to the current Captain connection
and are not restored across a driver restart.

### Three-carrier return-route diagnostics (Captain 1.21 / bosun 0.69)

Captain can request an administrator-only `return_route` network diagnostic for
a fixed Beijing/Shanghai/Guangzhou target set, separately for IPv4 and IPv6.
Linux `traceroute` with ICMP/raw-socket access is required; checks never install
software or change privileges. Full and monitor modes use the existing task
channel. Collection shares the one-diagnostic-at-a-time guard, with three
bounded child processes and four concurrent DNS ASN lookups, within 90 seconds.

Results contain hop/RTT/origin-ASN evidence, destination reachability and
conservative network labels. Public hops are queried through Team Cymru DNS;
private hops stay local. Missing data remains unknown. Possible CN2 GIA is a
hypothesis, not a service-tier guarantee. These are OS default routes, not
forward-path measurements or forced proxy/WireGuard traffic. Captain owns
optional scheduling and private history; no external monitoring integration
is restored. Public endpoint catalog source (snapshot 2026-10-17):
https://github.com/oneclickvirt/backtrace/blob/main/model/model.go

### Managed return-route tool (Captain 1.22 / bosun 0.70)

The return-route card checks tool availability through the node's existing job
channel. **Check again** refreshes status; **Install NextTrace** downloads pinned
NextTrace Tiny v1.7.4 for Linux amd64/arm64, verifies its embedded SHA256 digest,
and atomically installs it under `data_dir/tools/nexttrace/v1.7.4`. Only full
administrators may request installation. No shell installer or OS package
manager is invoked. The managed tool is preferred; Linux traceroute remains the
fallback. An incompatible system implementation (including BusyBox variants)
is reported explicitly by the tool check.

Checks distinguish executable compatibility and IPv4/IPv6 raw ICMP socket
availability. Installing an executable does not grant NET_RAW or change a
container's privileges. Container data volumes must be writable, persistent and
owned by the service user; the same managed installation works inside that
volume. Existing images are not silently rebuilt or modified on the host.
NextTrace is a separate GPL-3.0 upstream executable downloaded from
https://github.com/nxtrace/NTrace-core/releases/tag/v1.7.4; its source and license
are available at that tag. No upstream implementation is linked into bosun.
Built-in enrichment, reverse DNS and map uploads are disabled. The existing
Team Cymru/public-hop-only policy and conservative classification remain intact.

### Host management

Captain node details expose observed host state, individual changes and operation history. Native root Debian/Ubuntu systemd nodes support bounded management jobs with independent local recovery for access/network changes. Other environments are read-only; missing system packages are not installed automatically.

Captain-managed nodes report their current OS hostname on each regular report; Captain v1.26.0+ updates the hostname without changing the administrator-assigned node name.

### Private-access installation readiness

Root installation of bosun is supported. `cores.user` selects the separate,
non-root account used by proxy subprocesses. New full installations prepare
that account and check prerequisites before starting the service. Monitor-only
installations skip this preparation. Existing configurations are preserved.

For existing installations, run inside the node/container as the service
administrator:

```sh
bosun prepare-private-access -c /etc/bosun/config.yaml
```

The command creates only the configured non-root account if missing. It checks
Linux, nftables, egress protection, global exemptions, process capabilities and
read-only kernel nftables access. It does not edit configuration, install
packages, restart services or change firewall rules. Install missing `nftables`
with the distribution package manager. Review `cores.user`, `cores.egress_guard`
and `cores.egress_allow` rather than overwriting an existing policy.

Full Docker installations need `cap_add: [NET_ADMIN]` in addition to Docker's
standard capabilities. The installer adds this to newly generated Compose files;
existing files are not rewritten. Recreate the container after adjusting its
capabilities. `privileged: true` is unnecessary. Restricted service capability
sets must also permit SETUID/SETGID/SETPCAP in the agent and
NET_BIND_SERVICE/NET_ADMIN in proxy children.

Configuration changes require restarting bosun, which interrupts proxy
connections. Enabling isolation or removing global exceptions can block formerly
allowed traffic. Captain's node readiness card explains each failed condition;
its **Recheck** action only reads runtime state and tests `nft list tables`, with
a five-second command timeout. Basic prerequisite reports are not proof that an
inbound policy has been applied or a private destination is reachable. Protocol,
routing and runtime fail-closed enforcement remain in effect.

### Automatic private-access enforcement

Ordinary inbound settings expose the authorization scope (off/internal/custom),
with a read-only runtime mode. New edits use `private_access.enforcement: "auto"`.
With the node's egress guard enabled, execution uses both core rules and nft
socket grants. With it disabled, execution requires both independent core
address/DNS enforcement and the administrator's explicit
`private_access.allow_core_only: true` acknowledgement. Disabling the guard alone
never authorizes a weaker policy. The stored automatic intent is preserved; each
apply re-evaluates the actual runtime, and re-enabling the guard restores dual
protection. Legacy omitted/`"dual"` policies keep their existing behavior; the
explicit `"core_only"` API value remains supported.

Adapter features (`private_access_policy.scoped` and `independent_dns`) are
reported independently of runtime readiness. Readiness reports the guard-derived
mode and environmental prerequisites separately. The existing capability flags
retain their runtime meaning for older panels. Missing/stale capabilities cannot
authorize new automatic policies.

Core-only supports sing-box / sing-box Extended and preserves existing split
routing, including WARP, proxy chains and balancers on upgraded nodes.
Configure `cores.egress_guard: false` explicitly and restart bosun if this behavior
is wanted; the panel does not change the node configuration. Retain the non-root
proxy account and root-only control API guard. This removes nft **destination
isolation**, not all nft requirements or control API protection. Global
`cores.egress_allow` exceptions remain incompatible. Installer defaults are
unchanged.

Core-only rules resolve the destination before authorization, reject any DNS
answer containing an unauthorized private address for that inbound/transport/
port, and dial the same resolved address list. Loopback, link-local and metadata
remain denied. Mixed allowed/disallowed DNS answers are deliberately rejected as
a whole. Authorization only rejects disallowed destinations; accepted traffic
continues through the original routing rules and default outbound. It does not
force private traffic to a local direct exit. No nft private grants are
created. Socket marks are only needed for traffic shaping in this mode.

The pinned Xray version cannot guarantee that routing and final dialing use the
same DNS result, so Xray is not advertised as supporting this mode. Managed
VLESS/WireGuard reverse tunnels and policy-changing overrides remain unsupported. Existing dual-layer Xray support is unchanged.
Changing or revoking a policy stops the old proxy connections before applying the
new policy. A node downgrade or missing capability report prevents delivery of
core-only grants rather than silently ignoring the new field.


Core-only split routing uses the additive `private_access_policy.split_routing`
capability. Captain refuses the expanded combination for old/stale nodes, both
when saving and delivering state. Multiple WARP exits can coexist with per-inbound
permissions. Destinations are interpreted at the selected exit: granting a LAN
CIDR does not automatically route it directly to this server's LAN. Add an explicit
direct split rule if that is the intended path. The authorization check consumes
resolved addresses before routing, including mixed-answer rejection; remote
proxies receive checked IPs rather than a domain to resolve independently.

### Accounting delivery health

Since bosun v0.84.0, Captain report and resource-beat HTTP delivery run outside the serial apply
loop, with one outstanding request per stream. Further report requests coalesce;
traffic collection, journal writes and acknowledgements remain serial. A local
core switch can append a durable lifecycle checkpoint while a report is in
flight, and acknowledging that report preserves the newer checkpoint. Legacy
Xboard and standalone report behavior is unchanged. State pulls and core RPCs
still have their own timeouts; this does not make every agent operation asynchronous.

The local diagnostics page and `/metrics` expose collected pending bytes,
lifecycle-buffered bytes, the oldest known sample time and journal size.
These exclude counters not yet read from the cores. Old journals without sample
timestamps remain readable and report that time as unknown. The accounting
sequence, epoch, billing rules and acknowledgement contract are unchanged.

### Optional Captain offline recovery

Available since bosun v0.84.0. `panel.captain.offline_max_age` defaults to `0s` (disabled). Set an explicit
bounded duration, for example `1h`, to permit recovery after a bosun restart
while Captain is temporarily unreachable. The maximum is `24h`. This also
limits how long the running node may keep serving without authenticated state
validation. Existing installations retain their behavior until enabled.

A successful state response or solicited `304` refreshes the lease. A private,
atomic snapshot beside the token file (`<token_file>.recovery/state.json`)
contains the complete state, including credentials, certificates, user access
and service controls. Keep it private like the token: directory `0700`, file
`0600`. Its integrity is bound to the token and panel URL. It is not a backup
for a different panel or node. Snapshot write failure leaves the current
validated live state usable and attempts to invalidate the older snapshot,
so a restart cannot silently restore superseded permissions. Invalidation
failure is logged explicitly; disk or permission failures do not promise
restart recovery.

Only transient network errors and HTTP 408/429/500/502/503/504 permit cached
recovery. Authentication rejection (401/403) revokes the lease and atomically invalidates the
snapshot. Corrupt, stale, future-dated, foreign, symlinked or non-private files
are rejected. Cached Jobs are never executed, and an offline snapshot cannot
change the persisted node-mode generation. Missing local binaries or unusable
certificates are not downloaded or bypassed by this feature.

On lease expiry bosun checkpoints accounting and stops managed cores, forwards
and reverse WireGuard links, including when polling fails. The serial control
loop checks the lease every second and before service re-entry; an operation
already executing may delay that check until its bounded operation completes.
Fresh authenticated state allows normal reconciliation to resume. During the
explicit lease, user revocations and new panel-side policies cannot be learned:
choose the duration according to that operational tradeoff. Previously saved
pause/limit/security policies remain in force. Disabling recovery does not
change any current panel policy. The built-in updater refuses versions below
v0.85.0 to preserve path health, this lease and the local traffic
policy. Manual replacement bypasses that protection; do not remove recovery or
control journals to force service to resume. See [service-control recovery](docs/SERVICE_CONTROL.md#optional-offline-automatic-policy).

Core activation also verifies expected business TCP/UDP listeners on Linux
against socket inodes owned by the supervised process (per inbound for mita
and Snell), in addition to the existing process/API readiness checks. Mieru
BOTH checks TCP at the configured port and UDP at port + 1; UDP-only protocols
are not tested with TCP. Unused/no-user inbounds omitted from activation do
not produce required listeners. Non-Linux platforms and external adapters
without process evidence retain their prior API readiness check. Local socket
ownership is not an end-to-end subscriber-connectivity test or seamless
connection handoff.

Managed proxy cores can report private, process-bound evidence of actually activated configuration files. Digests exclude later runtime updates and never upload native configuration or credentials. See [activated configuration evidence](docs/RENDERED_CONFIG.md).

### sing-box security rebuilds and optional parser upgrade

The default `1.14.1-r3` package keeps upstream commit
`1ac1a339cb1223e9c70eae14c44411c75033c02d` and its configuration behavior while
updating Go to 1.26.10 and pinning security fixes for its dependencies. The old
`1.14.1-r2` source has reachable dependency and standard-library vulnerabilities;
its assets remain immutable and its manifest status is now `broken`. An exact
old version or custom binary remains an explicit selection, so operators using
one must update it themselves.

The optional `1.14.4-r1` package builds upstream commit
`c005f35300ce76427dc285481ec5695f5b179cd2` with the same toolchain and dependency
pins. Both packages retain the per-user statistics API and include corresponding
source, resolved module manifests, license and build instructions.

Routing saves and presets preserve the existing repeated-member contract for
older cores and other adapters. sing-box 1.14.4 rejects duplicate urltest/selector
members during its real configuration check, including native JSON overrides.
Correct those members explicitly before activating this version; bosun does not
silently deduplicate stored routes. Existing explicit versions in `config.yaml`
remain usable, but core management rejects packages marked `broken` for new
downloads or activation. Downloading a supported package does not activate it.
The `1.14.4-r1` package is marked `caution` and does not replace the default on an
unpinned bosun restart. Download it, correct incompatible group members, then
explicitly activate it through core management so the candidate configuration
is checked before the running instance is stopped. This release does not enable
MASQUE or Sudoku.

### Surge VLESS subscriptions

Surge iOS 6.0.0+ / Mac 6.12.0+ can use `?client=surge-vless`.
This keeps the ordinary Surge template and enables supported VLESS entries:
TCP with none/TLS/REALITY, WebSocket with none/TLS, and gRPC with TLS/REALITY.
Vision is emitted only on TCP with TLS or REALITY. XHTTP, HTTPUpgrade, mKCP,
VLESS Encryption and unsupported combinations are not emitted.

Ordinary `?client=surge` and automatic detection preserve legacy behavior unless
the User-Agent identifies a supported app version. Build-number-only or
ambiguous versions do not imply support. `?client=surge-legacy` always omits
VLESS. The portal's version-labelled VLESS choice opts in explicitly, including
when the first download comes from a browser. Surfboard behavior is unchanged.

REALITY uses the public key and first configured short ID; the private key is
never emitted. No fingerprint emulation is claimed. UDP uses Surge's native
XUDP behavior. Existing DNS protection and per-node IP-family guards still
apply. This is subscription generation, not a proxy-core upgrade.

Reference: https://manual.nssurge.com/policies/vless.html


### Go 1.26.11 security rebuilds (2026-11-11)

GO-2026-6859 affects the Go net/http implementation used by previous builds.
The maintained build toolchain and Docker builder now use Go 1.26.11.
New immutable candidates are sing-box 1.14.1-r4 (compatible default),
1.14.4-r2 (explicit opt-in), and Extended 1.14.1-extended-2.7.2-r5
(explicit opt-in). Previous r3/r1/r4 assets remain available, marked broken.
Pinned installed binaries are not silently replaced; a source update alone
does not patch already running services. Historical Xray/GeoCheck assets
are not regenerated by changing this toolchain; their separate immutable
rebuild and activation must be verified independently.

Bosun v0.94.0 includes opt-in Surge VLESS subscription rendering and Go 1.26.11 security maintenance. Existing compatible agents and legacy Surge links remain supported. Standard and Extended security package identities remain immutable; a downloaded package is not proof that a running core was activated.


### Mainland IPv4 source redundancy (v0.96.0)

Public IPv4 observations now include IPIP and 3322 HTTPS sources in addition to
ipify and icanhazip. At least two valid successful sources must agree; every
conflicting response vetoes automatic updates. Failed sources do not count, and
IPv6 behavior is unchanged. Strict TLS, source isolation, bounded parsing and
existing confirmation windows remain in force. See [source and rate-limit
boundaries](docs/PUBLIC_ADDRESS_SOURCES.md).

公网 IPv4 新增 IPIP、3322 两个 HTTPS 观测源。至少两个有效结果一致才确认，
任何有效冲突都否决自动更新；失败不算票，IPv6 保持原样。3322 启动限频期间
不复用旧结果；只剩两个新源可达时可能延后首次确认。


### Explicit subscription DNS routing (v0.97.0)

The shared subscription designer accepts `dns_mode: follow`, `dedicated` or
`custom`. Following uses the selected main group itself, including an intentional
manual DIRECT selection, while rejecting automatic groups that can reach DIRECT.
Existing drafts without the field retain their behavior. Claude, domestic/direct
and proxy-hostname bootstrap DNS keep their separate policies. Selection changes
do not flush client caches or force persistent DNS connections to reconnect; a
load-balancing group can use different nodes for different queries/connections.
See [DNS adapter boundaries](docs/DESIGNER_DNS_ADAPTERS.md).

共享订阅库支持 DNS 跟随主策略、独立手动 DNS 组或自定义策略；旧草稿保持原行为。
明确手动选择的 DIRECT 可以跟随，含 DIRECT 的自动组会拒绝。Claude、国内直连
和节点域名引导解析仍分开处理；不承诺清空缓存、强制重连或负载均衡下始终同一出口。
这是订阅生成能力，不改变节点协议、监听或已选代理内核。

### Independent listeners

Captain can provision independent SOCKS5 accounts and single-key Shadowsocks 2022
listeners outside subscriber plans. These listeners do not deduct subscriber quotas;
server traffic and service controls remain effective. See
[credential isolation and compatibility](docs/STANDALONE_INBOUNDS.md).

### Naive subscriptions

Naive inbounds can be published as sing-box JSON (requires a Naive/Cronet-enabled
client build) or `naive+https://` links for compatible importers such as v2rayN.
The first implementation selects HTTP/2 over trusted TLS. Other renderer formats
omit Naive; an ordinary HTTPS proxy entry is not a substitute. A URI importer must
preserve the SNI when the advertised endpoint differs from the certificate name.
The local panel preserves a user's login name separately from its UUID.

Naive retains its existing wire usernames. User counters aggregate that login's
traffic across Naive inbounds, while inbound totals remain separate; the adapter
does not claim per-user-per-inbound attribution from a shared username counter.
Use bosun v0.101.0 or later along with the panel to obtain the corrected stats registration.

bosun v0.102.0 / Captain v1.72.0: [Agent communication modes and installation feedback](docs/AGENT_CHANNELS.md) describe automatic WebSocket / HTTP / Pull selection, immediate execution receipts and staged readiness checks.

Bosun v0.102.1 refreshes monitoring, UI and build dependencies while retaining the
existing SSH key formats. Legacy DSA key migration and removal are deferred to
the coordinated 2.0 compatibility break. Proxy-core selection and Agent
configuration remain unchanged.
