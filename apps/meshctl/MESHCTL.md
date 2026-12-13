# Meshctl MVP

`meshctl` is the week-1 CLI for validating a two-node developer mesh.

This document describes the current developer tool, the typed Product
Controller client, and the placement-selector plan adapter. The
complete target command tree, Controller API, operations, and content-deletion semantics are specified in
[`MESHCTL_PRIMITIVES_DESIGN.md`](../MESHCTL_PRIMITIVES_DESIGN.md).

## Commands

```text
meshctl genkey
meshctl init -o mesh.yaml
meshctl doctor -c mesh.yaml
meshctl up -c mesh.yaml
```

Product Controller integration commands are:

```text
meshctl nodes list --endpoint https://controller.example \
  --mesh demo --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl nodes get node-7 --endpoint https://controller.example \
  --mesh demo --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl operations get op-42 --endpoint https://controller.example \
  --mesh demo --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl operations list --endpoint https://controller.example \
  --mesh demo --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl operations cancel op-42 --endpoint https://controller.example \
  --mesh demo --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl operations watch op-42 --from-cursor 0 \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl placements plan release:web-v42 \
  --selector 'region == "eu-west" && role in ["edge", "cache"] && capability("m3-cache")' \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl networks list --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl networks plan -f network.json \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl networks apply -f network.json \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl networks delete production --drain-timeout-ms 30000 \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl artifacts validate -f artifact.json \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl artifacts apply -f artifact.json \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl deployments plan -f deployment.json \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl deployments apply -f deployment.json \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl functions catalog --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl functions plan -f function.json \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl functions apply -f function.json \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl functions status edge-cache \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem

meshctl functions stop edge-cache \
  --endpoint https://controller.example --mesh demo \
  --ca-file ca.pem --cert-file operator.pem --key-file operator-key.pem
```

These commands require explicit HTTP/2 and verified mutual TLS. They do not
follow redirects, retry, fall back to HTTP/1, accept plaintext endpoints, or
send arbitrary paths. `--timeout-ms` defaults to 10000 and is capped at 30000;
`--page-size` defaults to 100 and is capped at 1000. Response bodies are capped
at 1 MiB and must be valid JSON.

The plan command accepts Selector V1 fields `region`, `role`, `node.id`,
`node.name`, `platform`, `arch`, and `tag.<identifier>`, plus
`capability("...")`. It validates and canonicalizes locally; the Controller
adapter does not trust that result and recompiles after mTLS/RBAC. Source is
capped at 4 KiB, tokens at 512, nesting at 16, list items at 128, and each
decoded string at 256 bytes.

The matching Iris routes now cover Network, Artifact, Deployment, Function,
operation cancellation, and resumable operation watch. Mutation request bodies are capped at 64 KiB, must be
versioned JSON objects, and are authorized from the verified mTLS identity
before an injected domain callback runs. Controller intent authoring then
revalidates canonical binary resource documents, signs MMP, and can submit the
frame to the durable outbox.

This is still a runtime composition component rather than a deployable Product
Controller process. An authoritative SQLite component now atomically stores desired
resources, operations/events, audit records, per-node sequences, and durable
intent jobs; it also enforces request-ID idempotency and job-lease fencing.
The strict compiler and mutation backend now commit Network APPLY plus
Artifact, Deployment, and Function lifecycle requests to that store. An
online-gated dispatcher, Controller runtime signing adapter, and separate
one-slot API/dispatcher workers isolate synchronous SQLite from Iris/CoroNet
callbacks. A shared composition root now wires them to one Iris app and drains
active callbacks, accepted intent submissions, and the bounded receipt and
observation slots on shutdown. Its integration test covers authenticated HELLO,
Function APPLY, exact-frame delivery, agent claim, strict durable receipt
binding, provider/terminal observation writeback to Product SQLite V3, and
restart recovery. A bounded authoritative inventory
adapter now copies Controller-owned node metadata, evaluates Selector V1 over
one immutable generation, and returns deterministic target digests without
trusting HELLO metadata. There is still no production
executable/config/service-manager: inventory persistence/update and automatic
session mirroring are not wired, and multi-node parent/child aggregation,
in-flight cancel acknowledgement, and the production key store remain absent.
Network DELETE returns `UNSUPPORTED` until its drain budget is versioned in the
southbound intent. A successful transport response must therefore not be
interpreted as proof of full network convergence.

The strict compiler component currently accepts this internal V1 apply shape:

```json
{
  "schema_version": 1,
  "resource_id": "edge-cache",
  "target_node_id": "<64 lowercase hex characters>",
  "generation": 7,
  "document_hex": "<canonical typed resource bytes as lowercase hex>"
}
```

It decodes and validates the canonical Network, Function, Artifact, or
Deployment document again. The Product backend uses this shape for durable
resource mutations; production deployment still requires a deployable
Controller process and the remaining receipt/planner/security integrations
described above.

While `up` is running, use these local commands:

```text
status
status json
health
health json
dht
dht json
peers
peers json
routes
routes json
policy
policy json
admission
admission json
dump
dump json
diag
diag json
ping [virtual-ip]
help
quit
```

`status json`, `health json`, `dht json`, `peers json`, `routes json`, `policy json`, `admission json`, and `dump json` are stable machine-friendly exports.

Current automation schema notes:

- top-level `snapshot_version` is now emitted by `status json` and `dump json`
- `control_plane` is a stable grouped view for automation consumers
- `control_plane` currently groups `summary`, `dht`, `health`, and `diagnostics`
- legacy top-level fields remain for compatibility

- `status` focuses on node counters, direct/relay totals, and live `path_mode`
- `health` emits a compact automation-friendly state with `healthy` / `degraded` / `unhealthy`
- `dht` shows cached mesh control-plane DHT entries known to this node
- `peers` shows direct neighbors with `real_endpoint`, `node_id`, state, and byte counters
- `routes` shows learned relay paths with `next_hop`, `next_hop_real_endpoint`, and `hop_count`
- `policy` shows configured route-policy rules, separate from learned relay routes
- `admission` shows the configured direct-peer admission allowlist
- `dump` combines node config, counters, diagnostics, direct peers, and relay routes in one payload
- `diag` is an alias for `dump`

Generate a stable identity keypair:

```text
meshctl genkey
identity_secret_hex: 6f...<64 hex chars>...
node_id: 1b...<64 hex chars>...
# keep identity_secret_hex private
```

Generate a starter config file:

```text
meshctl init -o mesh.local.yaml --node-name local-dev --virtual-ip 10.42.0.2 --listen-port 9994 --bootstrap 161.97.65.129:9993 --stun stun:161.97.65.129:3479
Wrote starter config: mesh.local.yaml
node_id: 1b...<64 hex chars>...
```

`meshctl init` writes a new YAML file, generates a fresh `identity_secret_hex`, and refuses to overwrite an existing path.

## Config

```yaml
node_name: local-dev
network_id: dev-mesh
virtual_ip: 10.42.0.2
virtual_prefix: 16
identity_secret_hex: 0202020202020202020202020202020202020202020202020202020202020202
listen_port: 9994
bootstrap_peers:
  - 161.97.65.129:9993
ice_enabled: true
stream_enabled: false
stun_servers:
  - stun:161.97.65.129:3479
route_rules:
  - 10.42.0.3/32=10.42.0.1,pin
local_egress_cidrs:
  - 192.168.50.0/24
local_egress_allow_cidrs:
  - 10.42.0.0/16
magic_dns_domain: dev-mesh.mesh
magic_dns_names:
  - local-dev=10.42.0.2
  - eu-node=10.42.0.1
packet_policy:
  - allow,out,src=10.42.0.2/32,dst=10.42.0.1/32,proto=tcp,dport=443
  - allow,in,src=10.42.0.1/32,dst=10.42.0.2/32,proto=tcp,sport=443
peer_allow_cidrs:
  - 10.42.0.1/32
peer_allow_node_ids:
  - 1b...<64 hex chars>...
```

Current example STUN endpoint:

- `stun:161.97.65.129:3479`

Stable identity notes:

- `identity_secret_hex` is optional only for isolated/ephemeral use and must be exactly 64 hex characters
- `meshctl genkey` prints a valid `identity_secret_hex` plus the derived `node_id`
- `meshctl init` writes a starter config file with a freshly generated `identity_secret_hex`
- if unset, the node uses an ephemeral identity and its mesh node id changes on restart
- `meshctl status` / `dump` report whether identity is configured, but do not print the secret

Stream admission notes:

- `stream_enabled` defaults to `false`
- enabling it advertises Stream V1 only after secure wire v2 completes standard
  Noise XX, identity-policy validation and bilateral READY confirmation
- both peers must enable it and complete identity-bound HELLO before
  `mesh_peer_stream_ready()` succeeds
- this gate does not yet create a daemon media/data stream; the internal secure
  bind also requires a one-time MMP ticket and RFC 9266 TLS channel binding,
  which are not yet wired into CoroNet/meshd

Current route-policy format:

- `DEST_CIDR=NEXT_HOP_VIRTUAL_IP,pin`
- example: `10.42.0.3/32=10.42.0.1,pin`

Current semantics:

- longest-prefix match wins
- `pin` is authoritative
- when a `pin` matches, mesh uses that configured next hop even if a direct peer exists
- when the configured next hop is not connected, send fails instead of falling back silently
- non-mesh destinations are sent only when a pinned rule matches

Current local-egress format:

- `local_egress_cidrs:` list of non-mesh CIDRs this node will deliver to its local TUN/egress callback
- `local_egress_allow_cidrs:` optional source virtual CIDRs allowed to use local egress
- example subnet router: `192.168.50.0/24`
- example exit node: `0.0.0.0/0`
- when `local_egress_allow_cidrs` is unset, any source inside the mesh virtual prefix may use a matching local egress
- absent or non-matching local egress drops received non-mesh packets fail-closed
- non-mesh packets with a source outside the mesh virtual prefix are not delivered to local egress
- OS forwarding, route installation, and NAT remain deployment/daemon responsibilities

Current MagicDNS format and `meshctl dns` tooling:

- `magic_dns_domain:` optional suffix for short mesh names
- `magic_dns_listen:` optional `ip:port` for the `meshd` embedded RFC 1035 UDP responder
- `magic_dns_file:` optional path to a shared zone YAML (`domain:` + `records:`)
- `magic_dns_names:` optional inline `name=virtual_ip` records (overrides matching entries from `magic_dns_file`)
- example: `local-dev=10.42.0.2`
- names are normalized to lowercase
- records must point at IPv4 addresses inside the configured mesh virtual prefix
- `meshctl dns init|list|add|remove|resolve|export-resolv|status|reload` manages shared DNS zone files, queries live MagicDNS servers over UDP (`--server`), exports `resolv.conf`, and inspects or hot-reloads running `meshd` nodes via `/v1/dns` and `/v1/dns/reload`
- managed sync (see MESHD.md "Current MagicDNS Boundary"): `magic_dns_role: primary|secondary`, `magic_dns_primaries`, `magic_dns_sync_interval_ms`, `magic_dns_api_listen`
- `meshctl dns set|delete --api <primary:port> --token <t> <name> [ip]` writes through the primary's managed API; secondaries converge by serial. `meshctl dns zone --api ...` prints the authoritative zone, `meshctl dns status|reload --api <node:port>` inspects a node or forces a secondary sync

Current packet-policy format:

- `packet_policy:` list of static packet rules
- rule form: `allow|deny,<direction>,src=<cidr>,dst=<cidr>,proto=<any|icmp|tcp|udp|number>,sport=<port|start-end|any>,dport=<port|start-end|any>`
- directions: `in`, `out`, `forward`, `local-egress`, or `any`; multiple directions may be joined with `|`
- absent `src` / `dst` means `0.0.0.0/0`
- absent `proto`, `sport`, or `dport` means any
- when no rules exist for a direction, behavior stays compatible and packets are allowed by packet policy
- once at least one rule exists for a direction, packets in that direction must match an allow rule or they are dropped
- first matching rule decides

Current admission-control format:

- `peer_allow_cidrs:` list of allowed direct-peer virtual IP or CIDR entries
- example: `10.42.0.1/32`
- `peer_allow_node_ids:` optional list of allowed stable peer transport IDs;
  secure wire v2 also uses this immutable list as the Noise static-key trust
  store, so an absent peer ID is rejected before application traffic
- example: `1b...<64 hex chars>...`
- `peer_protocol_major:` optional direct-peer admission policy by mesh protocol major
- example: `1`

Current admission-control semantics:

- an empty `peer_allow_cidrs` list does not restrict virtual IPs
- an empty `peer_allow_node_ids` list trusts no remote transport identity; the
  node can start for isolated use but cannot form a multi-node Mesh
- if configured, only matching peers are accepted as direct neighbors during `MESH_HELLO`
- `peer_allow_cidrs` filters by claimed virtual IP
- `peer_allow_node_ids` is required for multi-node operation and is the explicit secure-wire trust boundary, not only a
  post-connect filter; changing it requires rebuilding/restarting the current
  node because live trust-snapshot replacement is not yet exposed
- `peer_protocol_major` requires peers to advertise the configured HELLO protocol major
- direct connect / direct upgrade attempts to non-matching peers are suppressed
- this is admission control; use `packet_policy` for static packet filtering

## First Start

For a first two-node bring-up, treat `mesh.eu.yaml` as the bootstrap node and
`mesh.local.yaml` as the joining node.

1. Generate a local starter config:

```text
meshctl init -o mesh.local.yaml --node-name local-dev --virtual-ip 10.42.0.2 --listen-port 9994 --bootstrap 161.97.65.129:9993 --stun stun:161.97.65.129:3479
```

2. Start the bootstrap node first:

```text
meshctl up -c mesh.eu.yaml
```

3. Validate the local config:

```text
meshctl doctor -c mesh.local.yaml
```

`meshctl doctor` only checks parse and config validation. It does not prove that
the configured bootstrap node is reachable, so the bring-up order still needs
the bootstrap node to be running first.

4. Start the local node:

```text
meshctl up -c mesh.local.yaml
```

5. Watch the periodic status output until both nodes report a connected peer.
6. Use `peers` to confirm the virtual IP on both sides, then run `ping <virtual-ip>`.
7. A successful reply prints `rtt=<n>ms`.

For Linux/tmux regression bring-up outside the unit-test binaries, use:

```text
mesh/tests/run_public_stun_suite.sh --bin-dir build/linux-gcc-debug/bin --scenario three-node
bash scripts/run_public_stun_tmux.sh --scenario matrix
bash scripts/run_public_stun_tmux.sh --action status --scenario matrix
```

`run_public_stun_suite.sh` is the direct runner.
`scripts/run_public_stun_tmux.sh` wraps the same suite in `tmux`, which is the safer path for longer
`three-node` or `matrix` runs on remote Linux hosts.

That path exercises the operator flow end to end with `meshctl init`, `meshctl doctor`, and `meshctl up`.

## Diagnostics

Human-readable snapshot:

```text
dump
```

JSON snapshot:

```text
dump json
```

Single-section JSON exports:

```text
status json
health json
dht json
peers json
routes json
policy json
admission json
```

Current DHT fields exposed by `status json`, `dht json`, and `dump json`:

- `entry_count`
- `known_entries[].label`
- `known_entries[].key`
- `known_entries[].present`
- `known_entries[].value`

Current health fields exposed by `status json`, `health json`, and `dump json`:

- `state`
- `reason`
- `summary`
- `path_mode`
- `signals.bootstrap_configured`
- `signals.bootstrap_reconnect_pending`
- `signals.has_direct_peer`
- `signals.has_relay_path`
- `signals.has_any_path`
- `signals.ice_enabled`
- `signals.ice_progressing`
- `signals.ice_failed`

Current diagnostics fields exposed by `status json` and `dump json`:

- `path_mode`
- `bootstrap_connect_attempts`
- `bootstrap_retry_rounds`
- `bootstrap_reconnect_scheduled`
- `bootstrap_reconnect_pending`
- `reconnect_poll_count`
- `direct_connect_attempts`
- `direct_connect_started`
- `peer_connect_events`
- `peer_disconnect_events`
- `control_plane_refreshes`
- `last_reconnect_reason`
- `last_direct_attempt_endpoint`
- `last_active_relay_next_hop`

Current route-policy fields exposed by `policy json` and `dump json`:

- `dest_cidr`
- `next_hop_virtual_ip`
- `flags`

Current admission fields exposed by `admission json`, `status json`, and `dump json`:

- `peer_admission`
- `peer_admission.cidrs[]`
- `peer_admission.node_ids[]`
- `peer_admission.protocol_major`
- `peer_identity_admission`
- `peer_protocol_major_policy`
- `cidr`
- `node_id`

Current `control_plane.summary` fields exposed by `status json` and `dump json`:

- `direct_peers`
- `relay_routes`
- `route_policy`
- `peer_admission`
- `peer_identity_admission`
- `peer_protocol_major_policy`
- `peer_count`
- `tx_packets`
- `rx_packets`
- `tx_bytes`
- `rx_bytes`
- `dht_entries`

Current `direct_peers` fields exposed by `peers json` and `dump json`:

- `virtual_ip`
- `real_endpoint`
- `node_id`
- `protocol_major`
- `protocol_minor`

Current node identity/version fields exposed by `status json` and `dump json`:

- `node_id`
- `protocol_major`
- `protocol_minor`
