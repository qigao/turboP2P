# TurboP2P architecture boundary audit (B1)

Issue #86 / parent #2 / integration PR #85. Source baseline: `fa808667ac7e13367c9c73f317cbf92e8c794ba3`.
CI #186 ([run 46335601028](https://github.com/qigao/turboP2P/actions/runs/46335601028)) succeeded at this baseline. This is a source/build-graph audit, not a new runtime qualification. The active production graph and central ingress/egress contracts are classified below; inactive examples, historical migration CMake and all individual transitive call paths have not been exhaustively qualified.

## 1. Normative boundary (revised after CI #197)

The original B1 source inventory below is historical evidence, not the current
target graph. The owner-approved refinement is that Mesh is the foundation;
routing and transport run **over** Mesh, rather than being implicit Mesh
functions. Protocol design drafts now govern the next implementation slices:

- [Mesh Fabric](mesh-fabric-v1.md): authenticated logical Networks, membership,
  direct adjacency, opaque protocol frames and one native owner.
- [Mesh Routing](mesh-routing-v1.md): optional node routing and multi-hop
  forwarding over Fabric, independent of virtual IP routes and stream state.
- [Mesh Transport](mesh-transport-v1.md): datagram, message, and stream
  semantics over direct or routed delivery.
- [Mesh Service](mesh-service-v1.md): service addressing, admission, grants,
  and application payload contracts.
- [Mesh Management](mesh-management-v1.md): MMP administrative policy,
  telemetry and optional service ticket exchange, outside the mandatory data path.

```text
Applications     VPN | File/Object | Compute | Media | RPC
Service          service ID / protocol / resource / capability
Transport        datagram | message | stream
Delivery         direct Fabric link OR Mesh Routing
Fabric           Network UID / membership / direct link / protocol demux
P2P overlay      authenticated transport peer / discovery / connection
CNet / NativeIO  physical I/O owner / queues / native terminals
Physical underlay IP / LAN / Internet

Management       authorized desired state -> owner snapshots
                 status/audit <- owners; not an application payload wrapper
```

A Fabric is usable without a Routing module, Transport module, Management,
IP network, or application. Direct links deliver only to admitted adjacent
members. Routing owns next-hop selection, multi-hop policy and forwarding;
Transport owns reliability, ordering, flow control and channel lifetime.
VPN owns virtual addresses, subnet/exit routes and IP policy. One explicit
direct delivery profile and one routed delivery profile can share Transport
without introducing a silent fallback or a second network owner.

P2P is an overlay relative to physical IP transport and a logical underlay
relative to Mesh. A Fabric can host multiple isolated Networks. Distinguish
physical endpoints, P2P peer keys, Fabric member IDs, MMP managed node IDs,
service principals, virtual IP addresses and content CIDs. The current
Fabric member ID equals its authenticated transport key; MMP managed node
ID is not necessarily that key. Use verified identity mappings, never cast
or infer equality. A P2P relay, a Mesh forwarding node and a VPN gateway
are distinct roles. Hop authentication is not end-to-end origin proof.

The existing B2/B3 implementations remain accepted migration evidence.
Do not extend their IP-shaped or MMP-specific seams as the final protocols.
The design drafts do not assert a frozen interoperable wire standard or
implemented multi-hop/datagram/message features. Each production change must
migrate callers directly and qualify the actual path. No compatibility facade,
duplicate transports, install/consumer probes or automatic retry.

## 2. Actual production graph

Evidence: [root CMake](../CMakeLists.txt), [P2P](../p2p/CMakeLists.txt), [Mesh](../mesh/CMakeLists.txt), [Tunnel](../tunnel/CMakeLists.txt), [dependency lock](../cmake/SaltsDependencies.cmake), [package config](../cmake/TurboP2PConfig.cmake.in).

| Active target | Current direct dependencies | Decision |
| --- | --- | --- |
| p2p / TurboP2P::P2P | Salts::Core/CNet/Crypto, CMeta, OpenSSL::Crypto, Monocypher, NoiseProtocol, roaring, uthash; OS libs | Generic transport overlay only; extract file protocol and storage semantics |
| mesh / TurboP2P::Mesh | public P2P; private Salts::Core/CNet/Crypto, CMeta/CSTL, OpenSSL, Monocypher, CHttp::Client/App, TurboWasm::Runtime | Split by ownership; no mandatory CHttp or Wasm in generic fabric |
| tunnel_objs / tunnel / TurboP2P::Tunnel | Salts::Core/CNet; platform libs | Independent local TUN/proxy/NAT stack; reusable OS adapter, not a qualified Mesh VPN |
| mesh-execution-worker (Linux) | Salts::Core, OpenSSL, Monocypher, TurboWasm::Runtime | Keep process sandbox separate; no Mesh/P2P handles/keys in guest process |
| vendor monocypher/croar/uthash and Noise-C | native helper/crypto dependencies | Implementation libraries, not new networking layers |

Root always configures P2P/Tunnel and by default Mesh. Root resolves SaltsBase 0.1.11, CMeta 0.1.12, SaltsCNet 0.1.22, SaltsUtils 0.1.11; Mesh resolves CHttp 0.1.8 and TurboWasm (locked 0.4.0 archive). Mesh option OFF is not an independently qualified generic Fabric build. FlowMQ IPC and TurboRaft M3 options explicitly fail configuration; do not enable them without a service-specific requirement. Package exports are not evidence of application separation. No new install/consumer CI.

### Active source ownership inventory

The lists below classify all 36 explicit P2P, 91 explicit Mesh and 13 explicit Tunnel .c sources in the primary production target lists. Linux adds the two execution process/sandbox sources and the standalone worker; platform TUN files compile under their existing platform conditions. These are proposed ownership groups, not yet distinct targets; do not blindly move files without resolving include and link cycles.

P2P generic candidate (27): `src/api/p2p_api.c`, `src/api/p2p_dht_api.c`, `src/api/p2p_lifecycle_api.c`, `src/api/p2p_loop_api.c`, `src/api/p2p_peer_api.c`, `src/api/p2p_security_api.c`, `src/cache/p2p_cache.c`, `src/core/cnet_sg_ace.c`, `src/core/cnet_transport.c`, `src/core/connection.c`, `src/core/node_cnet.c`, `src/core/node_network.c`, `src/core/node_state.c`, `src/core/peer.c`, `src/core/peer_cnet.c`, `src/core/peer_table.c`, `src/core/vivaldi.c`, `src/crypto/p2p_crypto.c`, `src/dht/kademlia.c`, `src/dht/kademlia_rpc.c`, `src/protocol/handlers.c`, `src/protocol/message.c`, `src/security/p2p_cnet_admission.c`, `src/security/p2p_cookie.c`, `src/security/p2p_key_worker.c`, `src/security/p2p_noise_backend.c`, `src/security/p2p_private_key_executor.c`.

P2P file extraction (9): `src/api/p2p_file_api.c`, `src/core/file.c`, `src/protocol/handlers_transfer.c`, `src/transfer/bitmap.c`, `src/transfer/dirscan.c`, `src/transfer/receiver.c`, `src/transfer/sender.c`, `src/transfer/sha256.c`, `src/transfer/transfer.c`. Also remove the file-specific branches from shared codec/dispatch and public API. Keep generic DHT/cache, topics and transport metrics only where their semantics are genuinely schema-neutral. Pubsub/directory coverage remains incomplete; no claim of a ready application bus.

Mesh primary list:

| Ownership | Count | Files under mesh/src |
| --- | ---: | --- |
| Mesh/VPN mixed fabric and IP policy core | 4 | `mesh.c`, `mesh_multi_network.c`, `mesh_flow_ruleset.c`, `mesh_flow_runtime.c` |
| MMP session/control/discovery (router/adapter need demux separation) | 22 | `mesh_mgmt_codec.c`, `mesh_mgmt_envelope.c`, `mesh_mgmt_identity.c`, `mesh_mgmt_session.c`, `mesh_mgmt_replay.c`, `mesh_mgmt_dispatch.c`, `mesh_mgmt_transport.c`, `mesh_mgmt_connection.c`, `mesh_mgmt_peer.c`, `mesh_mgmt_peer_signer.c`, `mesh_mgmt_cnet_peer.c`, `mesh_mgmt_agent_runtime.c`, `mesh_mgmt_agent_router.c`, `mesh_mgmt_endpoint_pool.c`, `mesh_mgmt_endpoint_record.c`, `mesh_mgmt_endpoint_publisher.c`, `mesh_mgmt_service_record.c`, `mesh_mgmt_service_publisher.c`, `mesh_mgmt_p2p_adapter.c`, `mesh_mgmt_p2p_peer.c`, `mesh_mgmt_p2p_security.c`, `mesh_mgmt_agent_runtime_mesh.c` |
| Compute protocol/runtime (extract; disabled responder is an explicit rejection seam) | 22 | `mesh_mgmt_execution_wire.c`, `mesh_mgmt_execution.c`, `mesh_mgmt_execution_runner.c`, `mesh_mgmt_execution_store.c`, `mesh_mgmt_execution_ack.c`, `mesh_mgmt_execution_artifact.c`, `mesh_mgmt_execution_artifact_checkpoint.c`, `mesh_mgmt_execution_inbox.c`, `mesh_mgmt_execution_ack_delivery.c`, `mesh_mgmt_execution_orchestrator.c`, `mesh_mgmt_execution_service.c`, `mesh_mgmt_execution_worker.c`, `mesh_mgmt_execution_egress.c`, `mesh_mgmt_execution_sender.c`, `mesh_mgmt_execution_node.c`, `mesh_mgmt_execution_result.c`, `mesh_mgmt_execution_consumer.c`, `mesh_mgmt_execution_response_consumer.c`, `mesh_mgmt_execution_rpc_registry.c`, `mesh_mgmt_execution_rpc_control.c`, `mesh_mgmt_execution_object_broker.c`, `mesh_mgmt_execution_disabled_responder.c` |
| Shared cryptographic primitive: move ownership below dependent modules | 1 | `mesh_mgmt_crypto.c` |
| Channel/bind/transport candidate for common Mesh service channels | 7 | `mesh_stream_bind.c`, `mesh_stream_cnet_adapter.c`, `mesh_stream_codec.c`, `mesh_stream_session.c`, `mesh_stream_transport.c`, `mesh_stream_channel.c`, `mesh_stream_registry.c` |
| Management and persistence (generic durable primitive reusable) | 24 | `mesh_control_primitives.c`, `mesh_control_agent_sync.c`, `mesh_control_agent.c`, `mesh_control_agent_service.c`, `mesh_control_agent_runtime.c`, `mesh_network_reconciler.c`, `mesh_control_channel.c`, `mesh_control_document.c`, `mesh_control_state.c`, `mesh_control_policy.c`, `mesh_control_reconciler.c`, `mesh_control_owner.c`, `mesh_control_checkpoint.c`, `mesh_control_checkpoint_store.c`, `mesh_control_wal.c`, `mesh_control_wal_worker.c`, `mesh_control_durable_outbox.c`, `mesh_control_durable_outbox_worker.c`, `mesh_control_controller_session.c`, `mesh_control_agent_http_client.c`, `mesh_control_controller_chttp.c`, `mesh_control_status.c`, `mesh_control_mmp.c`, `mesh_control_outbox.c` |
| Data transfer primitives: generic if schema-neutral, otherwise service-owned | 3 | `mesh_stream_data.c`, `mesh_stream_multisource.c`, `mesh_stream_source_selector.c` |
| Object storage/file service | 3 | `m3_object_manifest.c`, `m3_chunk_store.c`, `m3_object_snapshot.c` |
| Media/release services (release ownership to be confirmed) | 5 | `mesh_media_index.c`, `mesh_media_playlist.c`, `mesh_release.c`, `mesh_stream_media_pull.c`, `mesh_stream_media_pull_multisource.c` |

Linux process sources: `mesh_mgmt_execution_process.c`, `mesh_mgmt_execution_linux_sandbox.c`; worker composition remains part of Compute. Generic durable outbox is persistence infrastructure, not itself a management authorization fact.

Tunnel sources: `src/core/tunnel.c`, `src/core/tunnel_config.c`, `src/dns/tunnel_fake_dns.c`, `src/nat/tunnel_nat.c`, `src/session/tunnel_session.c`, `src/proxy/tunnel_proxy.c`, `src/proxy/tunnel_http.c`, `src/proxy/tunnel_socks5.c`, `src/stack/tunnel_checksum.c`, `src/stack/tunnel_ip_stack.c`, `src/tun/tunnel_tun_linux.c`, `src/tun/tunnel_tun_macos.c`, `src/tun/tunnel_tun_windows.c`. TUN lifecycle, DNS, IP stack, NAT and HTTP/SOCKS proxy are edge/service concerns; retain a standalone local proxy if explicitly required. Do not attach its current proxy forwarding to a Mesh app without network admission.

## 3. Payload demultiplexing audit

| Existing protocol | Current boundary / payload | Target owner |
| --- | --- | --- |
| P2P PING/PONG, DHT_FIND_NODE/PUT/GET/RESPONSE | P2P codec and handlers; endpoint discovery/opaque records | P2P |
| P2P FILE_GET/PUT, CHUNK_REQUEST/DATA, FILE_ACK | `p2p/src/protocol/message.c` and `handlers_transfer.c`; app-specific data recognized inside P2P | File service; delete lower-layer cases and migrate real callers |
| P2P CUSTOM | generic authenticated peer payload delivered via `p2p_set_message_handler`; send terminal via `p2p_send_message_terminal_v3` | Explicit protocol admission/demux; no application-specific parsing in P2P |
| MESH_HELLO / MESH_ROUTES / raw IPv4 | `mesh_on_p2p_message` in `mesh.c`; announced peer, virtual-IP mapping and VPN route learning | Separate generic fabric admission from VPN profile; retire implicit raw-IP demux when migrated |
| TMN2 | `mesh_multi_network.c`, 136-byte header; OPEN/DATA/CLOSE, network UID, membership and generation; IPv4 only, direct hop limit 1 | Generalize logical Network/channel admission without treating every payload as IP |
| MMP/1.1 | signed bounded frame (16 KiB), mesh/node/principal, replay/epoch/target, payload hash; P2P CUSTOM | Network control and authorized management; only bounded administrative metadata/receipts |
| Stream frame | OPEN/ACCEPT/DATA/WINDOW_UPDATE/CANCEL/CLOSE; stream ID/epoch, sequence/offset, TLV metadata; max encoded frame 262144 | Generic service data channel candidate; service-specific schemas stay above it |
| Artifact range | MMP 0x35/0x36, 4096-byte range, exact signed RESULT/request hash and recipient; total max 60 KiB | File/object channel; existing wire is a temporary migration seam |
| CHttp H2 management | Controller/Agent HTTP adapters, TLS and signed domain contract | Management northbound; not data-plane forwarding |

Actual ingress sequence in [mesh.c](../mesh/src/mesh.c): `mesh_on_p2p_message` offers CUSTOM to the attached MMP router first; if recognized it returns (also on rejection). Next TMN2 is checked and consumed only with announced, capability-matched peer and active Fabric; malformed TMN2 cannot fall through to IPv4. Then MESH_HELLO, retired MESH_CTRL/MESH_ICE rejection, MESH_ROUTES and finally raw IPv4 for announced peers. This shows protocol discrimination but not an independent general service channel. Unknown protocol must never become VPN IP by guessing after migration.

Dedicated MMP runtime installs its own P2P message callback; shared runtime borrows Mesh's P2P node using `mesh_mgmt_mesh_bridge.h` and `mesh_mgmt_agent_runtime_mesh.c`. Attach before start; borrowed router lifetime covers attachment. On shared stop detach management sessions without disconnecting data peers. The bridge is a real reverse dependency (`mesh.c` calls MMP router), so moving MMP source files alone will not yield a linkable independent Mesh. Replace the mixed ingress with explicit admitted protocol registration/dispatch, one owner, typed callback lifetime, no second polling loop.

The present [multi-network API](../mesh/include/turbo_mesh_multi_network.h) uses `mesh_fabric_create_v2`, attach/snapshot/detach and `mesh_network_send_packet_v2`. It is USERSPACE-only, IPv4, one authenticated underlay hop to direct member or configured SUBNET_ROUTER/EXIT, not a general multi-hop service routing API. Signed member tickets and snapshot generation are reusable admission facts, not app grants.

### MMP discriminants (all declared kinds)

Evidence: [codec](../mesh/src/mesh_mgmt_codec.h), [session gate](../mesh/src/mesh_mgmt_session.c), [dispatcher](../mesh/src/mesh_mgmt_dispatch.c). Declared or feature-negotiated does not establish a qualified production behavior.

| Kinds | Feature / policy | Target |
| --- | --- | --- |
| 01 HELLO, 02 HELLO_ACK | session establishment, not regular post-HELLO gate | control handshake |
| 03 FORWARD | TARGETED_RPC; current dispatcher rejects nonzero forward_budget | control routing; no claim of general forwarding |
| 10–14 PROBE/ACK/INDIRECT_PROBE/ACK/MEMBERSHIP_DELTA | MEMBERSHIP | network control |
| 20–22 DIGEST/DELTA_REQUEST/DELTA_BATCH | ANTI_ENTROPY | network control |
| 30–33 COMMAND_REQUEST/ACCEPTED/RESULT/STATUS | TARGETED_RPC plus command-specific validation and grant | administrative command metadata or typed service-specific Compute control |
| 34 COMMAND_RESULT_ACK | TARGETED_RPC + NODE_EXECUTION + EXECUTION_ACK | durable business receipt |
| 35–36 ARTIFACT_REQUEST/RESPONSE | TARGETED_RPC + NODE_EXECUTION + EXECUTION_ARTIFACT; targeted, no forwarding | remove when authorized data-channel replacement is qualified |
| 40 AUDIT_ANCHOR | AUDIT_ANCHOR | administrative audit |
| 50–51 STREAM_TICKET_REQUEST/ISSUED | STREAM_TICKET | channel authorization control |
| 60 CONTROL_FRAME | declared codec kind; no case in generic session authorize_kind switch | do not assume general MMP support; review specialized control ingress separately |
| 7f ERROR | established session, no additional feature bit | bounded protocol error |

## 4. Distinct identities, capabilities and completion

| Namespace | Source of truth / scope |
| --- | --- |
| Real IP/port and CNet handle + generation | current transport owner; neither is identity |
| P2P peer key/ID | authenticated transport peer; mapping must be verified |
| Mesh/fabric ID, logical Network UID, logical node ID | membership issuer and current network snapshot/epoch |
| Management principal key and principal/policy epoch | verified MMP envelope plus trusted principal/command policy |
| Service ID, protocol/version, channel/stream ID+epoch | admitted service registry, explicit requester/target/Network/role binding |
| Virtual IP/prefix | VPN service within one logical Network; may overlap across Networks |
| Command ID, correlation, request digest, RESULT, receipt | exact execution store/inbox durable identity |
| Content CID/manifest digest | content integrity, NOT access permission |

Three independent capability domains:
1. Network/protocol feature negotiation (P2P reachability, route/stream, MTU/credit, `MESH_CAP_*`, `MESH_MGMT_FEATURE_*`).
2. Administrative authority (join/remove members, configure routes/policy, health, audit, deploy/administer services). Grant from trusted principal and scope, not feature bit.
3. Application/resource authority (VPN access, file/object READ/WRITE, Compute run and host imports). The execution capability enum includes declared CORE/UTILS/HTTP/FILE/APP/MESH_SERVICE/INPUT/OUTPUT/OBJECT capabilities; only actual runner-admitted imports may be advertised. A signed grant is necessary but must still match effective policy, resources and budgets. CMeta describes type contracts, not trust.

[Stream bind](../mesh/src/mesh_stream_bind.h) already binds mesh hash, initiator/responder node and principal, stream ID/epoch, admission generation, TTL and one-time ticket. [CNet adapter](../mesh/src/mesh_stream_cnet_adapter.h) binds the actual TLS 1.3 connection/exporter and tracks original native send completion. Reuse it as a candidate, but current ticket claims lack explicit isolated Network UID and Service ID/protocol/version/resource scope. No assumption that a Mesh-wide stream ticket authorizes any application. If data uses a separately admitted CNet path, it must preserve the same Mesh authorization, not bypass it; do not create a second socket owner.

Native send terminal != remote protocol acceptance != durable application result != signed business ACK. The current executor verifies exact requester mesh/node/principal + signed RESULT or retired tombstone before export. Requester Inbox binds trusted executor key and command; checkpoint binds exact result and requester using authenticated storage. Preserve the checks when moving data. Unverified staged ranges are never published as final CAS object; full object SHA-256 and canonical manifest verification precede publication. Do not widen a private artifact read into arbitrary CID access.

## 5. Implementation order

B2a (first dependency cut): extract a production-neutral protocol ingress/peer lifecycle attachment contract so Mesh no longer calls the MMP router directly. Keep single P2P message-handler owner; explicit protocol discriminator, admission, attach/detach/lifetime. Use real existing Mesh path and SG/MMP tests. Separate shared crypto helpers from MMP-specific ownership. No new compatibility facade or second event loop.

B2b: factor generic Mesh/data channel from VPN-specific virtual IP/DNS/route policy. Use membership/generation mechanisms, not a VPN config with dummy IP. Separate management domain and optional execution/object/media targets; use source/link graph to eliminate mandatory TurboWasm/CHttp for generic Fabric. Do not simply compile the same implementation into multiple targets with independent state.

B3: evolve existing channel/ticket admission with logical Network, service ID and protocol/version, requester/target/principal and policy generation, bounded message/frame/queue limits. Bind revocation and native terminal to original owner. Move private Artifact range bytes to authorized service data path; MMP retains command/result metadata, authorization/ticket and ACK. One canonical wire implementation per operation after migration. Preserve CAS checkpoint and reconnect semantics. Do not silently enable old raw/IP or plaintext fallbacks.

B4: move File transfer protocol out of P2P and compose file/object, VPN, Compute and media at app edges. Existing local proxy remains separately scoped. A VPN app may use OS TUN and IP routing without defining all Fabric membership by IP. FlowMQ/Raft are app choices, not Mesh dependencies.

B5: existing meaningful native tests should prove two logical Networks on one P2P underlay, two independent app channels, cross-network/service rejection, concurrent management and data load, deterministic teardown, actual app byte integrity and preserved native terminal. Linux x64 current baseline; Windows llvm-mingw, native Clang on Linux/macOS, other platform gates still open. No synthetic install/consumer CI, redundant probes, defensive legacy aliases or error-swallowing recovery.

## 6. Limits and gate

This B1 inventory covers the primary production target source lists and inspected central routing/security interfaces. It does not prove all transitive call edges, runtime/provider combinations, examples/daemon, feature flags or platforms; resolve those at each extraction and validate actual native behavior. No production code or wire values changed in this document. Keep PR #85 Draft. CI #186 qualifies the prior exact source HEAD only, including its checkpoint regression; it does not qualify the future application boundaries.

## B2b.1 — first production library cut

After CI #189 on `016c3c6`, split the actual base `TurboP2P::Mesh` library from the optional `TurboP2P::MeshServices` shared library. The base owns mesh.c, multi-network, IP policy/runtime and the shared stateless cryptographic primitives; its source/link closure excludes MMP, CHttp and TurboWasm. Optional services depend on base Mesh, never the reverse. The upper library is a real, interim production source closure, not a facade or a second copy of Mesh; Management/Compute/File/Media ownership cuts remain. The legacy crypto names are retained as the single existing implementation until the next direct caller migration. The isolated worker remains its own process with no Mesh/P2P handle.

Default `TURBOP2P_BUILD_MESH_SERVICES=OFF` configures base P2P/Mesh/Tunnel without locating CHttp or TurboWasm; the existing native-release/debug presets explicitly enable the full product. Existing CI builds and tests the independent core with those application SDK roots unset, then builds the full optional product and runs its remaining real native tests; no install/consumer probe or new workflow. No wire changes. The base still exposes its current IPv4/VPN-shaped APIs; generic logical service channels, management/application target extraction, and platform qualification are subsequent work. This is not a CI success claim for the new head.

## B2b.2 — extract independent data-path libraries

CI #190 passed `a98e682`. Extract the 10 generic stream/channel/data-transfer sources into `TurboP2P::MeshStream`, the three M3 immutable object primitives plus software release manifest into `TurboP2P::MeshObject`, and the four media index/playlist/range sources into `TurboP2P::MeshMedia`. MeshObject has no network target dependency. MeshStream borrows the existing Mesh crypto implementation and CNet transport; it still uses the existing neutral-in-effect integer helpers in the MMP wire header, not the MMP runtime. Media depends on Stream and Object, never the other way around. Management/Compute composition now depends on Mesh and Object, not Media or Stream. The current private artifact-range protocol is unchanged until B3.

The options `TURBOP2P_BUILD_MESH_STREAM`, `TURBOP2P_BUILD_MESH_OBJECT`, `TURBOP2P_BUILD_MESH_MEDIA` default OFF; selecting media builds its Stream/Object dependencies, and selecting current MeshServices builds Object for its execution broker. The full presets opt into all three. Existing CI's first native configuration enables the data modules without CHttp/Wasm roots and migrates the existing stream/TLS, object and media tests from source-only foundation to the real shared targets (16 test executables, including the existing native object snapshot test once). Foundation retains the three object primitive sources for its separate opt-in Wasm SDK execution closure; no stream/media source or test duplication there. Second native configuration runs only management/compute tests. No new workflow, wire format, new service authorization claim, or new app interface. Headers remain internal pending B3 public service contracts. Management and Compute still share the upper target: next separate their runtime ownership from the execution wire/dispatcher contract, without a facade or duplicate provider.

CI #191 qualified core/data (26/26) and management/compute (25/25), but the remaining Foundation TLS policy test still used the shared Stream TLS fixture and failed to link after stream source removal. Move that exact test to the native management/stream combination, link both real shared targets, and remove its old Foundation registration. The existing negative TLS 1.2 management test is preserved, without making either library depend on the other; no duplicate test or compatibility implementation. Sanitizer was not reached in #191.

## B2b.3 — split Management and Compute

CI #192 passed on `960e361`. Remove the temporary MeshServices target and option outright. The 56 protocol/management sources now belong to MeshManagement; the 12 compute runtime sources and Linux-only process/sandbox sources belong to MeshCompute. Management retains the existing execution wire, signed grant/result and ACK schemas, requester/recipient validation, protocol registry and explicit unsupported responder; this does not authorize or execute guests. Management uses CHttp for its current northbound interface but has no TurboWasm or Object target dependency. Compute consumes Management and Object, owns the runner, worker, journal, checkpoint, inbox, egress, broker and isolated worker process; only Compute resolves TurboWasm. Stream and Media remain independent of Management and Compute. Two independent options replace the previous umbrella option, both OFF by default; selecting Compute brings in its actual Management/Object dependencies. The native presets enable both. CI runs existing control and TLS tests in a Management-only build without the Wasm root, then incrementally enables Compute in that build and runs existing execution/SG tests; earlier core/data regressions remain, with no new workflow or install/consumer probe. This is a source/build boundary, not a new service wire contract; B3 must move the application-specific wire payloads and authorization out of the generic MMP dispatch. Exact-head native CI pending.

## B3a — scope the existing authenticated stream contract

CI #193 passed on `87a1b8a`. Stream binding now includes the exact canonical service scope (logical Network UID, service ID, protocol ID and major/minor, Network generation, policy epoch, service-specific capability mask, resource digest). The 112-byte scope is mandatory and included in the signed INIT transcript; the responder compares it to its own issued ticket, and the existing ACCEPT/CONFIRM transcript hashes carry that binding through the handshake. Wire version 2 replaces version 1, with no downgrade path. The channel admission also binds the same mesh ID and exact service scope; the TLS exporter and generation/terminal gates remain unchanged. Existing stream/registry and real CNet tests exercise the new contract; a correctly signed scope substitution is rejected before consuming the ticket. The transport stream key remains globally unique within a peer generation and quotas remain per peer, not per claimed service. A valid scope is not a policy decision. This slice still requires a trusted local issuer, and does not yet derive authorization from the live Fabric membership or a service registry; B3b must implement that owner-side admission and revocation before enabling remote ticket issuance or moving artifact data. No new transport, fallback or new test executable.

## B3b.1 — live member-backed service authority

CI #194 passed on `229f052`. Move service scope encoding to Mesh Core and introduce an owner-local bounded exact-grant registry. The registry checks both ordered node/principal identities and the exact Network/Service/Protocol/resource/capability scope, then consults the current verified Fabric binding and current local ticket. Each new or advanced remote binding gets a unique owner-local generation; detach, snapshot replacement, expiry, disconnect or re-admission cannot revive a grant tied to an earlier lifetime. Grant registration is a trusted local control/application action; it is not exposed to a remote request. Explicit revoke and regrant produce a new grant generation. A grant's local generation is deliberately not sent on wire.

Ticket store requires an authority and captures its generation at issuance; responder verifies it at INIT and CONFIRM and during TLS channel admission/data operations. Initiator TLS binding also requires a local authority and retains its generation from INIT. Idle channel revalidation is an explicit owner-loop call; no extra event loop, no independent timer. Revocation invalidates protocol authorization and data delivery, while the original native CNet owner closes and drains physical I/O. Existing real Fabric two-network test checks grant scope, principal/capability denial, epoch replacement and detach; real TLS tests use controlled test authority generations to verify no late ACCEPT publication and no revived ticket. This is not yet an end-to-end Fabric + MMP-issued ticket + app payload composition; remote issuance and owner poll integration, and app-specific resource rules, remain next. The old inactive ticket control helper remains migration inventory, not a usable remote grant endpoint.

The native two-network regression additionally reattaches Network A with the same UID, policy and member keys; its new member binding must not restore the old grant. An expired peer membership renewed at unchanged signed epochs also receives a new local service lifetime, without resetting packet replay counters solely for renewal.

## B3b.2a — separate distributed ticket clocks

CI #195 passed `747a8e4`. The responder-issued ticket timestamps are in its monotonic clock domain. A requester must never compare them to its own monotonic clock. Replace the initiator CNet start argument with a local-only accepted-delivery contract that captures the original request start and authorization generation. The local deadline is request-start + bounded issuer TTL, conservatively accounting for request/response transit. Rechecking a delivery never restarts TTL, and regrant cannot revive a delivery captured under an earlier generation. The responder retains its independent issued/expiry checks. No wire layout change in this clock cut, no compatibility fallback. The existing signed bind and real TLS tests cover differing clock origins, earlier local deadline and regrant before INIT. Next scoped MMP request/response metadata must produce this accepted-delivery contract from the authenticated correlated request. The owner still must track that original request; no remote daemon claim.

## B3b.2b — scoped MMP service ticket metadata

Activate the former inactive ticket helper as MeshServiceControl, an optional composition target built when MeshManagement and MeshStream are selected. Neither underlying library links the other. MMP 0x50/0x51 carry the mandatory canonical 112-byte service scope in new exact-sized TLV layouts (172/420 bytes); reject the old unscoped layouts. Preparation derives the pending record from the actual signed outbound request, current session, local identities, original monotonic request start and exact local authority generation. On issue, the responder uses only a verified targeted dispatcher event and its own authority/store; the requester may not install a grant. On accept, match exact request message ID, peer/session generation, both principals, network/service/protocol/resource/capability and requested TTL; consume pending on success and convert to the local-only accepted-delivery contract. MMP wall-clock envelope checks and responder/requester monotonic clocks are independent. Existing dispatcher negotiation bit still names the protocol; no application permission is derived from it or the management operator role. The migrated existing native test establishes actual signed MMP HELLO/ACK sessions in-process, transfers signed metadata through the real dispatcher, rejects a denied grant and a signed substituted scope, and checks the independent clock deadline and single pending consumption. This is a control-plane integration gate, not yet a daemon/P2P remote ticket exchange or application data channel. No additional CI workflow or new transport.

## B3c.1 — actual dedicated P2P control transport

CI #196 passed `55ff968`. Route scoped Ticket metadata through the existing signed Router and ordinary Runtime's single retained native-terminal slot, preserving the execution send path via a shared implementation. A synchronous prepare hook sees the actual signed outbound frame and exact dispatcher before admission; the event accessor permits only the current callback's borrowed dispatcher. The responder queues a bounded reply and sends on the original Router connection generation, not a later connection with the same identity. Revalidate its stored ticket immediately before send and invalidate on failed admission/native terminal (including revoking a consumed ticket's authorization without removing its replay tombstone). The requester takes its accepted local delivery only after both native request terminal and correlated authenticated response, then rechecks original deadline/grant. Callers must drain outstanding terminals before cancellation/reset. No automatic retry, second CNet owner or new workflow. The existing scoped-ticket test additionally runs two dedicated CNet/P2P runtimes, checks local denial, remote denial, regrant before response send, valid signed exchange and terminal retention. These tests use controlled authority callbacks, not a combined live Fabric grant: existing Fabric node IDs are cryptographic P2P keys whereas MMP managed IDs may be different. Next resolve the certified mapping and shared Fabric attachment and run combined native admission/data transfer. Shared/SG/Pool service-control send is explicitly not enabled in this slice.

## B3c.1 accepted; protocol-first next gate

CI #197 ([46383422002](https://github.com/qigao/turboP2P/actions/runs/46383422002)) succeeded at `a67db9e`. The next slices are governed by the five protocol drafts linked in section 1. The immediate gate is F1: generic direct Fabric frame and membership without mandatory IPv4 semantics, then extract VPN addressing/routes and the optional Routing and Transport contracts. Preserve the current scoped Ticket, terminal ownership, signature, expiry, replay and durable artifact verification invariants while migrating their callers. Do not begin a new routed stream or extend legacy MMP artifact bytes before the layer contracts are established. See Issue #86 for staged acceptance.

## F1a — first protocol-neutral Fabric DATA path

Replace TMN2 with TMF1, 128-byte header, explicit upper protocol registration and direct adjacent opaque frame send. IPv4 is a reserved profile using the same framing and per-link sequence. Logical Network admission supports signed addressless members; signed IP extension and legacy underlay setup remain until F1b/F2. Existing multi-network native test extends to an addressless Network and two protocol receivers. No new routing/transport implementation; see mesh-fabric-v1.md. Exact-head CI pending.

## F1b.1 — separate member identity from VPN permission

After CI #199, generic signed MFM1 contains no IP or VPN role. Independent optional signed MVP1 binds the exact generic signature to IPv4 and VPN role bits. Management's typed VPN-aware document uses the same codecs and carries the two credentials; no raw old MTK1 offsets or decoding fallback. Generic-only Networks use no VPN credential. Physical underlay and VPN profile lifecycle extraction remain next. Exact-head CI pending.

## F1b.2 — physical Fabric no longer requires VPN HELLO

After #200 success, addressless typed physical configuration and actual Noise-authenticated member adjacency replace the old Fabric-through-VPN HELLO path. Same physical P2P owner, no virtual-IP/DHT publication or VPN control-plane scheduling in Fabric; no old capability gate. MFM1 OPEN and TMF1 are the explicit wire contracts. Standalone VPN composition stays separate until F2. Existing native multi-network test now uses no physical virtual IP and tests identity and DHT/route isolation. New CI pending.

## F1c.1 — explicit member link state machine

CI #201 succeeded. TMF2 replaces TMF1 and adds bilateral OPEN/ACCEPT and exact per-link source/destination token fencing. Pending OPEN occupies a bounded slot but cannot authorize DATA or services. READY exposes an owner-local lifetime generation. Existing native test covers pending denial and old DATA/CLOSE/ACCEPT over the actual encrypted link after reattach. See MFP draft for exact offsets. F1c.2 native terminal still pending. New exact-head CI pending.

## F1c.2 — native send terminal

Generic Fabric DATA send now requires exact READY generation and completion callback from the original native P2P owner. Bound outstanding terminal metadata and keep it independent of retired Network/protocol objects. Report physical result separately from current admission lifetime; no callback on rejection, no remote receipt claim. Real multi-network test exercises terminal ownership, capacity, protocol and link retirement and stop drain. No new transport/workflow. Control and temporary VPN profile admission path still await F2 migration. Exact-head CI pending.

## F2a — VPN protocol consumer extraction

After #203 success, mesh_vpn_profile.c owns IPv4 parsing, MVP1, address/route policy, snapshot state and counters. turbo_mesh_vpn.h defines the separate public VPN profile and terminal send/query APIs. The owned VPN descriptor uses the ordinary protocol registration and all DATA uses the existing exact-generation native-terminal path; no IP-special-case DATA branch. Management and native tests migrate directly. Shared private state, MVP1 OPEN extension and source target still remain F2b work. Exact-head CI pending.

## F2b.1 — protocol owner contract and copied membership proof

After #204 success, add bounded copied member link enumeration and exact-generation authenticated MFM1 proof with issuer. No private state borrow needed for future VPN/Routing admission. Original Fabric poll drives optional upper protocol progress and owner retirement callbacks with reentry guards. Existing real multi-network test qualifies these contracts with actual encrypted native send. VPN implementation and MVP1 OPEN extension still reside in Mesh until F2b.2; no separate target claimed yet. Exact-head CI pending.

## F2b.2a — independent VPN credential wire

After #205 success, generic OPEN carries only MFM1 and generic member bindings contain no VPN state. MVP1 enrollment is an explicit upper protocol 1/2.0 request/response on READY links; the same protocol has an explicit IPv4 kind. Profile owns bounded link-generation-scoped peer credentials and native enrollment terminal records. Actual native test qualifies separate enrollment and asymmetrically enabled VPN alongside unrelated Fabric payload. Local composed profile state and build-target extraction remain F2b.2b. Exact-head CI pending.

## F2b.2b — independent MeshVpn target

After #206 success, remove local VPN state/spec from base Fabric. Generic snapshot-owned protocol factories preserve transactional configuration and independent manual registrations; copied descriptor and shared send-budget queries replace private-state access. MeshVpn owns heap profile context and is built only when selected or required by current VPN-aware Management. Existing CI core/data configuration disables VPN and tests real generic Factory transaction on native Fabric; existing multi-network VPN test moves to enabled product configuration. No additional workflow. Historical standalone VPN code in mesh.c and TCN2 specialization remain explicit follow-up; no claim of completed MRP. Exact-head CI pending.

## R1 — common member-addressed delivery contract

After #207 success, public delivery target/path/backend types explicitly distinguish direct and routed delivery. Implement and use the concrete direct provider in Mesh; validate exact Fabric/Network/member/protocol scope, current link pair, generation, registration lifetime and effective payload limit without silent re-resolution. VPN enrollment and payload use the direct provider; native Fabric remains sole wire/terminal owner. Extend existing core native test for stale path/registration and scope denial plus actual opaque payload. No optional routed provider claimed until R2. No new workflow. Exact-head CI pending.

## R1 CI gate correction — independent Worker terminal fixtures

CI #208 on `92bda8e`: Mesh core/data 25/25 and Management/VPN 21/21 passed; Compute 6/7, with the real crash fixture returning TIMEOUT (-10) instead of CHILD_FAILED (-11) at test_mesh_mgmt_execution_process.c:239. Foundation/sanitizers skipped by the failed job. The crash fixture shared the hang test's 250 ms request deadline and relied on RLIMIT_CORE=0, which is insufficient for Linux piped core_pattern handlers (core(5)); the runner's actual core_pattern and signal termination details were not captured, so the exact timing cause is unconfirmed. Correct only trusted Linux test fixtures: non-dumpable SIGSEGV child, separate 2000 ms budget for crash/output-limit cases, original 250 ms hang budget and 3000 ms outer bound, diagnostic and mutually exclusive terminal counters. Do not change production Process error/timeout policy or disable any test. Requalify the existing full gate before R2a.
