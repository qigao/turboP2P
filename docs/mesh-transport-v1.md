# Mesh Transport Protocol (MTP) — v1 design draft

Status: independent transport contracts on [Fabric](mesh-fabric-v1.md) direct links or [Routing](mesh-routing-v1.md). Existing MeshStream and CNet TLS bind are the reliable-stream implementation starting point, not a qualification of every transport mode.

## Delivery and transport separation

An explicitly selected delivery backend delivers bounded opaque protocol frames to a logical member: direct Fabric link or optional routed delivery. A selected direct profile cannot silently fall back to routed delivery or a raw socket. Transport is above that backend and owns endpoint security/session, data delivery semantics, flow control, retransmission where required, segmentation/reassembly bounds, channel IDs/epochs and cancellation. No transport-private route table. Transport does not select file/media semantics or authorize administrative policy.

Three distinct contracts:

| Profile | Contract | Example |
| --- | --- | --- |
| Datagram | bounded atomic payload, best effort, no ordering or retransmission guarantee | VPN IP datagram, interactive media |
| Message | preserved message boundary; explicit reliable/ordered profile only after qualification | RPC, IoT, chat |
| Stream | reliable ordered bytes, bounded credit/window, explicit end/cancel | file/object, result bytes, media download |

Each profile defines exact maximum payload, MTU/segmentation behavior, limits, terminal and errors. No emulation of a Datagram by an implicit reliable stream. No pretend reliable Message over a best-effort path. Unimplemented profile fails UNSUPPORTED. Routing may be absent for direct delivery.

## Logical wire/owner contract

OPEN/ACCEPT bind exact Network, endpoint identities, protocol profile, channel ID/epoch, agreed limits and service scope from [MSP](mesh-service-v1.md). DATA carries the channel-relative identifiers, sequence/message boundary/offset as required by the chosen profile. WINDOW_UPDATE, CLOSE, CANCEL and any receipt/ack have explicit ordering, replay and lifetime rules. Endpoint security for routed data must bind immutable routed source/destination and service context; intermediates see only what routing needs. On an authenticated bound channel immutable metadata need not be repeated per frame. Canonical encodings; reject unnegotiated profiles, excess lengths, stale generations, unknown kinds. One bounded owner per channel, backpressure and cancellation through the original physical owner. Do not claim reliability from P2P admission.

Existing direct CNet TLS 1.3 path binds signed one-time Ticket to exporter and exact service scope, with receiver OPEN/ACCEPT/DATA/WINDOW_UPDATE/CANCEL/CLOSE and native send terminal checks. Reuse this rather than create a second stream runtime. Its direct connection is an explicitly admitted **data path optimization**, not proof of Mesh routing; it must continue consulting Fabric membership and Service Authority. It does not qualify a routed transport. No mandatory MMP handshake on every data frame.

Separate outcomes: local queue admission, local native send terminal, remote transport acceptance/receipt, application durable result and signed application ACK. No conversion among these without corresponding evidence. Recheck current grant and deadline at opening/data/terminal; idle revocation via original owner. Requester monotonic deadline captured before remote ticket request; responder uses its own clock.

## Acceptance

T1: reuse existing Stream codec/registry/bind and remove application-class semantics from generic transport admission as service migration permits. Qualify direct member transport with real non-IP payload and live grant revocation. T2: qualify bounded Datagram and Message semantics, including failure paths, over Fabric. T3: compose the same explicit transport profiles over MRP after R2; qualify real multi-hop traffic, ordering/credit/terminal behavior, and fail-closed route changes. No duplicate loop, compatibility facade or synthetic CI.

## R1 delivery dependency

Transport can select the concrete direct backend defined in `turbo_mesh_delivery.h` or the future explicitly composed MRP backend, with identical scoped target and copied path types. Keep final member/protocol distinct from first-hop physical member/egress protocol. A path includes maximum upper payload, not negotiated stream credit, and is not an authority or remote receipt. The native terminal remains first-hop completion; a reliable transport must implement its own endpoint receipt, security and channel/route generation checks. No new transport profile is claimed by R1.

## T1a.1 — real Fabric authorization on the existing native Stream path

CI #214 passed exact `82e080b6` (R2b.4). Start transport from the existing MeshStream TLS bind/registry/channel/codec, not another stream runtime. Service Authority now requires an explicit trusted member binding alongside the exact application claim; managed node identities are not assumed equal to Noise/Fabric member identities. Each grant owns its copied mapping and exclusive identity-proof lifetime, plus the original READY Fabric member generation. Authorize uses the bound member pair and current exact scope/epochs; observed expiry retires that grant. No identity fallback, management runtime dependency, or new transport wire.

Extend existing native CNet registry test: two actual Noise/Fabric owners and an independently selected real CNet TLS data connection. Trusted local provisioning maps distinct managed identities to current Fabric keys; existing ticket, exporter signatures, registry OPEN/DATA and actual control terminal use the real per-endpoint Service Authority. Wrong resource denies ticket issuance. Receive actual non-IP bytes, then revoke/regrant while the real WINDOW_UPDATE terminal is held; reject old grant generation without committing credit. Existing multi-network authority tests migrate to explicit bindings and check wrong member/expired binding denial. No new workflow, no extra stream implementation. This slice qualifies trusted provisioned mapping, not automatic MMP certificate enrollment or TLS over the generic Fabric/Routing DATA path. The latter and end-to-end privacy/reliability for routed profiles remain open. Exact-head CI pending.

## T1a.2 — verified certificate enrollment and identity lifetime

CI #215 passed exact `f6183a3b`. Move the existing certificate issuer/verifier and extracted canonical TLV reader to base Mesh; MMP frame codec/session/router remain in optional Management. Keep the same certificate wire/domain, no alternative crypto or compatibility path. Foundation and isolated execution worker use the shared TLV source; no new CI workflow. One trusted Service Authority enrolls verified NODE certificates under an explicitly configured mesh ID and certificate issuer, separate from membership-ticket trust. Enrollment is a local policy operation, not a peer grant. The bounded identity slots retain managed-node epoch high-water, serial, exact key/member mapping and expiry. A higher principal epoch replaces identity and revokes all its grants across Networks. Exact certificate revocation preserves the epoch tombstone; old certificate/epoch cannot reopen it or revoke a newer identity. No raw member mapping input to grant, no inferred equality, no role-to-resource conversion. Grant and data-time checks require both certified principals and their original live Fabric adjacency generation. Certificate validity uses Salts realtime_ms; ticket deadlines remain monotonic. Enrollment/tombstones are in-memory for the authority lifetime; trusted policy must restore current decisions before enabling service traffic after restart. No distributed CRL or automatic MMP enrollment claim.

Migrate existing real Fabric + CNet TLS registry fixture to actual signed certificate enrollment, distinct certificate and membership issuers, invalid signature/expired/wrong issuer/wrong mesh/key mismatch rejection, and real DATA with exact certificate revocation and higher-epoch renewal before held native WINDOW_UPDATE terminal. Old channel cannot advance credit under the new grant. Existing multi-Network authority test uses certified identities, wrong member rejection, stale epoch/revocation and cross-Network grant retirement. No direct/routed MTP wire implementation yet; the TLS data path remains separately admitted. Exact-head CI pending.
