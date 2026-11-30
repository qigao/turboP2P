# Mesh Fabric Protocol (MFP) — v1 design draft

Status: architecture contract for Issue #86 / PR #85, baseline `a67db9e`, CI #197 passed. The draft specifies ownership and the minimal semantic wire contract. Numeric kind IDs, exact offsets, and a final compatibility-free binary layout are to be fixed with the F1 implementation; the existing TMN2 wire is not the new v1 standard. Other documents: [Routing](mesh-routing-v1.md), [Transport](mesh-transport-v1.md), [Service](mesh-service-v1.md), [Management](mesh-management-v1.md).

## Foundation

Fabric consumes authenticated adjacent P2P peers. It owns logical Network instances, certified membership, direct admitted member links, protocol demultiplexing, bounded frames and link lifecycle. It MUST NOT own routing algorithms, remote-hop delivery, retransmission, stream windows, file chunks, IP addresses, DNS, NAT, application grants or controller availability. A direct send does not choose an indirect route on failure. P2P may establish a physical direct or relayed connection; that remains one authenticated Fabric adjacency.

### Namespaces and identity

- Fabric ID: 32-byte identity of the common Fabric domain; Network UID: 16-byte opaque logical network identifier within it.
- Member ID: 32-byte cryptographic member identity, currently the verified P2P transport key. A future different member ID requires a verified binding, not a cast from MMP managed-node ID.
- P2P endpoint address, MMP managed node ID, service principal key, application address and CID are separate namespaces.
- A membership assertion is issued by a trusted Network authority and binds Fabric/Network, member ID, transport key or digest, membership ID, network generation, membership generation, key epoch, policy epoch, validity interval and issuer. Canonical signed bytes; no IP address, subnet router or application privilege required in generic membership.
- The owner maintains a unique non-reused local link lifetime. It is not a wire identifier. Disconnect, removal, key/epoch change or expired-then-renewed membership invalidates the earlier link. A newly admitted link never revives old references or grants.

## Minimal on-wire contract

Semantic kinds: MEMBER_OPEN (signed membership assertion), MEMBER_ACCEPT (explicit admission of exact network and membership epochs), MEMBER_CLOSE (exact link retirement), DATA (one opaque payload for one registered next-layer protocol). Link liveness/physical metrics may be obtained from P2P. No discovery duplication at Fabric. All kinds have exact bounded encodings; version, kind, length, Network UID, network generation and policy epoch are explicit. DATA also carries authenticated adjacent source/destination member IDs, link sequence or equivalent replay fence, next-protocol ID/version and payload length. Fabric ID may be connection-bound only when the binding is authenticated and immutable. No implicit raw-IP detection. IDs, byte order and domain separation are canonical; do not memcpy C struct padding to wire. Unknown or retired kind/version, invalid size or unauthorized protocol is rejected, not passed to another handler.

The receiver checks exact authenticated adjacent peer, current Network snapshot, local and remote membership validity, destination, link generation, replay fence and frame bounds before dispatch. A registered consumer receives a bounded borrowed frame view and exact link identity; no reentrant mutation or retaining raw borrowed bytes. Control frames and data queues have explicit independent admission limits. No nested callback owner.

## Owner API contract (semantic, not frozen C signatures)

Create/start/poll/stop/destroy Fabric; attach/apply snapshot/detach Network; enumerate/query current direct members and link state; register/unregister next-layer protocol; send one frame to an exact active adjacent link; receive/terminal callbacks. All calls serialized by original owner; queue admission is distinct from native write terminal, remote Fabric receive and upper-layer acceptance. Ownership of buffers and cancellation tokens is explicit. Stop preserves original owner until pending native terminals settle. Fabric does not poll CNet separately from the existing P2P owner.

## F1 acceptance

Existing TMN2 is IPv4-only and direct-hop; its signed membership and shared underlay are useful. Extract IP fields and route roles into the VPN profile, generalize membership and opaque DATA, retain bounded native path tests. Two Networks over one P2P pair with overlapping *application* addresses must be independently attached/retired. Two registered upper protocols on one Network exchange non-IP bytes, reject wrong Network/peer/protocol/epoch, and cannot fall through to IP. Base Fabric builds without Routing/Transport/Management/Compute/CHttp. No claim that current TMN2 already implements this target.

## F1a — direct generic TMF1 frame

CI #198 passed on `302ff24`. TMF1 replaces TMN2 without decoding fallback. Capability bit 11 selects the new wire; bit 6 is retired. Fixed 128-byte big-endian header: magic 0–3, version 4, kind 5, reserved 6–7, u16 header size 8, reserved 10–11, u32 payload length 12, Network UID 16 (16 bytes), u64 network generation 32, u64 policy epoch 40, adjacent member IDs 48/80 (32 bytes), u64 sequence 112, u32 protocol ID 120, u16 major/minor 124/126. OPEN=1/CLOSE=3 use zero sequence/protocol; DATA=2 requires nonzero sequence/protocol/major and payload. OPEN retains the signed 300-byte membership ticket. Explicit IPv4 profile protocol 1/1.0 uses the same direct data path, not implicit parsing. Up to eight exact local protocol registrations per Network, with mandatory authorization and receiver callbacks. A signed zero address/prefix and MEMBER-only role permits an addressless logical Network with no IP route/packet callbacks. The physical underlay's existing IPv4 setup and signed IPv4 membership fields are not yet extracted; explicit MEMBER_ACCEPT and native-terminal frame API also remain subsequent work. Existing native multi-network test adds addressless Network and two protocols on the same P2P pair, with denied, wrong-version, unregistered and cross-network cases. No routing, reliability or service-grant claim; no new test executable/workflow.
