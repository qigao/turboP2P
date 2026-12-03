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

## T1b.1 — protected endpoint record channel on common member delivery

CI #216 passed exact `a97d8dea`. Add the internal MeshStream secure endpoint channel using the existing P2P Noise-C XX/25519/ChaChaPoly/BLAKE2s provider, with independent handshake/cipher state and domain-separated canonical prologue (session ID, selected delivery mode, Fabric ID, exact ordered managed principals and certified member IDs, certificate epochs/serials, canonical service scope). Service Authority exposes only the current certified grant binding. Static key possession is checked against the certified Fabric member on both ends; no new cryptographic primitive. The encrypted record channel exposes the Noise transcript binding so the existing signed one-time service Ticket INIT/ACCEPT/CONFIRM can later prove principal signing-key possession inside it. This slice does not qualify that principal bind or an application-ready Stream/Message/Datagram.

MTS1 protocol 3/1.0: magic (4), provisioned session ID (16), flight/record kind (1), reserved zero (3), then standard Noise handshake bytes (flights 1–3) or encrypted ordered record (4, 16-byte tag). The channel sends via the copied common delivery backend plan, validates exact current grant and path before IO and original native terminal, checks actual authenticated ingress origin and scope, and closes on cryptographic/order failure or any failed admission after Noise state advancement. The last completed terminal is copied with the independent endpoint-lifetime result, preserving the distinction between native success and revoked authorization. One pending native write, no inline terminal, no retry, no new socket/loop. Caller owns protocol registration/demultiplexing, early record buffering and lifetime (close before detach; destroy BUSY until terminal). The current Service Authority still needs adjacent endpoints, and the ordered Noise record mode does not tolerate missing/reordered records; routed reliability must be provided before advertising routed transport. Private data is encrypted end-to-end by Noise; no TLS-over-MRP or full stream claim.

Existing real certified Fabric/TLS registry fixture first exchanges actual three Noise flights and protected opaque DATA through Direct Delivery, verifies shared transcript and received bytes, wrong local key/network, replay rejection and old grant retirement at real native terminal. The TLS test then uses the fresh grant and original Stream code. No new workflow; exact-head native CI required. Next T1b.2 compose the existing principal Ticket bind and owner demultiplexer with the secure record channel, then integrate Stream codec/registry and reliable delivery semantics.

## T1b.2a — service-authorized protected endpoint

CI #217 passed exact `289fe473`. Replace independent preprovisioned MTS1 session claim with the original accepted requester ticket delivery or exact responder-issued ticket/store; the ticket ID supplies the 16-byte demux prefix and its complete 32-byte value, Stream ID/epoch, ticket fields, exact service scope and certificate identities are bound in the Noise prologue. Original requester deadline is checked without extension; responder uses its own ticket clock. Verify both local certified member and Principal keys at creation. Noise flights 1–3 now lead to BINDING, not READY. The existing signed Ticket INIT/ACCEPT/CONFIRM executes as three encrypted ordered records, using the Noise transcript as channel binding. READY is reached at initiator only after CONFIRM's successful/current original native terminal, at responder only after verifying and consuming CONFIRM. These are local authorization states, not remote application receipts. The responder checks the exact issued/challenged/consumed ticket and current grant, including challenge transcript; closing an owned challenge or consumed ticket invalidates its authorization without reviving a replayed ticket. No raw application record before READY, no alternate bind or crypto codec. Wipe the Principal private key after its final handshake signature.

Extend the existing real certified Fabric test from three to six actual flights: check wrong local member/principal, wrong ticket fields, modified requester deadline, no application IO before signed bind, exact transcript, consumed-ticket recreation rejection, application ciphertext/replay and revoke/regrant at native terminal. Ticket provisioning remains explicit trusted out-of-band composition in this fixture, not MMP ticket exchange on MTS1. Caller-owned registered ingress and bounded demultiplexing still need production integration; independent routed grants/reliability, segmentation for paths smaller than a full INIT, and Stream registry/codec adaptation remain subsequent gates. No new workflow. Exact-head CI required.

## T1b.2b — registered Direct MTS1 Stream endpoints

CI #218 passed exact `0ec39568`. The MeshStream endpoint registry now claims
MTS1 protocol 3/1.0 on one Network, with bounded provisioned ticket-prefix and
certified member demux, four retained wire records per endpoint, owner progress,
and retirement through original native terminals. No unsolicited session
allocation. The original secure channel drives Noise/Ticket flights and projects
the exact ticket admission only after READY. The receiver is registered in the
existing Stream Registry and uses its canonical codec, Channel, event consumer,
and async ACCEPT/WINDOW_UPDATE preparation/terminal commit. Sender frames use
the same session prepare/commit rules on a sender-side mirror; peer controls
must advance the expected sequence and absolute credit. No credit at admission,
no data before ACCEPT, no new native owner. Idle receive timeout and frame/HWM
bounds are enforced. One complete Stream frame per protected record; Direct only.
The existing real certified Fabric fixture additionally provisions both endpoint
registries and transfers binary OPEN/three DATA/WINDOW_UPDATE/CLOSE, checking
preauth denial, duplicate admission, credit exhaustion, send-terminal state,
byte equality, consumed ticket retirement and stale endpoint handle. This is
an exact-head CI candidate, not local execution evidence. Automatic MMP ticket
delivery, smaller-MTU segmentation, routed reliability and public application
integration remain separate gates.

## T1b.2c — MMP ticket delivery to held MTS1 endpoints

CI #220 passed exact `05e04a7b`. MeshServiceControl now composes the original
signed request/reply transactions with the MeshStream endpoint registry. The
responder's trusted receiver policy chooses a real application consumer and
bounded Stream configuration after the verified event, outside MMP callbacks.
Reserve the exact ticket's held endpoint **before** admitting the signed reply.
Early authenticated Fabric ingress is bounded but cannot advance Noise until
the original reply native terminal succeeds; failure invalidates the ticket
and retires the held endpoint. Requester takes its original accepted delivery
only after its request terminal and signed response, provisions and activates
the exact endpoint without a replacement deadline. The verified MMP local and remote certificate
must match the current enrolled Fabric grant member, serial and epoch, even
when the same principal key was used for a renewed certificate. The signed
outbound request is checked against the post-build signer clock without
changing its original monotonic start. Both sides use the same
explicit activation API; it is not an authentication or remote receipt.
One bounded requester and responder transaction per controller, no automatic
retry or new poll owner. Handed-off endpoint handles are application-owned;
stop seals and cancels unclaimed operations, retaining native terminal
contexts until quiescent. Endpoint registry, Authority and Store remain
borrowed. The existing MMP test now also uses real certified Fabric owners
with the same member/principal certificates as real MMP peers, verifies
local policy rejection before reply, explicit new request, OPEN/ACCEPT/DATA/
WINDOW_UPDATE/CLOSE and exact bytes. MMP uses its existing dedicated runtime
in this integration fixture, not a claimed shared Fabric owner or routed
delivery. Exact-head CI required; no new workflow. Routed reliability, smaller
MTU segmentation, multiple concurrent ticket requests per controller and
daemon/public API integration remain separate gates.

## T1b.3a — ordered MTS1 record segmentation on Direct Delivery

CI #222 passed exact `5ab36f6`. Replace 3/1.0 with the single 3/1.1
fragment format (no dual decoder): magic (4), ticket prefix (16), record
kind (1), reserved zero (3), per-direction record sequence (8), total
body length (4), contiguous offset (4), body fragment. Noise XX/Ticket
and application Stream records are fragmented after encoding/encryption,
never encrypted independently per fragment. Prologue version advances.
The selected path must allow at least 64-byte upper payload, not an entire
INIT. The caller's configured Noise plaintext cap bounds storage independently
of path MTU. One TX record, one native fragment pending, four bounded RX
record slots; ingress checks exact peer/scope/sequence/offset/length and copies
only, no dispatch reentry or allocation from a packet. Owner progress sends
the next fragment after the prior native terminal and revalidates the original
path/grant; logical write completion requires all fragments. Failure after
cipher advancement seals the endpoint; no retransmit, route switch or counter
reuse. Only a complete ordered body reaches the existing Noise and Stream
decoders. Partial data cannot reach application callbacks or advance credit.
The last native terminal remains the actual final/completed fragment, with
separate logical body size and endpoint result. Update the existing real
MMP-to-MTS1 fixture to MTU 256, 1,200 binary bytes in two 600-byte DATA
frames, including segmented Ticket INIT and intermediate pending/offset checks.
Keep the existing direct certificate, replay and grant-retirement test.
CI required. This does not yet qualify out-of-order/lost fragments, routed
end-to-end acknowledgments, retransmission or non-adjacent service grants.

## T1b.3b — bounded reliable record delivery (Direct qualification)

CI #223 passed exact `c02a3c8`. MTS1 now uses protocol 3/1.2 only. Kind 5
is a reassembly receipt: the 40-byte header identifies the original
per-direction sequence and complete body length, offset zero, followed by
the 32-byte BLAKE2b digest of that exact Noise body. Minimum payload is 72.
Receipts rely on Delivery's authenticated final source, exact ticket prefix,
and record digest; they do not attest Noise/Ticket acceptance, Stream
consumption or application commit. A routed provider must guarantee the
same authenticated original source, not an adjacent relay's identity.
One admitted native write per endpoint, one outstanding logical TX body.
Retain original ciphertext/handshake bytes through the matching receipt
and native terminal; missing receipt waits 250 ms after the last fragment
terminal, then resends the exact record, at most four total attempts.
Native failure, expired original grant/ticket/path, or exhausted attempts
closes without counter reuse or path switching. A gap waits for retry;
exact overlapping prefixes are suppressed, conflicting prefixes close;
duplicate completed records only schedule the cached receipt, never decrypt
again. Four bounded receive slots, no packet-driven allocation or new clock
owner. ACK is prioritized outside dispatch. On successful remote Stream
CLOSE/CANCEL, retain an ACK-only drain for at most 2 seconds, bounded by
the original authority/ticket lifetime; no new Stream data during drain.
The last native data-fragment terminal is separate from record receipt
and never overwritten by an ACK write.

The existing real Fabric fixture now drops a real receipt, compares retransmitted
Noise bytes, drops the first of two fragments and delivers the gap, retries
and suppresses an exact duplicate prefix, and then checks the next encrypted
record and relabelled replay rejection. Existing registered Stream and MMP
fixtures verify the original application flow and drain. CI is required;
this checkpoint does not qualify signed multi-hop routing, route-wide
congestion control, dynamic RTO or non-adjacent service grants.

### T1b.3b regression repair

CI #224 failed exact `9c0805d` after compiling Mesh Core/Data: 24/25
CTest targets passed; the certified Fabric/TLS registry case received zero
of 480 expected TLS INIT bytes. The shared before_each opened TLS before
unrelated Fabric fault/retry and two-second ACK drain work; that now
outlives its three-second CNet read deadline. Initialize the TLS pair only
when its actual test is ready to use it, after the Fabric sequence in the
combined case. Stop the TLS message wait on a native terminal instead of
spinning until the unrelated test deadline. Preserve all original cases,
actual receive assertions, production timeout settings and CI stages.
The timing diagnosis is based on source and the failing log; exact-head
native CI must confirm the repair.

## T1b.3c — explicit routed grants and MTS1 data-plane composition

CI #225 passed exact `af703b3`. The single Service Authority grant API
explicitly selects Direct or Routed Delivery. Direct retains live adjacent
membership; Routed retains the exact signed topology/path and current first
hop, scoped to the original Network and enrolled endpoint certificates.
Observed retirement seals the grant; no implicit alternate backend or route.
Routing authorization does not grant service access. Secure endpoint creation
requires the grant's exact backend. MRP native terminal sizes include the
route envelope overhead; retain that original physical terminal and check
its actual size, independently of remote record receipts. The verified MRP
final-destination callback resolves the original Network's current MTS1
registration, not a borrowed registry pointer, and checks final member,
Network and topology identity. Direct ingress cannot address a routed
endpoint. MMP composition takes an explicit data backend. Real routed
Stream qualification and nonadjacent MMP control delivery are distinct gates.

The existing native three-node routing fixture now qualifies the Stream path
using its real bidirectional A-B-C topology, no A-C adjacency, endpoint-only
certificates and explicit service grants. Direct grant and wrong-backend
endpoint admission are rejected. Actual Noise/Ticket handshake, OPEN, two
fragmented 600-byte DATA frames, WINDOW_UPDATE, CLOSE and ACK drain transfer
1,200 bytes; verify original content, no relay application delivery, no
early sender commit before remote receipt, and topology withdrawal retires
both grants. No new workflow. This uses trusted explicit ticket provisioning,
not a claim that MMP itself can reach nonadjacent peers. Exact-head CI required.

## T1b.3d.1 — shared Record carrier (Issue #87)

CI #227 passed exact `eac94ad`. Extract the actual ordered Record carrier
from MTS1 into independent MeshRecord, depending on Mesh Delivery and Core
only. One owner retains the copied original path, exact association
magic/prefix, per-kind bounded body sizes, one TX/four RX slots, native
fragment and ACK terminals, receipt digest, retransmission and duplicate
handling, ACK-only drain and closure. Upper policy is an explicit callback
checked on original owner progress/admission and native terminal. Upper
failure notification seals crypto/Ticket state after carrier closure;
original callback storage stays alive until checked destroy.
MTS1 uses the carrier TX buffer for the original Noise bytes, and borrows
only complete ordered RX bodies before consuming them. It alone owns Noise,
Ticket, keys, authenticated handshake phase and Stream admission. The same
3/1.2 wire layout and timers remain; no second ARQ, legacy aliases, extra
poll owner, or application-specific logic in MeshRecord. This checkpoint
qualifies extraction through the existing loss/duplicate/replay, Direct
MMP-to-Stream and signed three-node routed Stream native fixtures. A future
management association will compose this same carrier, not a new one.
Exact-head CI required.

## T1b.3d.2 — independent MMP Noise association

CI #228 passed exact `3c90ec4`. Management now composes MeshRecord directly
(including Management-only builds), not Stream or a new ARQ. Reserve protocol
4/1.0 (MMA1 Record magic). Trusted local policy provisions a fresh full
association ID and explicitly grants the canonical management scope for the
ordered enrolled endpoints, exact Network/epochs and negotiated feature cap.
The resource digest is that association ID. Application Stream claims cannot
use the reserved management protocol. No incoming packet creates a grant or
association; one provisioned association per Network in this checkpoint.
Noise XX prologue binds the full ID, both certificates' principal/member
identities and epochs/serials, exact scope and chosen backend. The actual
Noise handshake hash is injected into the original MMP Signer/Peer/Dispatcher
HELLO/ACK, never an artificial established session. The existing async
MMP IO token completes only after the original MeshRecord terminal; checked
destroy retains callbacks. Closure revokes only that management grant.
MRP callbacks use verified original source/destination and topology sequence;
relay has no application or management keys. Existing three-node fixture
adds actual MMP handshake, signed ticket-request event and repeated signed
envelope in a new Noise record (replay gate, not Record dedup). No ticket
issuance or discovery integration yet. Exact-head CI required.

## T1b.3d.3 — automatic routed Ticket delivery (Issue #87)

CI #229 passed exact `c7db4d6`. Rename the existing foundation workflow
caption to T1b.3d.3; all actual gates and concurrency remain unchanged.
The service control transaction owns one explicit original authenticated
link (dedicated P2P runtime or management association), never a fallback.
Both reuse the same signed prepare/accept/issue, original request clock,
request ID, peer session/certificate, local grant and connection binding.
Association supplies its actual active dispatcher event, local certificate
and post-build signer clock. Its original MMP write token settles only
after successful MeshRecord receipt/native completion; closed associations
retain callbacks until original native IO drains, including Network retire.
The Stream controller uses explicit local member/principal keys and selected
application backend. It reserves the held receiver before signing a reply,
activates only on successful reply terminal, and revokes/retire on failure.
Closed management links seal unclaimed operations; handed-off Streams retain
their independent data authorization and ownership. No new transaction
state machine or manual ticket provisioning in the positive three-node
fixture. The fixture denies the application request without the separate
grant, then transfers 1200 exact bytes via automatic Request/Issued,
Noise/Ticket, OPEN, DATA, WINDOW_UPDATE and CLOSE, before the existing
signed replay check. Exact-head CI required. Discovery and management
association enrollment automation are separate follow-ups.

### T1b.3d.3 CI correction

CI #231 failed compiling `mesh_mgmt_association.c`: there is no
`MESH_ERR_INVALID_STATE` in the Mesh error contract. Closed-association
settlement returns the existing BUSY status while open or while native IO
is retained. No compatibility error or alias is added.
Set both workflow name and run-name to T1b.3d.3, so GitHub's run list no
longer defaults to the pull-request title for subsequent runs.
The native Management configuration previously left the optional Routing
module disabled (default OFF) and its CTest selection excluded test_mesh_paths.
Explicitly enable Routing in that configuration and include the existing
test_mesh_paths executable: the real routed MMP/automatic Ticket fixture is
compiled and executed alongside the other native Management tests. Earlier
green CI did not by itself qualify the routed Management fixture. The
core/data gate remains independent of Management. No extra workflow or
synthetic test target.

### T1b.3d.3 native fixture dependency correction

CI #232 at `9598594` passed all 25 Core/Data tests. With routed
Management now actually enabled, compiling the combined test_mesh_paths
fixture exposed its direct dependency on the internal ServiceControl /
Runtime / Router headers: `cstl/vec.h` was unavailable because CSTL is
private to the production library. Link the fixture explicitly against the
existing Salts::CNet and CMeta::CSTL SDK targets, matching the existing
native ticket integration fixture. Do not add a header copy, include-path
probe, new production dependency or test exclusion. Preserve both routed
Management CTest admission and the T1b.3d.3 workflow/run caption. Exact-head
CI must now exercise the actual automatic routed Ticket test.

### T1b.3d.3 shared sleep API correction

CI #233 at `e4b4c51` passed all 25 Core/Data targets and reached the
composed Management fixture compile. Its local platform-specific static
sleep_ms definition conflicts with SaltsBase's public
sleep_ms(uint32_t) declaration brought in by the Runtime headers. Remove
the local Win32/POSIX implementation and use the existing SaltsBase
threads/threads.h API in every configuration. The native fixture already
links Salts::Core. No compatibility wrapper or new dependency; no timing
or test selection changes. Exact-head CI required.

## T1b.3d.4a — scoped service publication and verified selection

CI #234 passed exact `4acff1c`, including the actual composed native
Management/Routing test. Preserve the canonical RPC virtual-service
record for that different active service type. Extend the existing service
record codec, verification and publisher with a disjoint SCOPED type:
owner NODE, exact canonical Service Scope, persistent record epoch and
expiry; no DNS, virtual IP or port. Use the same MMP signed envelope,
certificate verification and epoch allocator. Owner/scope-specific DHT
key hashes the complete 112-byte scope so unrelated resources cannot
overwrite one another. RPC cache resolution rejects scoped records.

MeshManagement adds a bounded directory for one exact current Network
epoch. Raw signed record and expected owner/certificate are verified
against the configured trust and current independently enrolled identity.
Expiry retains owner/scope high-water and is bounded by both original
wall expiry and local monotonic remaining lifetime. Exact-scope selection
is deterministic by owner ID; identity revocation/replacement invalidates
cached selection. No service grant, route lease, physical dial address
or association is installed by discovery. A selected target is used by
the existing application Ticket controller; the controller still requires
the separate service grant and actual management association.

Extend the existing real three-node fixture with actual scoped publication
into C's original P2P DHT cache, reading the signed record from that cache
and explicitly handing the bytes to A's verified directory. Wrong signature,
wrong owner, stale epoch and different resource are rejected, and a
discovered target without its application grant still cannot issue a
request. The existing positive automatic MMP/Stream case uses the selected
managed node. This qualifies publication and selection, NOT nonadjacent
DHT dissemination or automatic management association discovery. Those
remain T1b.3d.4b. Existing native workflow caption T1b.3d.4a; no additional
workflow or polling owner.

## T1b.3d.4b — distributed scoped-service lookup

CI #235 passed exact `9d337a2`. The P2P DHT exposes one nonblocking GET
owner with a copied key, original lookup ID, absolute monotonic deadline,
read/terminal and cancellation. It uses the existing Kademlia lookup,
cache and response handling; the synchronous GET now composes this same
owner while retaining its original bounded-wait contract. No new thread,
network polling loop or callback from asynchronous GET. Caller progresses
the existing P2P/Fabric owner and destroys the query before owner teardown.

The catalog borrows its exact Fabric Network and underlay node. A query
by full scope snapshots up to 64 independently enrolled remote identities,
including their original issuer-signed certificates; sorts candidates by
managed node ID; and uses one DHT lookup at a time. Only a verified live
catalog hit or the exact owner/scope signed record may satisfy the query.
Invalid, stale or timed-out responses fail explicitly. Candidate exhaustion
is NOT_FOUND. Query cancellation destroys only its original DHT lookup.
Discovery never creates an enrollment, management association, grant,
or physical dial address.

The existing A-B-C fixture now publishes C's scoped record via the real
DHT PUT to B, asserts A's cache miss, cancels an independent query, then
runs the scope-only query on A while polling the three existing Fabric
owners. A's actual DHT GET result enters the catalog without fixture
injection, and the selected member drives the existing automatic Ticket
and 1200-byte Stream path. Signature/owner/scope/replay and separate grant
negative cases remain. This is owner-key lookup over a bounded enrolled
candidate set, not arbitrary global indexing or automatic management
association enrollment. CI caption/run-name T1b.3d.4b; exact-head gate
required.

## T1b.3d.4c — discover, open authorized management association, then Stream

CI #236 passed exact `6cfc8e5`. Replace the manually shared association
ID in the management service grant with a canonical admission-policy scope
for the exact ordered enrolled pair, Network/policy generation, backend
and permitted MMP features. The existing Service Authority still grants
that scope explicitly on each endpoint; this is not an application grant.
Management 4/1.1 binds a fresh 128-bit association demux ID into its domain-
separated Noise XX prologue alongside the original identities, epochs,
serials and scope. Local MMP connection/session IDs are independently
generated at open. The original single-use registered owner starts IDLE.
The initiator explicitly opens against the selected managed node, which
must match the independently granted remote principal. The responder
does not allocate a Record or Noise session until the exact authenticated
source sends a complete canonical sequence-one Noise XX first flight.
Only one bounded 72-byte candidate is copied in ingress. The original
Fabric progress revalidates grant, route and topology, creates the shared
Record and Noise objects and ingests the saved bytes. No new protocol
registry, bootstrap ARQ, listener thread or grant created by a packet.
Close revokes the original management admission grant; the idle or active
owner cannot automatically reopen and must be destroyed before replacement.

The actual A-B-C fixture now performs signed DHT service discovery before
either management Noise session exists. It verifies both owners remain
IDLE, rejects a wrong target and responder-originated open, then opens
only A using the selected Node ID. C automatically learns the fresh ID
through MeshRouting; both establish real Noise / MMP, share transcript
and association ID but have separate local connection IDs. The existing
automatic Ticket and exact 1200-byte Stream plus replay gates follow.
Explicit preauthorization of one ordered pair and one single-use owner
per Network remains required. This is not unrestricted auto-enrollment,
a multiple-association registry, or a global discovery permission.
Actions name and run-name: T1b.3d.4c. Exact-head CI required.

## T1b.3d.5 — Management Association Registry

CI #237 passed exact `ba0db3c`. Replace the per-association MMA1 Fabric
registration with one bounded registry per exact Network, with one
Authority and a fixed capacity up to 64 slots. Each slot keeps its
independent grant, backend, original delivery path, Noise handshake,
Record carrier, MMP signer/dispatcher, deadlines and retained send
terminal. A stable slot pointer is borrowed through checked release.
No new wire protocol or record layout; demux uses exact authenticated
source, delivery mode and active random association ID. Since the
initial flight has no policy selector, at most one retained association
per remote member is admitted, including closed slots not yet released.
Duplicates and exhaustion never consume a second grant. Ingress only
copies the original bounded first record; each existing Fabric progress
turn advances each admitted child at most once with rotating first slot.
The original shared send budget remains authoritative. No cross-slot
reentrant mutation from a management event or terminal callback.

Closing a child revokes only its own management grant and seals its
record; checked destroy retains original native callback storage until
settled, then releases only that slot. Network retirement closes all
children without freeing application-borrowed objects. Registry destroy
returns BUSY until every child has been released; then unregisters the
single protocol. No compatibility registration or duplicate owner loop.

The actual A-B-C native fixture retains scoped discovery to C, admits
a distinct independently certified B on A's same registry, opens A-B
and A-C concurrently, and checks distinct Noise transcripts, association
IDs and verified remote principals. One signed A-B request overlaps
the existing A-C automatic ticket and exact 1200-byte Stream. Both
dispatchers receive only their intended requests. Closing and releasing
A-B leaves A-C established and its grant current; B's role as a
destination is separate from its later opaque transit-only forwarding.
Duplicate admission and registry-destroy BUSY are checked. Existing
signed MMP replay and topology revocation gates remain. Actual
multiple associations to the same remote member and automatic pool
replenishment are not supported by this checkpoint. Actions name and
run-name T1b.3d.5. Exact-head CI required.

### T1b.3d.5 — shared Fabric send-budget scheduling correction

CI #238 at `4a58c91` built both native configurations, passed 25/25
Core/Data targets and 21/22 Management targets. The dual-association
fixture failed at test_mesh_paths.c:4030 with RESOURCE_EXHAUSTED during
concurrent establishment. B deliberately has one native send slot and
is both a routed destination and a transit forwarder. Record Carrier
previously attempted immediate native admission even when the shared
Fabric budget was zero. It now checks the existing owner-local budget
before each fragment and receipt ACK. Zero capacity leaves the original
bounded logical record or dirty ACK pending, without re-encryption,
sequence advance, extra retry, or native terminal ownership. Pending now
includes an unsent receipt so upper Noise/MMP/Stream progress cannot
consume a record or submit a new write before its ACK is admitted.
Actual Delivery send/terminal failures, grant/path failures, deadlines
and retry limits remain fail-closed. Preserve B's one-slot limit and
all concurrent acceptance checks; split the two side-result assertions
for unambiguous failure locations. No new workflow or polling loop.
Exact-head native CI required.

## T1b.3d.6 — concurrent service-control transactions

CI #239 passed exact `3cf2b8a`. Replace the singleton high-level Stream
controller with a bounded stable transaction registry (up to 64 slots
per explicit control link). The existing low-level requester/reply
state machines, signed MMP codec, ticket store and Endpoint Registry
remain the only implementations. Caller identifies a transaction by
direction, Stream ID, epoch and admission generation; incoming ISSUED
is dispatched by the actual signed request correlation and original
connection ID, not arrival order. No grant or session can be replaced
when queued. Request submission snapshots the verified current target
connection, exact application grant generation and original monotonic
deadline. A later native admission uses only remaining TTL and checks
the original grant before sending; no retry after a rejected admission.
One new management write per progress turn, rotating slots, scheduled
against the original direct Runtime or Association's send terminal.
Replies preserve their original responder ticket and connection;
application receiver selection and held endpoint provision occur before
actual reply admission outside the verified callback. Cancellation,
link close and timeout invalidate only affected unclaimed tickets and
endpoints, retaining stable callback slots until checked take or stop.
Handed-off Streams remain independently owned by Endpoint Registry.

Migrate direct native ticket fixtures to keyed query/take. Extend the
actual A-C routed fixture to two independently granted exact resources,
two simultaneous requester slots, queued second write, duplicate and
capacity rejection, two correlated replies, two separate endpoint pairs
and interleaved OPEN/DATA/WINDOW_UPDATE/CLOSE carrying distinct exact
1200-byte payloads. The unrelated A-B management association remains
isolated, as do the existing unauthorized and signed replay gates.
No additional workflow, owner, wire format or retries. Actions name
and run-name T1b.3d.6. Exact-head CI required.

### T1b.3d.6 acceptance refinement

The keyed incoming query may return NOT_FOUND before the verified request
arrives; the direct fixture treats that exact absence as EMPTY during
polling, while actual take and terminal assertions still require admission.
Preserve the association's original terminal error (or explicit stale
connection) when sealing unclaimed operations, rather than replacing every
failure with CLOSED. Extend the same routed fixture to cancel only its
queued second slot while the first native terminal remains retained, then
revoke/regrant the queued scope and verify its original generation fences
native admission. A new explicit request is required before the second
successful data stream. No change to production timeouts or capacity.

## T1b.3d.7a — service lifecycle and management replacement

CI #241 passed exact `d8dfdb1`. The association now has an exclusive
checked control-owner borrow, requiring the same Network and Authority.
Checked association destruction returns BUSY without closing it while a
controller borrows it; close itself seals the association and revokes its
management grant. Controller stop drains every original native terminal
before releasing that borrow. No per-stream management reference remains
after endpoint handoff. One common transaction lifecycle fence checks
the original connection, original exact application grant generation
and original monotonic deadline at progress and handoff, including
queued or awaiting-response work. Incoming slots retain their verified
grant and ticket expiry; accepted outgoing tickets tighten the deadline.
Closed unclaimed endpoints are retired by progress rather than requiring
a take call. No replacement connection or regrant revives an old slot.

Extend the existing real A-B-C fixture: take both activated Stream pairs,
send the first 600 bytes on each, then close the management association
while a new request owns its native continuation. Seal/stop both control
registries, release the original management association, verify both
separate application grants remain current and finish both distinct
1200-byte streams (including graceful CLOSE) with no management
association. Explicitly grant and create a fresh management lifetime in
the same registry; require different transcript and demux ID. Establish a
third application stream on a recycled endpoint slot, revoke its own
grant while management remains established, reject DATA, and verify
regrant cannot revive the original closed endpoint. Keep the original
DHT discovery, dual management association, duplicate, capacity,
cancellation, signed replay and topology withdrawal gates. No new wire
kind, workflow, timeout relaxation or parallel owner. Cancellation is
local: a signed remote cancel/result protocol and automatic policy-based
reopening remain separate future work. Actions name/run-name T1b.3d.7a.
Exact-head native CI required.

## T1b.3d.7b — signed remote cancellation and terminal results

CI #242 passed exact `efd7e88`. Extend the existing STREAM_TICKET MMP
feature with CANCEL (0x52) and TERMINAL (0x53). Both have one canonical
25-byte TLV payload: original signed request message ID and one
disposition byte (zero only for CANCEL). The result codes distinguish
CANCELLED, DENIED, EXPIRED, NOT_OWNED, CAPACITY and FAILED. No new
transport, retry path, compatibility shim or independent signer.
Actual verified event, certified NODE, exact original connection and
request correlation gate every mutation. The existing runtime/association
send function owns the original native write terminal. Request ID is
retained independently of the low-level ticket's consumed pending state.

Explicit cancellation of a signed outgoing transaction seals the local
unclaimed endpoint and schedules one CANCEL after original IO and local
cleanup settle. A separate bounded 5-second lifecycle deadline does not
extend service or ticket lifetime. Responder invalidates its exact
ticket and closes/releases its still-unclaimed endpoint; TERMINAL is
admitted only after actual cleanup and original reply terminal settle.
Responder-side denial and other admitted failures send a signed terminal
result instead of leaving the requester waiting for its service timeout.
Cancellation of unsent work is local only. If no unclaimed original
transaction remains, a bounded notice-only slot reports NOT_OWNED, never
revokes a handed-off endpoint. If no slot is available, report local
resource exhaustion; remote observes its bounded timeout, not fabricated
confirmation. No additional unbounded rejection queue. Native receipt
is distinct from a signed remote result; query and checked take retain
the original continuation through terminal, and stop abandons unsent
notices/waits but never frees an admitted callback early.

The direct fixture requires a signed DENIED result for receiver policy
rejection. The existing routed three-node lifecycle fixture cancels a
real issued unclaimed transaction, checks BUSY before the remote signed
confirmation and verifies the exact remote ticket's authorization is
invalidated and both local endpoint slots can be reused. Preserve all
existing positive data, regrant, management replacement and replay
acceptance. Remote cancellation of already handed-off streams is not
part of the service-control protocol. Actions name/run-name T1b.3d.7b.
Exact-head CI required.

### T1b.3d.7b — separate application sink lifetimes

CI #243 at `5b5c4b7` compiled both native configurations and passed
25/25 Core/Data targets and 21/22 Management targets (42/43 cases in
`test_mesh_paths`). The signed CANCELLED result, checked local/remote
take and invalidated ticket authorization assertions passed before the
failure at line 4000. The application sink still held the previous
lifetime's verified 1200-byte payload. Reset that sink after the old
endpoints have been released and before starting the cancelled lifetime;
keep the original exact payload checks and require zero OPEN, CLOSE and
DATA callbacks for the cancelled lifetime. Derive the next stream epoch
explicitly from the cancelled epoch rather than incrementing twice.
No production protocol, timeout, capacity, or test selection changes.
The later same-registry replacement and revocation gates still require
exact-head CI acceptance. Retain T1b.3d.7b workflow/run caption.

## T1b.3d.7c — reusable trusted management admission policy

CI #244 passed exact `8a425a5`. A Network Association Registry now owns
one bounded local admission-policy set (same capacity as association
slots). The trusted owner installs a canonical management-only claim,
explicit backend, original ordered enrolled identities/member IDs and
certificate epochs/serials, and monotonic expiry. No grant is allocated
by install. The policy generation is an owner-local monotonic identifier,
never a credential on the wire. The association config references that
policy only, rather than carrying duplicate claim/backend/role inputs.
The Registry determines local initiator role from the enrolled Fabric
member. Explicit create checks policy, current exact enrollment and
Network epoch, deadline and capacity, and both local keys before asking
the existing Service Authority for a fresh generation and live route.
No existing external grant is adopted. Closing a child revokes only its
own session grant, not the reusable policy. Policy revoke seals only its
associated child immediately and denies future creation. Expired or
replaced certificate lifetimes cannot inherit the prior policy; reinstall
requires trusted owner action. No automatic re-dial, retry, or wire-created
policy. No new wire protocol, and no change to independent application
service grants or handed-off Stream lifetimes.

Extend the real A-B-C fixture: installation itself grants nothing, wrong
local key grants nothing, duplicate policies and application scope reject,
existing A-C management close/re-establishment uses the same policy but
new authority generation, association ID and Noise transcript. Revoke
A-B policy during its live association; verify A-C unaffected, stale
policy cannot create, and a new policy cannot survive same-key B certificate
renewal. Retain original scoped discovery, remote cancellation, two-stream
payload, regrant, signed replay and topology revocation gates. Policy and
association capacity remain bounded; expired/revoked enrollment policies
require explicit removal, not silent eviction. Actions name/run-name
T1b.3d.7c. Exact-head CI required.

## T1b.3d.8a — Unified Service Access acquisition owner

CI #246 passed exact `d51579d`. MeshServiceControl now includes a real
single-acquisition composition owner. Trusted composition supplies the
existing Association Registry, Authority, explicit data backend, Ticket
Store, Endpoint Registry, signer and receiver policy. Client start takes
only the full Service Scope/request and sender configuration; it drives
one original catalog DHT query, selects the already installed matching
management policy, independently checks the application grant and
publisher's enrolled identity, then creates and opens the actual
association and exclusive Stream Control registry. Responder listen is
an explicit trusted policy operation; no wire-created policy or grant.
One request deadline covers discovery, handshake and ticket acquisition.
The exact selected announcement and original application generation must
remain current until ticket submission. No alternate candidate, endpoint,
connection or grant fallback. The existing ticket controller owns actual
signed request, terminal/cancel and endpoint handoff. Owner progress never
polls Fabric. Checked destroy cancels discovery and closes/drains the
original control link, not handed-off endpoints. This checkpoint is a
single acquisition/association owner, not a multi-target session pool.
The receiver's incoming key names its existing verified transaction.
Actions name/run-name T1b.3d.8a; exact-head CI required.

The composed A-B-C fixture uses two fresh scoped advertisements in the
real relay DHT cache, verifies the requester cache misses, and first
rejects a discovered resource lacking its independent app grant before
creating any local management grant. The second scope is authorized by
the trusted owner on both endpoints. The responder listens under its
already installed policy; the requester starts with scope/Stream only.
Acquire/accept the real activated endpoints, send and close an exact
1200-byte Stream, then withdraw transit and verify the live management
association and application grant are retired. Original replay and
lifecycle checks remain. The existing controller start now receives an
absolute monotonic deadline rather than resampling a relative TTL at
handoff from discovery; migrate all existing callers. The new owner
reports the last authenticated event's controller result. No separate
CI or data-plane protocol was introduced.

## T1b.3d.8b — bounded multi-target Service Access Pool

CI #247 passed exact `5423191`. Replace the single-acquisition owner,
not a compatibility facade: the same MeshServiceControl composition
now owns one shared catalog, a bounded request vector and a bounded
stable peer vector. The original DHT lookup is serialized across
queued requests; each retains the original submission deadline. A
selected exact current announcement and independent application grant
must pass before selecting or creating a management association. Reuse
only the same managed NODE, installed policy generation and current
management grant. No alternate target, silent eviction, or redial.
Every peer holds its own real Association and exclusive Service
Control registry; each original verified callback addresses that stable
peer slot. The local request key includes Stream ID, epoch and admission
generation. Query, cancellation and take address only that key. Incoming
accept includes remote NODE to disambiguate equal keys across peers.
Taking a request consumes only its slot, leaving the peer available for
further explicit requests. Cancellation never closes a shared peer.
Explicit peer release requires all referenced outgoing slots consumed,
seals unclaimed incoming work and drains the original owners before
freeing that peer. Pool destroy drains all retained peers and the one
DHT query, while application-owned endpoint handles remain independent.
The pool retains its trusted signer configuration until destruction for
new explicit associations. No additional network owner or wire kind.
Actions name/run-name T1b.3d.8b. Exact-head CI required.

The actual A-B-C fixture now reinstalls policy for B's renewed identity,
rejects a discovered scope with no app grant, then submits three real
requests (C twice and B once) to one pool. Verify bounded queue capacity,
duplicate rejection and cancellation of a queued request. Both C
acquisitions must share one association ID and generation; B must have
its own. Release while referenced is BUSY. After handoff, revoke/release
only B's management peer and transmit three distinct interleaved 1200-byte
streams, including graceful CLOSE, while C retains its association.
Finally withdraw signed transit and verify C grants retire. The A
authority has room for two management plus three application grants;
B's one native send-slot limit and existing acceptance gates remain.

### T1b.3d.8b — qualify B as both local Stream destination and transit

CI #248 at `e6c95ce` compiled both native configurations and passed
25/25 Core/Data targets and 21/22 Management targets. The composed
three-node regression reported MESH_ERR_TIMEOUT at the shared endpoint
query assertion (test_mesh_paths.c:3552). Source inspection found the
actual topology fixture still registered only the first routing endpoint
(MMA1) on B, inherited from the earlier management-only destination
checkpoint. The pool now requests a real local MTS1 destination on B as
well as A-C transit. Register both explicit endpoint descriptors on all
three nodes for the composed management fixture; preserve the separate
pure-relay Stream fixture and B's one-slot Fabric capacity. MRP admits
local destinations only through their registered endpoint callbacks, so
without MTS1 B cannot acknowledge the corresponding Noise Record. No
production retry, queue, timeout, authorization or protocol change.
Keep all three acquisition and exact payload assertions; exact-head CI
must confirm the complete regression. Workflow/run name T1b.3d.8b.


## T1b.3d.8c — Service Access Capacity and Lifecycle Management

CI #249 passed exact `a118809` (three real streams, B transit and local
destination). Access capacity remains explicit and bounded. A live peer
can only be reclaimed when both its access requests and its control
transactions are absent: incoming unclaimed endpoints and notice-only
native continuations count as occupied. BUSY does not seal an active
peer. Closing/closed peers retain their original storage through checked
stop and destroy; a closed peer can retire unclaimed incoming state.
Failed open seals the exact failed peer instead of retaining a reusable
IDLE lifetime. No implicit eviction, reconnect, alternate destination,
new background poll, or new transport implementation.

Extend the existing real A-B-C fixture rather than adding a new CI
target. Take B first, leaving C's two control slots retained; explicitly
reject a third C transaction with RESOURCE_EXHAUSTED and consume only
that failed acquisition. A responder with unclaimed inbound transactions
must reject release without closing the association. Preserve all three
original payload and revocation assertions. After original transfers,
explicitly reclaim both C management owners, observe old management
grant removal and intact application grants, listen and re-submit the
previously rejected key. Require a fresh association ID and management
grant generation under the original policy, then transfer and close
another actual 1200-byte stream. Withdraw transit as before. No
association-capacity policy changes or new tests outside the existing
fixture. Workflow/run name T1b.3d.8c; exact-head native CI required.


## T1b.3d.8d — Association pool capacity

CI #250 passed exact `658b1c5`: Core/Data 25/25, Management 22/22,
Compute 7/7, installed SDK 39/39, sanitizer groups 3/3, 25/25 and 3/3.
Extend the same real routed fixture with a one-slot requester and
two already installed independently authorized policies. Establish C
by the actual DHT/Noise/MMP path, cancel the acquisition before the
signed ticket is submitted and consume the request. Its now-idle peer
still owns the only Access slot. B is independently authorized and
listening; discovery of B must fail RESOURCE_EXHAUSTED with no B
association or management grant created and no eviction or mutation
of C's management grant/association. Explicitly release C on both
owners, then submit B again. Observe the independently established
B association and new grant; reclaim it explicitly. Recreate the
fixture's two-slot Access composition and preserve the full original
three-concurrent-stream and fourth-reacquired-stream payload gates.
No new production API, polling owner, auto-eviction, retry, test
executable or resize feature. This qualifies existing capacity
semantics, not new transport behavior. Workflow/run name T1b.3d.8d.
Exact-head CI required.


## T1b.3d.8e — Association expiration and in-flight lifecycle

CI #251 passed exact `194518e`. Qualify the existing terminal ownership
contract in the same real routed A-B-C fixture. Submit a separate signed
B ticket request until the original logical write is admitted and its
native completion is pending. Revoke both exact management policies
before further remote progress. The retained Access acquisition must
fail UNAUTHORIZED on its original association; release stays BUSY until
take consumes the native-drained terminal, without transferring an
endpoint. Independent application grants remain unchanged. Reclaim both
owners and explicitly reinstall their policies.

Use the ordinary 50 ms association TTL on a temporary requester
composition. Observe CONNECTING, pause progress until its association
deadline elapses, and require TIMEOUT before ticket submission. A new
request while the expired peer remains retained must return its original
terminal rather than redial. Consume requests, reclaim both peers,
restore normal TTL and the two-slot pool, and retain the complete
existing three-stream plus reacquisition payload and topology withdrawal
gates. No new production API, clock hook, retry, fallback, CI executable
or replacement state machine. This is a native regression for existing
production paths. Workflow/run name T1b.3d.8e; exact-head CI required.


## T1b.3d.8f — Application Stream session on Service Access handles

CI #252 passed exact `618433f`. The existing acquired endpoint handle
is the application session lifetime. Replace the raw endpoint frame-send
API with typed open_stream, write, finish and cancel_stream operations
on that same handle. Stream ID, epoch, next sequence and committed offset
come only from the original endpoint's sender session. Canonical OPEN
and terminal metadata encode beside the existing schema decoder. Use
the same codec, preparation, authorization, peer window and original
Record/native terminal; no second state, transport, compatibility alias
or polling owner. Local close remains distinct from graceful CLOSE and
signed transport CANCEL. A write admits exactly the provided bytes; no
application buffer, auto-retry, automatic fragmentation of application
writes or false completion. Query still supplies actual committed offset,
credit, pending and terminal state.

Migrate the existing direct-provisioned routed Stream, automatic ticket
and unified Service Access native fixtures to the typed operations.
Verify actual OPEN metadata at the receiver, over-credit rejection,
premature finish rejection and BUSY without offset/sequence advancement.
Retain all previous real transfers and revocation gates. This is the
first application-facing Stream session surface, not a File, VPN, Media,
Compute, message or datagram service implementation. Workflow/run name
T1b.3d.8f; exact-head native CI required.


### T1b.3d.8f — Direct/CNet native caller migration correction

CI #253 failed compiling `test_mesh_stream_cnet_registry.c:464` against
the intentionally removed raw endpoint send API. Migrate its five
call sites to typed open_stream/write/finish. Preserve held responder
activation, BUSY before activation, original pending write and
committed offset, over-credit rejection, three 4-byte writes, graceful
CLOSE, exact payload, consumed ticket and stale handle assertions.
Do not restore the retired API or add a compatibility wrapper.
No production implementation or CI topology change. Retain workflow
name and run-name T1b.3d.8f. Exact-head native CI required.


### T1b.3d.8f — Management Ticket native caller migration correction

CI #254 passed Core/Data 25/25, including the migrated Direct/CNet
registry fixture, and failed compiling the remaining old endpoint send
calls in `test_mesh_stream_mgmt_ticket.c:558`. Migrate all four calls to
the typed stream operations. Preserve the real MMP ticket authorization,
held endpoint handoff, MTU 256 / four-fragment DATA record, pending
terminal and committed-offset checks, exact 1200-byte payload, graceful
CLOSE and resource release. No compatibility API, production change or
new CI target. Keep T1b.3d.8f workflow/run name; require exact-head CI.


## T1b.3d.9a — Object service application composition

Use the existing acquired Stream endpoint API for a CID-scoped M3
chunk import defined in mesh-service-v1.md. No change to Mesh Routing,
MTS1 framing, Stream session or ticket format. The real three-node
fixture now exercises two Media streams and an independent Object
chunk on B through the same Access pool. Native Object/Management
composition uses the existing workflow and test_mesh_paths target.
Actions name/run-name T1b.3d.9a; exact-head CI required.


## T1b.3d.9b — Local Object commit evidence and negative native paths

Reuse M3RCPT1 at the Object boundary. Qualify real CANCEL and incorrect
CID bytes over acquired endpoints before successful import; test
local signed receipt issuance only after original CAS completion.
No changes to generic Transport, Record or Routing. Receipt delivery
over a separately authorized application path is not yet implemented.
Workflow/run name T1b.3d.9b; exact-head native CI required.


## T1b.3d.9c — reverse Object receipt Stream

No new Transport semantics. A separate explicitly authorized reverse
Service Access acquisition delivers signed receipt bytes through the
existing OPEN/DATA/CLOSE path. The original sender's Object receiver
verifies the exact signer and original request before exposing evidence.
The native fixture exercises corrupted then valid remote receipts,
while preserving independent C management and Media gates.


## T1b.3d.9d — Multi-chunk Object composition

Manifest and missing chunks use the existing CID-scoped application
Stream. Object completion is the original verified CAS snapshot, not
a Record or per-chunk transfer terminal. Preserve all prior concurrent
Media, cancellation and reverse receipt gates. No wire change.


## T1b.3d.9e — Application-owned Object transfer scheduling

MeshObject owns manifest/CAS progress and whole-object verification.
The existing Service Access/Stream owners handle actual transfers;
the task accepts one explicitly admitted child terminal at a time and
rechecks the local CAS before advancing. Cancellation drains the child.
Resume rebuilds the missing plan from persisted CIDs without retaining
the original cursor or network lifetime. No Transport changes.


## T1b.3d.9f — Object CID source-side driver

The application sender now drives a real Access request and its exact
handed-off endpoint through existing OPEN/DATA/CLOSE/CANCEL primitives.
Its bounded CAS buffer and original endpoint remain owned until checked
terminal release. The scheduler's local CAS verification and remote
signed receipt semantics remain separate from sender delivery. No
generic Transport, Management or Routing change.


## T1b.3d.9g — Object Pull over existing Stream

The remote missing-CID request is an Object-layer message, carried on
the same authenticated Service Access path as ordinary bytes. The
source checks the original separate data and request authorizations
before returning the exact decoded data request. A separate ordinary
CID response endpoint moves CAS data. No MTS1, Routing or MMP change.


## T1b.3d.9h — Object client lifecycle

The application client owns request transmission and exact incoming
response handoff, seals on failure/cancellation and reports the local
CAS/Stream terminal to its scheduler once. The source starts a response
only from the original authenticated request and unchanged data grant.
No new wire frame or transport owner; the trusted owner still arranges
the explicit management direction barrier.


## T1b.3d.9i — Object application failure terminal

Reuse the accepted CID response Stream and its existing authenticated
CANCEL reason for an explicit source CAS error. No DATA is admitted on
that path. Only the Object service interprets these reason values;
generic Stream/Record/Management/Routing semantics are unchanged.
Actual missing and corrupt source paths qualify scheduler error
propagation before any successful destination publication. Original
authorization is mandatory even for a failure terminal.


## T1b.3d.9j — Object lifetime fences

Application import pins the original grant and deadline at the receive
callback itself, independent of client polling order. Pull source
response pins its original grant across queued acquisition and sends.
A fresh grant is not a continuation of the old task. Actual request
barrier regrant and no-response deadline are qualified in the existing
native fixture. No transport wire change.


## T1b.3d.9k — Actual END / CLOSE boundary

The native fixture proves that the original authenticated endpoint
cannot admit CLOSE after grant replacement, and that a genuine late
CLOSE with live transport grants is rejected at the Object application
callback before CAS publication, independently of client progress.
No transport wire or production API change.


## T1b.3d.9l — Storage terminal is separate from Record ACK

A complete authenticated Stream may still fail local CAS publication.
Preserve actual importer IO/COMMIT_UNKNOWN in the Object scheduler,
not as a successful delivery. Test real staging and destination-parent
fsync errors on Linux without changing Transport wire or production
storage code. The ambiguous owner is fenced until explicit reconciliation.


## T1b.3d.9m — Single formal Object transfer path

Remove the obsolete unbuilt swarm downloader and its old resolver
composition. Namespace lookup is an independent metadata contract,
not an alternative transfer engine. Use the qualified Object
Scheduler / Pull Client / Chunk Stream Sender / CAS for actual
Object transfer; dormant gateway and repair integrations are a
separate migration, not automatic compatibility consumers.


## T1b.3d.9n — Source-side Object owner

A single source owner accepts and drains the original request, then
starts the existing authenticated CID response from the verified
decoded request under its original data grant. Explicit trusted
management direction change remains outside the Object service.
No new Transport frame or network progress loop.


## T1b.3d.9o — Bounded Object service ownership

The source registry owns stable bounded request slots and drives
the existing Pull state machine, using original Access/Endpoint
owners. Same-peer request concurrency, exact key dispatch,
capacity, terminal retention, cancellation isolation and stale
slot handles are exercised on the existing native fixture.
No new transport protocol.


## T1b.3d.9p — Concurrent distinct-peer data endpoints

The existing three-node native fixture now provisions two distinct
certified Object clients on one source registry and requires two
simultaneously acquired real response endpoints before DATA begins.
One path is routed through the relay, the other serves the relay's
own client. Destination CAS and scheduler completion remain
independent. Directional policies remain explicit and owner-local.
No change to the Transport wire.


## T1b.3d.9q — Multi-peer terminal isolation

Exercise distinct peer cancellation, grant replacement and Linux
destination staging fsync failure during concurrent actual Object
responses. The healthy routed peer retains its original grants,
independent credit and verified CAS completion. No shared transport
shutdown, retry, or protocol change.


## T1b.3d.9r — Object application admission boundary

A missing CID is only a plan until the trusted application
admits its real Pull child. Explicit NEED_REQUEST and WAITING
states distinguish policy from transport ownership. Admission
errors and cancellation before admission do not retain a native
borrower; an admitted child still requires checked terminal
drain. No Transport protocol change.

## T1b.3d.9s — Object response selection

The receiving Object registry selects a stable importer through
the existing Service Access callback using the original source
node and complete Stream acquisition key. Each selected importer
remains live through the original endpoint drain. Two concurrent
responses can share a peer, CID and CAS while keeping separate
application terminals and receipts. The trusted owner arranges
the management policy directions and reuses the existing Stream
and Transport contracts.

## T1b.3d.10u — Routed ticket admission

The regression checks ticket admission with two live management associations,
A–B and A–C. With a routed Stream grant for C, the A–C controller returns
`MESH_ERR_NOT_FOUND` for B's managed node ID and `MESH_ERR_UNAUTHORIZED`
for a different policy epoch or a direct data path. The requester reclaims
each failed slot with no outstanding native write or endpoint. On the same
association, the original scope and routed path then carry two independently
ticketed Streams of 1,200 bytes each. The signed ticket exchange also checks
two requests with identical scope and grant. The reply is accepted only
for the request message ID it carries.
