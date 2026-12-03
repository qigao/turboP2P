# Mesh Service Protocol (MSP) — v1 design draft

Status: service/session admission above [Transport](mesh-transport-v1.md) and [Fabric](mesh-fabric-v1.md), with optional [Management](mesh-management-v1.md) control-plane provisioning. Current B3a–B3c.1 implementations are qualified in isolation through CI #197, not a complete shared-Fabric application data path.

## Addressing and authority

A service address is Fabric/Network UID + destination member ID + Service ID + application Protocol ID/version. Endpoint principals are explicit verified identities. The same service may run in multiple Networks with independent grants. Capability bits are interpreted only by that service; transport feature flags and MMP roles do not grant permission. A grant binds exact resource digest, both endpoint node/principal identities, network generation and policy epoch. A service-wide resource is an explicit scope, never an ambient wildcard. Local admission also checks live member binding lifetime and local policy. A service owner cannot register a peer's self-request as a grant.

Reuse the current canonical 112-byte service scope (16-byte Network UID, 32-byte service ID, 32-bit protocol ID, 16-bit major/minor, 64-bit network generation, policy epoch and capability mask, 32-byte resource digest). Fabric ID and ordered endpoint identities are bound by the ticket/handshake. Distinct MMP managed IDs and Fabric peer keys require verified certificate-based mapping to the same live adjacency; no equality assumption. Service Authority is local policy enforcement, not a network protocol. No separate network owner.

## Control and data

Service discovery records express reachability, not permissions. Ticket request/issue may be carried by authenticated MMP when present, or a future explicit Service-control profile using Fabric/Transport without a management daemon. One canonical issuance/acceptance authority and signed scope; do not create two implementations. Already provisioned grants and tickets do not need a management round-trip for data. Requests are correlated, session-bound, bounded, single-use; local and remote monotonic clocks remain independent. Grant revoke/regrant, identity replacement, Network detach or snapshot advance cannot revive old tickets. Service admission binds the transport's negotiated limits and profile to the service contract; arbitrary Payload cannot redefine it.

MSP supplies service registration, scoped open, message/datagram/stream send/receive and explicit close/revocation. Actual application payloads are opaque to Fabric, Routing and generic Transport. Each application has its own schema and completion semantics: VPN virtual IPv4/IPv6 and route policy; File/Object CID/manifest/chunk/resume; Compute Task/Result and sandbox capabilities; Media frame/index/range. Do not put CAS format, Wasm ABI, media class, or VPN IP parsing into a generic layer. Keep signed RESULT/receipt and manifest validation while moving bulk artifact bytes off MMP.

## Acceptance

S1: integrate certified transport/Fabric membership mapping, real shared Fabric, existing scoped Service Authority and actual native Stream data with both allowed and denied resource scopes. Same P2P owner carries two Networks and independent services. MMP is optional for data and cannot grant by feature negotiation. S2: extract existing P2P file and MMP artifact byte paths into File/Object service, migrate callers directly; retain authenticated durable checkpoint, exact signed result/CID and actual reconnect tests. S3: VPN, Compute, Media and other services adopt the same explicit interface. No claim of an application-complete product until native combination is qualified.

## T1a.1 — explicit local member binding

The single Service Authority grant operation now requires the trusted owner to provide actual ordered Fabric member IDs separately from the managed node IDs/principal keys in the service claim, and the exclusive validity bound of the identity mapping. The grant copies that mapping, exact scope and original adjacent member generation. Data-time checks do not perform ambient identity lookup or assume equality. Installing a mapping is a trusted policy operation; a caller must establish it through authenticated provisioning/certificates. The current native TLS integration test exercises real provisioned Fabric authorization; automatic MMP certificate-to-member projection, renewal/revocation policy and routed endpoint grants remain subsequent work.

## T1a.2 — certified principals and single grant authority

Replace trusted raw member binding with explicit verified NODE certificate enrollment using the existing MMP certificate encoding and verification, without depending on MMP runtime. The trusted owner configures the mesh and issuer; enrollment stores a bounded owner-local identity record and does not create a service grant. Principal epoch must advance on renewal or replacement; the exact certificate serial/epoch revocation retires all its grants, preserving the epoch high-water. Grant checks certified principal keys, exact resource scope, current Fabric member pair and original adjacent link generation. Explicit service revoke/regrant still gets a new grant generation. MMP administrative roles convey no service permission. Enrollment and revocation high-water are not yet durable or distributed; after restart the trusted policy owner must restore current decisions before authorizing traffic. Certificate distribution via MMP and routed endpoint service grants remain subsequent work.


## T1b.3d.8f — Stream application session surface

Service Access performs scoped discovery and authorized ticket admission;
take/accept hand ownership of the existing activated Endpoint Registry
handle to the application. The handle is not a READY assertion. Observe
the endpoint's actual secure state and peer credit through its query.
On an initiator handle the typed open_stream, write, finish and
cancel_stream operations use the original Stream session's binding,
sequence and offset; applications no longer construct wire frames.
Receiver callbacks observe parsed OPEN metadata and opaque payload;
application acceptance remains distinct from Record receipt. Finish is
the graceful protocol CLOSE after committed END_STREAM; local close
aborts the owner. Release only after original native continuation
settles. No dependence on a live Management Association after handoff,
and no additional Service session registry. Future File/Object, VPN,
Compute and Media integrations should adopt these primitives rather
than introduce another generic transport. This checkpoint covers
unidirectional Stream sessions, not the complete MSP roadmap.


## T1b.3d.9a — CID-scoped chunk transfer

CI #255 passed exact `493e009`. First Object service slice: explicit
push/import of a bounded nonempty immutable CAS chunk. The trusted
application configures its service identity, protocol/version, import
capability 1 and exact resource digest SHA-256("M3-CHUNK-IMPORT-v1" ||
hash-algorithm u8 || size big-endian u64 || CID digest). The binding
constructs a resource, never a grant. Publish/select the scope through
existing Service Access, retain both endpoint principals and the exact
Stream key. The receiver is preconfigured with a single expected CID
and a bounded buffer before admission; a verified ticket selects only
the corresponding receiver. No remote file path, ambient PUT, or
wire-created policy. OPEN is BLOB with exact known size and
application/octet-stream. DATA uses the existing Stream window. Publish
through the original exclusive CAS put operation only on normal CLOSE
after END_STREAM; it verifies the complete expected CID and uses its
existing durable atomic publication. Preserve local storage result,
including COMMIT_UNKNOWN, independently of transport completion.
Cancellation or teardown discards unpublished bytes.

The source reads verified bytes using the existing CAS API, then
writes the acquired Endpoint handle; no duplicate fetch/download
engine. The three-node native fixture interleaves two C Media streams
and one actual B CAS import. Test absence before CLOSE, exact payload
and reopened destination CAS after release, with B management policy
already revoked. No new wire kind, path selection, native poll, generic
session or test executable. Enable Object in the existing management
configuration so the real combination is executed. Object-only builds
retain their independent local CAS; Stream composition is available
when both modules are selected.

This is a one-shot bounded chunk sender/receiver composition, not a
remote pull/fetch API, multi-chunk manifest transfer, signed durable
remote receipt, resume, replication, or full File/Object migration.
The local CAS put is synchronous on its serialized owner in this
slice; disk-worker scheduling is not yet qualified. A Record ACK
cannot be interpreted as a durable remote Object receipt. Exact-head
CI required before progressing.


## T1b.3d.9b — Chunk integrity, cancellation and local durable receipt

CI #256 passed exact `1eb986b`. Reuse the original M3RCPT1 176-byte
signed receipt codec (no new receipt format), remove its dependency on
the legacy Capability/UUID header and use the installed Salts UUID
value type. An importer records the exact verified responder principal
and node, and a request ID derived independently from the complete
canonical Stream claims (domain, Fabric ID, ordered node and principal
identities, scope, Stream ID, epoch and admission generation; SHA-256
truncated to UUIDv8). The complete acquisition key must never be reused.
A successful CAS put records its immutable realtime completion timestamp.
Explicit local receipt issuance requires COMMITTED and the matching
responder private key. No receipt for incomplete, cancelled, corrupt or
unknown-commit imports. Reuse existing codec/signature/binding checks.

Extend the same three-node fixture: first cancel after 600 bytes, then
submit 1200 bytes with one incorrect byte and CLOSE. Both must leave the
CID absent and produce no receipt. Reuse the same independently granted
scope with distinct acquisition epochs, drain each endpoint before
destroying its importer, and preserve the original concurrent successful
CAS/Media transfers. Verify the success receipt canonical round trip,
pinned signer, exact independently derived request binding, wrong epoch
and tampering rejection. This proves local issuance and verification,
NOT remote receipt delivery or crash-durable receipt journaling. The
network sender must not treat a Record ACK as an Object commit.
Existing CAS durability caveats (including deployment directory
durability) remain. No new transport wire kind or CI executable.


## T1b.3d.9c — Authenticated remote receipt delivery

CI #257 passed exact `250734e`. Deliver the existing signed M3RCPT1
bytes as a normal, separate reverse Stream: the original importer is
the new sender, and the original chunk sender is the receiver. Derive
the exact reverse claim from retained original import claims, CID and
the original receipt request ID. Capability 2 is receipt delivery;
the resource digest is SHA-256("M3-CHUNK-RECEIPT-DELIVERY-v1" ||
original request UUID). Neither scope construction nor a valid receipt
grants a reverse connection. Install the reverse management policy
and application grant explicitly on both owners, and publish the
receipt receiver through the existing scoped catalog.

A fixed 176-byte application receiver binds the exact reverse
identities, scope and acquisition key. It accepts only complete
BLOB data with canonical content type and normal CLOSE, decodes the
original receipt, verifies the pinned original store key and checks
original store/CID/request/age binding. Partial, cancelled or failed
delivery exposes no verified receipt. This does not require a new
Transport frame, ACK type or background owner.

Extend the real A-B-C fixture after durable B import and original
A-to-B management release: B discovers A and sends a tampered signed
receipt over a real protected reverse endpoint, which A rejects.
A second explicitly admitted reverse stream delivers the authentic
receipt, with 88-byte credit increments, verified only at CLOSE.
Keep C's independent association and previous data gates. The
application explicitly sends the receipt after commit; no automatic
reverse authorization, reconnect, resend or durable receipt journal.
Exact-head CI required. Workflow/run name T1b.3d.9c.


## T1b.3d.9d — Bounded multi-chunk Object import

CI #258 passed exact `b1d4698`. Transfer the canonical manifest itself
as an independently CID-scoped CAS chunk using the existing application
Stream, then resolve the manifest from verified local CAS bytes with
the trusted expected manifest CID and whole-object CID. Use the existing
V2 decoder and hard object/chunk/placement bounds; no new manifest
codec or namespace authority. The caller-owned missing cursor skips
only verified existing chunks; NOT_FOUND selects the next missing
CID and corruption, capacity or storage failure is returned unchanged.
For each missing item the trusted composition grants and publishes the
exact chunk scope. No implicit grant, alternate source or background
fetch. Once all chunks exist, the original snapshot loader verifies
every chunk in manifest order and the complete object SHA-256 before
exposing bytes. The missing cursor alone does not prove object integrity.

Extend the existing real A-B-C test after the signed receipt and
reacquired C stream gates: prepare a 2400-byte, two-chunk Object in
A's CAS, with the previously transferred 1200-byte B chunk as its
first chunk. Send the actual manifest through Service Access, reject
a mismatched expected object CID, confirm the first chunk is already
present and snapshot is unavailable until the second chunk arrives.
Send only the missing second 1200-byte chunk. Reopen B's CAS and
reconstruct the complete verified object. Explicitly size the Access
catalog and retained ticket store for the two new scoped acquisitions.
No new test executable, transport or CI file. This slice uses an
explicit application-owned transfer sequence, not a complete remote
pull scheduler, durable object-level receipt, or filesystem download.
Workflow/run name T1b.3d.9d; exact-head native CI required.


## T1b.3d.9e — Object transfer scheduler and CAS resume

CI #259 passed exact `4d5ea0c`. Introduce the formal owner-loop Object
transfer task in MeshObject. The task owns the verified decoded manifest,
the one pending CID and eventual snapshot, not a transport owner. Its
trusted application admission callback schedules exactly one missing
manifest/chunk CID, then reports the original child terminal only
after draining the admitted network/receiver owners. Success triggers
local CAS verification of that exact CID; it cannot advance from a
Record ACK or a mismatched terminal. Failed admission/terminal and
storage/snapshot failures stop the task without retry, retaining original
error domains. Cancellation seals new work and retains the pending
child until its terminal. The caller cancels the actual network child.
Final snapshot ownership transfers once after whole-object validation.
No implicit grants, destination selection, thread, retry, or new wire
format. No persistence besides the existing immutable CAS; a fresh
task receives the original trusted manifest and whole-object CID and
starts its scan from the beginning.

Replace the fixture's manually sequenced manifest/missing-chunk selection
with this production task. Prepare a 3600-byte, three-chunk Object,
reuse the first already committed chunk, transfer the manifest and
second chunk, cancel the third after half its real Stream payload,
and prove the task cannot be destroyed before the terminal. Reclaim
the original management peers, destroy the task and reopen destination
CAS. A fresh task admits only the third CID under a fresh Stream epoch
and explicit management policy. Reconstruct and validate all bytes;
a fully cached fresh task emits no requests. The native application
fixture's explicit mailbox/transfer driver still supplies the grants,
Service Access acquisition and wire IO. This is bounded one-child
receiver-side scheduling and CAS-derived resume, not an autonomous
remote pull protocol, crash-injected process restart, partial-chunk
journal or concurrent downloader. Legacy non-built swarm download
sources are outside this slice. Existing workflow/run name T1b.3d.9e;
exact-head native CI required.


## T1b.3d.9f — Production CID sender on Service Access

CI #260 passed exact `959f356`. Move the source-side native transfer
driver out of the fixture into MeshObject's optional ServiceControl
composition. One sender reads the exact bounded CID through the
original CAS verifier, owns that immutable buffer and one Access
request/handed-off endpoint. It requires the independently supplied
scope and expected selected NODE; scope construction is not a grant.
The original Access and Fabric owners are progressed by the caller.
OPEN/DATA/END/CLOSE use the existing typed endpoint operations.
DATA size is limited by committed sender offset, peer credit, canonical
frame limit and high-watermark. A BUSY admission does not advance
the application; no independent sequence, window, network queue or
transport retry. Cancellation seals new DATA, cancels the original
acquisition or sends CANCEL on the existing active Stream, and retains
ownership through the original terminal and checked release. Before
OPEN, local abort is explicit. A late cancellation cannot undo a
remote commit. A successful sender terminal is not a receipt.

Replace the manual source wire loop in the existing real three-chunk
scheduler fixture with the production driver, including the actual
half-chunk cancellation and resumed transfer. The destination still
selects its independently trusted Chunk importer, consumes the
endpoint and reports the local CAS fact after checked release; the
Object scheduler independently verifies the exact CID before advancing.
The test's policy composition and request mailbox remain explicit;
no general remote request/pull protocol or automatic receipt scheduling
is introduced. The optional sender is compiled only when Object and
ServiceControl are both present; no new library, CI file or test target.
Workflow/run name T1b.3d.9f; exact-head native CI required.


## T1b.3d.9g — Remote CID Pull request

CI #261 passed exact `3e99c7b`. Object application capability 4
carries a bounded M3PULL1 request on the existing encrypted Stream.
Canonical bytes are magic[8], SHA-256 algorithm u8 and seven zero
reserved bytes, size u64 BE, digest[32], and the existing canonical
Stream ticket request TLV for the separate data response. The reverse
request resource is SHA-256 of these exact bytes, binding the CID,
response scope, Stream ID/epoch/admission generation and TTL. Both
ordered endpoint principals reverse relative to the independent data
claim. Scope derivation creates no authority. The source preconfigures
the exact independently authorized data and pull claims, captures
their original local grant generations, binds the verified pull
ticket key and enforces its byte budget. Full request and normal
CLOSE are necessary before one-shot take; verify both original
grants again before exposing the decoded response request. A source
may then start the existing CID sender with the actual decoded
request, not the destination's local mailbox. No alternative wire
protocol, generic Transport frame, MMP kind or automatic grant.

Refactor the existing sender's common byte admission path; both CAS
data and the bounded canonical request use the same state, credit,
cancel and release logic. The three-chunk scheduler fixture now
performs real B-to-A requests for the manifest and missing chunks,
including the cancelled/resumed third CID. A must reject a missing
pull grant and a changed response epoch before submission, and
consume each authenticated request once. Explicitly reclaim reverse
management peers before admitting the separately authorized A-to-B
data response. The fixture still supplies trusted policy/advertisement,
direction changes and application terminal orchestration; no autonomous
remote grant installation, pull retry, remote error response or durable
request journal. Prior receipt and CAS completion gates remain.
Exact-head native CI required; workflow/run name T1b.3d.9g.


## T1b.3d.9h — Local Object Pull client lifecycle

CI #262 passed exact `4e96471`. The receiver-side Object client now
owns one exact pending scheduler child, the production request sender,
the original local data grant, and a single absolute deadline spanning
both directions. Request completion enters an explicit trusted
response-policy barrier (Management Association remains directional).
After the owner arranges that direction, initialize the exact importer,
accept the original incoming key, observe local application/endpoint
terminal and release before completing the scheduler. The scheduler
rechecks CAS itself; source-side sender state is not local completion.
Cancellation/timeout/revocation seals the importer against late
selection or uncommitted CLOSE, cancels the request sender or closes
the handed-off response, and retains an existing incoming transaction
through checked drain. An incoming query observes the existing control
slot, not another state registry. A late committed chunk remains valid.
No automatic remote CANCEL from a receiver, and no autonomous policy
installation or hidden direction change.

Chunk import selection now binds complete ordered identities, scope and
Stream key. Reuse one formal service-claim equality implementation.
The source's response start consumes its original decoded request once,
checking the original data grant again after the request phase; no
caller-provided substitute response key/CID or retry. Migrate the
three-chunk remote pull fixture to the production client and response
start. Keep the real source CANCEL gate, local scheduler cancellation
and exact terminal retention; a resumed task uses a fresh key.
Application policy/advertisement and original owner progress remain
external. This is a per-CID local task lifecycle, not a fully autonomous
distributed policy coordinator, remote error reply or durable request
journal. No new protocol/CI executable. Exact-head CI required.
Workflow/run name T1b.3d.9h.


## T1b.3d.9i — Authenticated source error propagation

CI #263 passed exact `4fa9f5a`. A source-side CAS preparation error
on an authorized Pull response is an application terminal, not a
second acquisition or an implicit retry. Reuse its original data
scope, ordered identities and response key. OPEN declares the exact
requested CID size; once accepted, send the existing authenticated
CANCEL with a stable Object-layer reason (0x4d01 missing, 0x4d02
integrity, 0x4d03 capacity, 0x4d04 IO, 0x4d05 ambiguous storage
commit). No DATA, publication or success receipt. Source-side
storage_result preserves the exact CAS error. source_failure_sent
records only a successful local CANCEL record terminal, not a
remote application ACK. Ordinary cancellation remains CLOSED.
The client reads the reason from the original importer and reports
the mapped delivery error through the scheduler after checked
endpoint release; an already recorded local cancellation/deadline
or application rejection is not replaced. No authority to send
a failure after revocation of the original data grant; authorization
and transport failures still fail closed under the existing deadline.

The shared sender has one preparation/admission/credit/terminal path.
A local direct push still returns source preparation failure without
network admission. Pull response permits the explicit source-error
terminal only before a data acquisition is submitted; failed Access
admission is never replayed as another response. Extend the original
real three-node fixture: after the half-chunk cancellation and CAS
reopen, delete the third source CID, then create a same-length
corrupt file. Each fresh pull must report NOT_FOUND or CONFLICT
respectively, with zero DATA bytes, no new destination CID or receipt,
unchanged scheduler cursor and terminal failure (no automatic retry).
Explicitly repair the source CAS, then resume with a fresh epoch and
reconstruct all bytes. Increase the fixture's bounded catalog and
retained ticket capacities for the additional acquisitions. Existing
source grant and reverse-policy fences stay intact. Capacity/IO/
unknown-commit mappings are implemented but their distinct real
fault-injection paths and all timeout/revocation permutations remain
unqualified. No new transport kind, CI file or test executable.
Exact-head CI required; workflow/run name T1b.3d.9i.


## T1b.3d.9j — Original Object authorization and deadline fences

CI #264 passed exact `db45388`. Bind the Chunk Import itself to its
original owner-local authorization generation and absolute monotonic
application deadline. The trusted owner admits this generation before
initialization; validate at initialization, exact ticket selection and
the application event boundary before processing OPEN/DATA/CLOSE/CANCEL.
This closes the event-before-client-progress gap: a later grant or
expired task must not publish bytes simply because Fabric is progressed
before the task. An already committed CAS fact is never rolled back.
The original source Pull response sender also retains its data grant
generation across Access acquisition and before each application send,
including a source-error terminal. Revocation aborts its original
child; no rediscovery or replay under a replacement grant.

Extend the same real Object transfer fixture, after the missing/corrupt
source gates and explicit source repair. Complete an actual remote
Pull request, revoke and regrant both data authorizations before
response admission, and prove the old source response and original
client both fail UNAUTHORIZED with the new generations live. A second
fresh real request reaches the response-policy barrier, then waits
for its original 5-second absolute local deadline without a response.
Require TIMEOUT, one terminal, no importer or destination publication,
unchanged scheduler cursor and no automatic retry. Fresh acquisition
with a distinct epoch completes the original object. These gates
qualify the request/response barrier, not every in-flight revocation,
late-CLOSE timing permutation or actual IO/unknown-commit fault
injection. The callback-boundary fence is production code; further
native late-response/active-CLOSE qualification remains. No new
protocol, CI executable, background owner or compatibility API.
Workflow/run name T1b.3d.9j; exact-head CI required.


### T1b.3d.9j — CI #265 fixture lifetime correction

Exact HEAD `e7d9d18`: Core/Data 25/25, Management/Object 21/22.
The composed real three-node test fails while publishing a scoped
service record (publisher result IDENTITY_FAILED, -3) around the
45-second mark. Its original 60-second test certificate no longer
covers the publisher's required full 15-second signed frame TTL.
This is the production publisher enforcing the existing identity
lifetime rule. Keep that rule unchanged. Use 180-second certificates
for this specific composed fixture, a 180-second original management
policy, and a 120-second ordinary fixture association lifetime so the
independent C association survives the additional Object gates.
Explicitly assert that C is established and authorized before revoking
its route. The actual 50-ms association-expiry case, 5-second Pull
deadline, frame TTL, catalog TTL, request and ticket limits, original
grant revocation and regrant assertions remain unchanged. No skipped
test, retry or weakened production checks. Exact-head CI required.


## T1b.3d.9k — In-flight revocation and actual late CLOSE qualification

CI #266 passed exact 41ea735. Extend the existing native
Object Pull scenario, without another production state machine or
test executable. A real response transfers its entire requested CID,
the receiver observes END_STREAM, and the source has committed its
last DATA record. Before any CLOSE, verify destination CAS absence.
Replace both original data grants while keeping the new grants live.
The original typed CLOSE admission must reject the old endpoint;
both original owners must drain and the scheduler must report
UNAUTHORIZED without advancing or publishing the CID.

In a separate fresh real response, keep the transport receive timeout
longer than the original 10-second application deadline. After END,
stop Object-client and sender progress while the existing Fabric
and Access owners progress. Wait for actual deadline expiry, without
changing timestamps, then admit the real authenticated CLOSE with
the original data grants still live. Before invoking the Object client
again, require the importer FAILED and the original receiver's
last_application_result TIMEOUT. A local Record ACK or source
terminal cannot be interpreted as publication. Drain both owners,
require the client's exact TIMEOUT and no destination CAS commit.
Both cases leave the scheduler cursor unchanged; a fresh acquisition
with a distinct epoch completes the object. Keep prior cancellation,
source missing/corrupt, barrier regrant and no-response timeout gates.
No production protocol, authorization or timeout changes. The
additional fixture capacities account for the new distinct requests.
Exact-head CI required; workflow/run name T1b.3d.9k.


### T1b.3d.9k — CI #267 error-terminal observation correction

Exact HEAD 22548a6: Core/Data 25/25, Management/Object 21/22.
The extended native fixture reaches the late-CLOSE receiver rejection,
then calls the success-only routed_stream_info helper, whose assertion
requires endpoint result MESH_OK. The actual endpoint result is
MESH_ERR_NETWORK (-4), the registry's existing mapping for application
rejection. Query the retained endpoint directly and assert the closed
secure state, exact endpoint error and original application TIMEOUT
separately. Preserve the no-CAS-publication and scheduler terminal
assertions. Do not change the production error mapping, the success-only
helper, deadlines, authorization, or test selection. Exact-head CI required.


## T1b.3d.9l — Real destination storage failure qualification

CI #268 passed exact 9b17c2a. Preserve the original local CAS result
in the scheduler's single completion API, separate from the source
or transport error. A local import storage error stops as
STORAGE_FAILED with the exact storage_result and delivery_result;
the original cancellation priority is retained. Migrate the callers,
no compatibility API. A network terminal alone still cannot advance
a CID. The client passes the actual importer result after checked drain.

Use the existing native Linux three-node test, with a narrowly armed
thread-local fsync interposer in the test executable only. All
unmatched fsync calls use the actual kernel syscall. The pinned
SaltsBase v0.1.11 durable replace remains in production: staging
fsync, rename, destination-parent fsync. At the real END boundary,
before CLOSE, inject EIO on the exact CID's staging file. Require
one hit, no publication, staging cleanup, exact IO and STORAGE_FAILED,
no receipt, unchanged scheduler cursor, and explicit fresh successful
transfer. Then explicitly evict the completed third CID and repeat
with EIO on the exact destination shard directory after rename:
require the namespace file was present at the fault, COMMIT_UNKNOWN,
zero created/commit timestamp, no receipt, a fenced store rejecting
read/put/delete, no scheduler advance or snapshot publication.
Perform an explicit real directory fsync and reopen the exclusive
store, verify the existing CID and reconstruct the whole object
without another transfer. This is same-process error injection and
explicit administrative reconciliation, not a power-loss recovery
or cross-platform durability proof. No production test switch,
substitute durable-replace implementation, extra executable or CI
file. Linux syscall gates only; ordinary Object tests remain enabled
elsewhere. Exact-head CI required; workflow/run name T1b.3d.9l.


## T1b.3d.9m — Retire the superseded swarm object downloader

CI #269 passed exact 69ff708. Delete the unbuilt M3 chunk fetch,
object download and object resolver implementation/header pairs.
They formed a second owner loop from P2P swarm fetch through a
V1 manifest to file assembly, outside the now-qualified Service
Access / MTS1 / Object Transfer / CAS path. No bridge, compatibility
entry point, fallback, or alternative transfer scheduler. The current
native target graph and foundation sources do not reference these
three implementations. Preserve the independent namespace lookup
contract in m3_namespace_lookup.h, not a download facade; migrate the
local namespace owner and explicit manifest-codec consumers directly.
Namespace local/Raft metadata, the dormant gateway, repair and store
node capabilities are not claimed migrated by this slice. Their old
direct chunk request/response data plane must be migrated or retired
as a coherent application slice before enabling them in the formal
build. Keep the actual native qualification for push, authenticated
pull, resume, grant/deadline fences and storage errors unchanged.
No new test executable, no old installer/consumer build. Exact-head
CI required; workflow/run name T1b.3d.9m.


## T1b.3d.9n — Source Object Pull owner

CI #270 passed exact 811b48b. Replace the former public request
receiver init/select/take/response-start combination with one formal
m3_chunk_pull_server owner. The same stable callback context owns
the original incoming key, accepted request endpoint, bounded
canonical decoder and existing production response sender. Drive
after Fabric/Access progress; no background loop. Pin both request
and data grants plus a trusted local absolute deadline. Reject late
selection or input when sealed/expired; drain the exact retained
incoming child before exposing the verified request. A normal
request CLOSE and checked endpoint release are required before
AWAIT_RESPONSE_POLICY. The trusted policy owner still installs
grants, advertises services, and arranges the explicit directional
management barrier. It can then begin the one response; derive
Stream ID, epoch, size and class from the retained authenticated
request, not the caller's template. Revalidate the original data
grant across this barrier and through the existing sender. A
source-side terminal reports local outcome only, not remote commit.
Cancel/deadline/revocation seals and drains the original child.
Checked destruction requires EMPTY or DONE. Remove superseded
take/response-start APIs; no facade or duplicate sender.

Migrate the original real three-node test: both request and
response phases progress through the formal source owner and
destination client, including no-grant rejection, early/duplicate
response denial, source-side barrier revocation and explicit
cancellation after the client's no-response deadline. Keep the
existing real DATA/END/CLOSE, missing/corrupt, storage and recovery
gates. Test code observes the native sender only to arrange those
causal fault points. Still single provisioned request per source
owner, not an unrestricted listener or a multi-client registry;
trusted policy/provisioning, association direction change, and
client object-level scheduling remain external. No new CI/test
executable or transport protocol. Exact-head CI required.
Workflow/run name T1b.3d.9n.


## T1b.3d.9o — Bounded source Object Pull registry

CI #271 passed exact 75cbd06. Make the single Pull Server state
machine private to one fixed-capacity registry with stable slots,
owner/slot generations, exact incoming peer/key dispatch and a
globally reserved outgoing response key. Explicit trusted admission
commits to the full expected response request and derives the
canonical reverse scope; the wire request must still decode and
match the original signed scope. Keep both original authorization
generations and local absolute deadline. A full registry refuses
admission, duplicate reservations fail, and DONE consumes capacity
until explicit checked release. Progress each live slot once on the
existing owner loop. Per-slot terminal application errors never
stop progress on unrelated slots. Query copies diagnostics and the
verified request only after checked receive drain; no borrowed slot
pointer. Stale handles cannot operate on reused slots. Destroy is
BUSY until every child is explicitly drained and released. No new
network pool, automatic grant, or compatibility server API.

Migrate every previous real Object qualification to the registry.
Extend the existing three-node fixture with two actual independent
Pull acquisitions from the same B principal to A under a shared
Management Association. Hold the two original request endpoints
before OPEN to prove concurrent native ownership, then drive both
requests to the verified response barrier. Prove duplicate and
full-capacity rejection, cancel only the first, retain its terminal
until release, reuse its slot with a fresh generation and reject
old query/cancel/release, cancel and release the never-started third
provision. Retire the shared reverse management lifetime only after
both requests drain; complete the surviving real data response
with an idempotent verified CAS import. Distinct-peer authorization
dispatch is implemented but simultaneous requests from distinct
remote peers and concurrent data responses remain further gates.
The trusted policy owner still arranges direction changes. No new
wire type, CI file or executable. Exact-head CI required; workflow
and run name T1b.3d.9o.


### T1b.3d.9o — CI #272 compilation correction

Exact HEAD 4bb78e8: Core/Data 25/25; Management/Object compilation
fails in the new registry observation structure. Its sender_state
field names an undeclared m3_chunk_sender_state_t. Use the existing
canonical m3_chunk_stream_sender_state_t directly, without a typedef
alias or compatibility layer. Both the sender implementation and
Object Pull client include this header. Keep all registry behavior,
concurrent native qualification and workflow/run caption unchanged.
The new concurrency tests have not yet run; exact-head CI required.


## T1b.3d.9p — Multi-peer concurrent Object delivery

CI #273 passed exact 51182e1. Extend the existing real A-B-C
fixture with two independently authorized Object clients and a
shared source Pull registry. C communicates over the actual B relay,
while B has its own direct path. Each client owns its own CAS, a
verified local manifest, a missing CID, scheduler and Pull client.
The trusted owner explicitly retires the prior C association, installs
the two reverse management policies and admits the two authenticated
requests. Drain both request directions before changing policy;
install both forward directions. Hold the shared source registry
until both actual data acquisitions are available and both client
endpoints have been accepted. One registry progress takes both
senders; assert both STREAMING with zero DATA admitted before
allowing further progress. Drive both real responses through the
existing typed Stream/CAS path. Require separate committed chunks,
one scheduler submission per client, distinct verified complete
snapshots and absence of the other client's CID in each destination.
Close/reopen the new C CAS and verify its persisted bytes. Retain
the renewed C forward policy for the existing final transit
revocation qualification and outer checked cleanup. Adjust only
fixture grant/ticket/catalog capacities for the independent peers.
No new production API, transport, network owner or test executable.
Prior same-peer cancellation and stale-handle gates remain intact.
This gate does not claim every cross-peer fault/cancellation
permutation, nor dynamic namespace/gateway provisioning.
Exact-head CI required; workflow/run name T1b.3d.9p.


## T1b.3d.9q — Multi-peer response failure isolation

CI #274 passed exact 6d501c9. Reuse the existing two-client
fixture for successful delivery and three independent failure
rounds. In each round use distinct CIDs and fresh Stream epochs,
both actual response endpoints accepted before DATA, and separate
CAS and scheduler lifetimes. Use a smaller real receive window
on the healthy routed C peer so B reaches its failure boundary
while C is still transferring. At that boundary prove C remains
active and its exact application grants unchanged. Cancel only B's
source slot after 600 bytes; observe authenticated CANCEL and
explicitly cancel the local Object task. In another round replace
only B's original source and destination data grants after END,
then reject typed CLOSE on its original endpoint. On Linux also
arm the existing exact-CID staging fsync EIO at B's END boundary.
Preserve actual native drain, per-slot terminals, local storage
domain, unchanged failed scheduler cursor, no failed CID commit,
no success receipt, and no automatic retry. The healthy C task
must complete its own verified snapshot and survive CAS reopen in
every round, regardless of the other slot's terminal. Keep both
management associations and all independent policy ownership
explicit; retain C's final forward lifetime for the existing
route-revocation gate. Only fixture capacities and certificates
are enlarged for the added real requests; production deadlines,
authorization, wire protocol, and source registry behavior are
unchanged. No new CI file or test executable. Linux storage
injection qualifies the local pre-publication IO failure; the
existing single-peer unknown-commit qualification remains.
Exact-head CI required; workflow/run name T1b.3d.9q.


## T1b.3d.9r — Explicit Object admission ownership

CI #275 passed exact 6859828. Remove the scheduler's external
request callback/mailbox. Scanning exposes one stable missing
CID in NEED_REQUEST; no network child exists yet. Repeated
progress/pending observations do not admit anything. The
trusted policy owner may decline or cancel the planned request
without inventing a child terminal or retaining the task.
The formal Pull Client records the exact result of its
synchronous Access admission: only success enters WAITING
and owns the original child's one terminal. Admission failures
preserve the delivery error and admit no child. No successful
completion before admission, wrong-CID admission, automatic
retry, compatibility callback, or duplicate scheduler. Existing
CAS verification and checked drain remain the only way to
advance an admitted request. Track actual admitted_count, not
callback notifications. Migrate every prior Object gate to the
explicit pending/actual admission contract and add pre-admission
cancel and policy-refusal checks to the existing real fixture.
The trusted owner still supplies independently authorized
ticket/stream policy; this does not yet provide unrestricted
dynamic gateway provisioning. No new network owner, wire type,
CI file or executable. Exact-head CI required; workflow/run
name T1b.3d.9r.

## T1b.3d.9s — Bounded destination Object Pull registry

CI #276 passed exact `c0ba27a`. The destination Object registry
owns each admitted request sender and its stable CAS importer in
one fixed-capacity slot. Service Access selects a response using
the original source node, Stream ID, epoch and admission
generation. The existing importer checks the full claim, grant
generation and deadline. Both directions retain their existing
Service Access and Endpoint Registry ownership. The trusted owner
installs the directional policies and arms each importer after
its original request drains.

Each active or settled slot reserves its outgoing acquisition
key and its peer-scoped incoming response key until release.
Duplicate and full registry requests leave the scheduler's plan
pending. Policy or Access admission failures preserve the exact
error without a child. Accepted slots advance once per owner
progress pass and deliver each scheduler terminal after checked
drain. Query copies status and a successfully drained importer
can issue its existing signed CAS receipt. Cancel targets one
slot. Release and destroy require the original borrowers to
settle. Generation checks reject stale handles after slot reuse.

The existing native fixture now exercises two concurrent Pulls
for the same missing CID from the same source into one CAS.
Both original response endpoints are accepted before DATA. The
two tasks complete with distinct signed receipt request IDs and
one CAS publication. The fixture also checks wrong source and
admission generation, duplicate and full admission, terminal
capacity, slot reuse and queued cancellation.
Existing distinct-peer and storage-failure cases use this registry
too. Gateway and namespace integration remains tracked by #88.
Workflow and run name T1b.3d.9s. Exact-head CI required.

## T1b.3d.9t — Named Object read from committed namespace metadata

CI #277 passed exact `51b27ba`. A trusted application authorizes
the named read, then passes its namespace lookup completion to
the Object transfer scheduler. A linearizable result at a
committed index is required. The scheduler decodes the bounded
manifest during the callback and owns the decoded copy for the
life of the task. The selected object version remains pinned if
the name later changes. Lookup errors return directly. Stale,
malformed or oversized metadata leaves the task empty.

The same scheduler scans verified local chunks and exposes the
next missing CID. Explicit Service Access grants admit each Pull.
The existing CAS snapshot checks every chunk and the whole-object
digest before handing bytes to the application. The namespace
manifest supplies the plan directly, so this path needs no CAS
entry for the manifest. The CID-based entry still supports reads
whose metadata is supplied through CAS.

The existing local namespace owner now builds in MeshObject
using Salts Base filesystem APIs for its M3NSLOC1 snapshots. Its
native tests cover replay, persistence, legacy manifest decoding
and lookup failure. The shared Mesh test starts two reads from
the actual local lookup adapter, tombstones the name and destroys
the metadata owner before both authorized Pulls complete. The
HTTP gateway and distributed namespace adapters are tracked in
#88. Workflow and run name T1b.3d.9t. Exact-head CI required.

## T1b.3d.9u — Named Object lookup ownership

CI #278 passed exact `18be4a2`. The Object scheduler can now
start the linearizable namespace lookup itself. An accepted
lookup borrows the task at its stable address until its one
completion. Start, provider progress and completion use the
same serialized owner. A rejected start returns the provider's
error with an empty task. The accepted path uses the same result
contract for inline and deferred completions.

Cancellation or expiry retains the task until the provider returns.
Progress observes expiry while waiting, and the completion checks
the same absolute monotonic deadline before decoding the manifest.
Late replies are discarded. The scheduler reports the lookup error
or cancellation after drain. A successful lookup pins the manifest
and exposes missing CIDs for the existing scoped Pull admission.
The provider owner keeps the lookup alive through shutdown.

The namespace test defers reads through a bounded test adapter
backed by the local store. It checks full admission, cancellation,
deadline expiry at progress and at callback, checked destruction
and task reuse. The real Mesh Pull test starts named reads directly
through the scheduler and observes the tombstoned lookup's exact
result. Workflow and run name T1b.3d.9u. Exact-head CI required.

## T1b.3d.9v — One deadline for the named Object read

CI #279 passed exact `0cac3ee`. The deadline from named-read start
survives namespace resolution. Scanning, each admitted Pull, and
snapshot handoff honor that original absolute monotonic deadline.
A Pull keeps the earlier of its own deadline and the read's
deadline in both directions. Accepted children still drain their
original terminals. The scheduler retains exact delivery results,
preserves local storage failures and reports a read timeout after drain.
Verified chunks already published to CAS can be used by a later
read. A prepared snapshot expires if handoff is late.

The real Mesh test starts a named read with two missing chunks.
It completes the first Pull and then delivers the second chunk's
actual CLOSE after the shared expiry. Both client slots use the
original deadline. The second import rejects CLOSE before CAS
publication and the task waits for drain. The concurrent fixture
also checks that a shorter per-Pull deadline takes precedence.
The local namespace test exercises expiry while scanning, with a
pending CID, and before taking a prepared snapshot. Workflow and
run name T1b.3d.9v. Exact-head CI required.

## T1b.3d.9w — Signed local Object GET

CI #280 passed exact `d91e9f2`. The optional CHttp gateway build
composes MeshObject with a TLS listener and one serialized CHttp
worker. The caller configures one credential and tenant and retains
both local stores through checked App close.

`GET /:bucket/:object` accepts literal bucket and object names and a
header SigV4 signature for an empty request body. The worker verifies
the request before resolving the configured tenant's committed
namespace. The named Object read verifies the local CAS snapshot
under one monotonic deadline. CHttp copies the snapshot into its
bounded response before the worker releases it. This profile returns
403 for invalid authorization, 404 for an absent name, 503 for
unavailable local data, and 504 when the Object read expires.

The native TLS test checks a signed binary response, missing or
mismatched signatures, tenant isolation, and a missing CAS chunk.
Re-enabled SigV4 tests use the current crypto dependencies and check
a signature from curl against the canonical request format.
[AWS SigV4 canonical request](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html#create-canonical-request)

Workflow and run name T1b.3d.9w. Exact-head CI required.

## T1b.3d.9x — Signed local Object PUT

CI #282 passed exact `127abf5`. A configured write credential
registers `PUT /:bucket/:object` on the same TLS listener. The
configured tenant owns the resulting name. The caller loads or
provisions its namespace at the exclusive CAS root before serving.

CHttp bounds and retains the request body through the worker call.
The worker verifies SigV4 and submits the signed SHA-256 and body to
the existing Object writer. The writer checks the digest and
publishes chunks and a V2 manifest to CAS. The namespace assigns the
next local index and saves the new version using its existing atomic
state file. The first successful PUT supplies the local index required
for named lookup on an empty store. A save failure restores the prior
in-memory entry and index. Verified immutable chunks can remain in CAS
after a namespace failure. An uncertain CAS commit gets its own 503
response.

The worker returns 200 after the namespace save succeeds. A client
disconnect after commit can leave the version visible even if the
reply is lost. The TLS fixture covers an opt-in write route, separate
credentials, size and digest rejection, multi-chunk and empty uploads,
overwrite, a failed namespace save, and readback after reopening both
stores. Workflow and run name T1b.3d.9x. Exact-head CI required.

## T1b.3d.9y — Mesh owner lifecycle for a named read

CI #285 passed exact `a7ee4da`. The optional Object and
ServiceControl composition now owns a named read and its admitted
Pull handle together. The application supplies the existing scoped
policy and drives the original namespace, Fabric, Access and Pull
owners. The read releases the exact settled slot before scanning
again or handing off a verified snapshot. The original deadline
and lookup, delivery, storage and snapshot results stay with the
Object task. The caller can collect the original receipt before
the read releases the slot.

Cancellation seals the original child and retains the read until
its terminal drains. Snapshot handoff and destruction return BUSY
while the read still holds the slot. On success the caller owns the
snapshot independently of the read and can take it once.

The routed native test uses this entry for two authorized named
reads of the same missing CID from one source. It keeps the two
original receipts and one CAS publication, checks snapshot handoff
after slot release, and cancels a request that reused the first slot.
The HTTP to Mesh owner handoff remains tracked by #88.
Workflow and run name T1b.3d.9y. Exact-head CI required.

## T1b.3d.9z — Signed GET through the Mesh owner

CI #286 passed exact `ec38c73`. A read-only gateway can opt into a
handoff to the original Mesh owner. After SigV4 verification, the
serialized CHttp worker copies one tenant and name into a bounded slot
with the original monotonic deadline. The Mesh owner claims that input
and starts the named read with the existing namespace, grants and Pull
registry. It finishes the claim with the verified snapshot after the
read releases the original Pull slot. CHttp copies the body and releases
the snapshot on its worker.

Expiry detaches the HTTP waiter with 504. Checked gateway close seals
admission and wakes the waiter. A detached claim stays live until its
original owner cancels and drains the read and completes the claim.
Further admitted GETs receive 503 while the slot is occupied. Close
returns EBUSY while the original claim is outstanding. The generation
checks fence earlier claims after slot reuse or gateway restart.

The routed test sends an unsigned TLS GET and observes no claim. A
signed TLS GET then reads a missing CID over the authenticated Mesh
link and returns exactly the verified object bytes. The concurrent
native read keeps its independent receipt and the two reads produce
one CAS publication. The gateway TLS suite also checks timeout,
sealed admission, slot retention and checked close. Workflow and run
name T1b.3d.9z. Exact-head CI required.

## T1b.3d.10 — Namespace replay and ReadIndex fencing

CI #287 passed exact `d11be3a`. MeshObject builds the existing M3NS
v1 command codec and applies committed PUT, tombstone and placement
updates through the local namespace owner. The encoded layout and
512-byte frame bound are preserved. Invalid frames and rejected
namespace mutations preserve the applied index and prior entries.

After receiving a trusted ReadIndex, the reader checks that the
namespace has actually applied through that index. A lagging store
returns STALE before invoking a callback. A covered read returns the
current namespace and its own applied index. The Raft adapter uses
this shared check and forwards the actual applied index to Object.

Native tests compare a legacy frame byte for byte, exercise the
frame bound, replay committed changes and start a named Object read
before and after the namespace reaches the barrier. The latter
returns verified CAS bytes and a subsequent tombstone hides the name.
The published TurboRaft SDK uses a different set of split Salts inputs.
The provider build and live quorum validation are tracked by #88.
[TurboRaft 0.3.2 release](https://github.com/qigao/turboraft/releases/tag/v0.3.2)

Workflow and run name T1b.3d.10. Exact-head CI required.

## T1b.3d.10a — Namespace ReadIndex deadlines

CI #288 passed exact `bb4cbb7`. Named Object reads give the namespace the
original absolute monotonic deadline. The namespace holds a bounded copy
of the name and the completion callback. The ReadIndex provider receives
only a request ID.

On the owner tick, an expired read completes once with TIMEOUT and
releases its namespace slot. Shutdown seals admission and completes
remaining reads with UNAVAILABLE. Exact IDs fence duplicate or delayed
results after slot reuse. An owner that reuses a provider stream starts
with a fresh generation. The provider owns its own pending capacity.

The namespace tests cover withheld and late results, rejected
admission, owner restart and a barrier ahead of local apply. They
also verify that the next covered named read returns the committed
CAS bytes after the caller changes its original name buffers. The
legacy adapter delegates to the namespace owner. The live Raft
provider build and quorum validation remain tracked by #88.

Workflow and run name T1b.3d.10a. Exact-head CI required.

## T1b.3d.10b — Atomic namespace batch replay

CI #289 passed exact `0b53065`. The Raft adapter passes a complete
committed batch of M3NS frames to the namespace owner. The owner reuses
the existing PUT, tombstone and placement checks in increasing index
order. It retains the previous entry for each mutation until the batch
finishes. The frames stay borrowed for the call and the scratch storage
is bounded by the number of entries in the batch.

A rejected suffix restores entries in reverse order, including repeated
changes to the same key. The namespace also restores the previous count
and applied index. Only a complete batch advances the visible ReadIndex
fence. The native namespace test checks malformed frames, placement
conflicts, duplicate indexes, capacity exhaustion and a subsequent
successful replay that starts at the original index.

This checkpoint covers failure atomicity of the in-memory namespace.
Durable recovery and live quorum validation remain part of #88.

Workflow and run name T1b.3d.10b. Exact-head CI required.

## T1b.3d.10c — Persist and reopen namespace batches

CI #290 passed exact `37a4588`. The namespace owner can commit a batch to
its existing snapshot. It stages the mutations, writes one `namespace.bin`
snapshot with the final applied index, then releases the prior entries.
The single local gateway PUT uses the same operation with one entry.

A failed snapshot write restores the original entries, count and index.
The native test blocks the staging path, then reopens the store and
checks the earlier manifest and index. It clears the obstruction, commits
the batch and reopens at its final index. Replay rejects the already
applied batch and persists a subsequent tombstone.

This checkpoint verifies local snapshot publication and reopening.
The live Raft gateway still needs to bind its recovery index to an
authoritative namespace snapshot. Raft compaction, power-loss recovery
and quorum validation remain tracked by #88.

Workflow and run name T1b.3d.10c. Exact-head CI required.

## T1b.3d.10d — Verify the namespace checkpoint index

CI #291 passed exact `4c79423`. The namespace uses one M3NSLOC1 codec
for its file and checkpoint images. A startup restore takes the bytes
and an authoritative nonzero index from the same Raft checkpoint.
The owner validates the size, checksum and encoded index before it
installs entries. A mismatched index or corrupt image leaves an empty
target ready for another restore.

Native tests compare the existing snapshot bytes, reject older, newer
and damaged images, restore a manifest and a tombstone, then apply the
first entry after the checkpoint. The read fence uses the restored
index until the committed suffix advances the owner.

TurboRaft 0.3.2 exposes the checkpoint source and index in its WAL
recovery result. The older gateway uses the SQLite provider interface.
The WAL integration, log compaction and live quorum tests remain part
of #88. [TurboRaft WAL recovery](https://github.com/qigao/turboraft/blob/v0.3.2/raft/include/turboraft/raft_wal_storage.h)

Workflow and run name T1b.3d.10d. Exact-head CI required.

## T1b.3d.10e — Start the namespace adapter from TurboRaft WAL

CI #292 passed exact `f1a8808`. The opt-in native
`TURBOP2P_BUILD_TURBORAFT_M3` target builds the private namespace adapter
against TurboRaft 0.3.2. MeshObject keeps the snapshot format and entry
ownership. The adapter reads a bounded snapshot from the same WAL
recovery as the committed suffix. It sets the Raft startup cursor only
after the namespace has restored the exact checkpoint index.

The WAL test opens a new journal, writes a checkpoint and a committed
entry, closes the journal, and then reopens it. It rejects a mismatched
checkpoint and a stalled reader. The real Raft service applies the
committed suffix from the verified checkpoint. The snapshot loader
accepts short reads while it fills the bounded image. The test also
elects the single voter, commits a new entry and reads it through
the provider's ReadIndex.

Build and install the TurboRaft `v0.3.2` tag with the same split Salts
SDK inputs as TurboP2P. Set `TURBORAFT_ROOT` to that installed SDK and
provide the existing native xxHash CMake package. TurboRaft is
Apache-2.0. [TurboRaft v0.3.2](https://github.com/qigao/turboraft/releases/tag/v0.3.2)

```sh
cmake -S . -B build/native-wal -G Ninja \
  -DTURBOP2P_BUILD_MESH_OBJECT=ON -DTURBOP2P_BUILD_TURBORAFT_M3=ON -DBUILD_TESTS=ON
cmake --build build/native-wal
ctest --test-dir build/native-wal --output-on-failure -R '^test_m3_namespace_(raft_wal|local_store)$'
```

The native target covers the namespace adapter and single-voter WAL
recovery. Integration with the gateway, live multi-voter traffic,
and migration from the legacy SQLite deployment remain tracked by #88.
The default CI lanes continue to build the base Mesh profiles.

Workflow and run name T1b.3d.10e. Exact-head CI required.

## T1b.3d.10f — Own WAL startup and shutdown in the namespace adapter

CI #293 passed exact `32725b6`. The WAL-backed adapter opens storage,
restores its checkpoint and lets the Raft service replay the committed
suffix. Startup uses a second entry table at the configured namespace
capacity. It moves the recovered entries to the caller's stable store
address only after the service has applied the recovered commit index.
A failed startup releases the staging state and the WAL lock without
publishing any entries.

Checked close seals read admission and completes pending callbacks with
UNAVAILABLE. It releases the service before the WAL and clears the
adapter handle. A close attempted from an active completion returns
EBUSY and the current owner continues shutdown.

The opt-in WAL test forces a replay failure with insufficient namespace
capacity, then reopens the same WAL with sufficient capacity. It also
checks completion during close and restores a subsequent committed
write on another reopen. The gateway and multi-voter profiles remain
tracked by #88.

Workflow and run name T1b.3d.10f. Exact-head CI required.

## T1b.3d.10g — Verify WAL quorum, failover and catch-up

CI #294 passed exact `86eb53d`. Fresh startup supplies a null log
pointer when WAL recovery has no entries, as required by the Raft core.

The opt-in native cluster test opens three independent TurboRaft WALs
and delivers provider messages through a bounded in-process queue. Two
voters commit an update while the third is down. The restarted follower
first restores its earlier index and manifest, then catches up. A
second reopen verifies that the replicated commit persisted.

ReadIndex waits for a quorum. The isolated leader's read expires once
and its write stays pending. The other two voters elect a leader and
commit a replacement at the same index in a higher term. After
reconnection, the former leader applies that replacement and reports
the original write receipt as LOST.

Use the WAL build from T1b.3d.10e and run the namespace tests.

```sh
ctest --test-dir build/native-wal --output-on-failure -R '^test_m3_(raft_cluster|namespace_(raft_wal|local_store))$'
```

The production gateway, live transport and compaction remain tracked
by #88.

Workflow and run name T1b.3d.10g. Exact-head CI required.

## T1b.3d.10h — Compact the local namespace WAL at an applied checkpoint

CI #295 passed commit `57972c4`. The private WAL adapter enables local
checkpoints when `snapshot_entry_threshold` is positive. Zero disables
the policy. TurboRaft reserves one encoding buffer bounded by both the
namespace capacity and the WAL snapshot byte limit. The namespace writes
its existing M3NSLOC1 format directly into that buffer.

The service supplies the applied index, term and membership for each
checkpoint. A membership entry can advance this index without changing
any object. Once the WAL stores the image and membership, the live
namespace publishes that index and TurboRaft compacts its log prefix.
Replicas falling behind the compacted prefix require snapshot delivery
through the peer transport.

The native WAL test writes beyond the configured log capacity, reopens
the checkpoint with one committed entry left to replay, then reopens a
checkpoint ending at a membership change. A second test fills the image
buffer. The service reports ENOSPC after the triggering write has
committed. Reopening with sufficient capacity replays the committed
suffix and completes the checkpoint. Check the write's durable outcome
before retrying after a snapshot error.

Run `test_m3_namespace_raft_wal` in the opt-in native WAL build from
T1b.3d.10e. Production gateway integration and remote snapshot delivery
remain tracked by #88.

Workflow and run name T1b.3d.10h. Exact-head CI required.

## T1b.3d.10i — Restore a lagging replica from its leader's checkpoint

CI #296 passed commit `b77f24d`. The WAL adapter supplies the buffered
TurboRaft snapshot provider callback. It copies the durable image and its
membership for the requested log index and term into caller-owned storage.
The sender can continue using that copy while the leader advances.

On receipt, the owner binds the transfer to its authorized leader and Raft
group, quiesces the replica and releases the old adapter. A completed,
digest-verified transfer can then call
`m3_namespace_raft_adapter_open_peer_checkpoint_v1` with an empty store.
Startup validates the namespace image and membership, installs the checkpoint
through the WAL, and activates the recovered log and namespace before the
owner acknowledges completion. A retry of the durable checkpoint checks
its term, membership and SHA-256 digest. When the local committed log
already covers the matching index and term, startup replays local state
through its latest commit. A newer leader term is persisted
before acknowledgement. Stale terms are rejected.

The three-voter test delivers protocol messages in process. It takes one
replica offline, advances the other two past compaction, then drives
TurboRaft's chunk sender and receiver. A damaged final chunk gets a
negative acknowledgement and the old WAL still opens. A successful retry
restores the compacted state, replays the leader's pending suffix, and
replicates a subsequent write. Restart coverage includes retransmission
after an acknowledgement is lost. Production network routing and gateway
integration remain tracked by #88.

Run `test_m3_raft_cluster` in the opt-in native WAL build from T1b.3d.10e.

Workflow and run name T1b.3d.10i. Exact-head CI required.

## T1b.3d.10j — Recover a namespace replica over mutually authenticated TLS

CI #297 passed commit `e754b9f`. The opt-in `test_m3_raft_cluster` now
connects the leader and the recovering voter over a loopback TCP socket.
Both ends verify the TLS peer, check its leaf certificate fingerprint
against the expected voter, and exchange TurboRaft HELLO and ACK records
before opening the Raft transport session. The remaining voter still uses
the in-process message queue. All three voters have independent WALs.

The follower rejects a damaged checkpoint and sends the negative ACK back
over the first connection. The test reopens the follower's original WAL
and verifies its last committed value. After a fresh TLS and Raft handshake,
the leader sends the checkpoint again. The follower installs it once even
when the final chunk is retransmitted after an ACK is dropped. The same
connection then carries the missing log entries, a new write and the
follower's acknowledgements. The test checks the decoded log indices in
both directions and reads the committed namespace after another WAL restart.

Run `ctest --test-dir build/native-wal --output-on-failure -R '^test_m3_raft_cluster$'`
with the optional TurboRaft build from T1b.3d.10e. This fixture drives the
two endpoints from one process. Production peer routing and gateway
integration remain open in [#88](https://github.com/qigao/turboP2P/issues/88).

## T1b.3d.10k — Fence signed gateway reads with Raft ReadIndex

CI #298 passed commit `3b230bd`. In the read-only CHttp handoff profile the
namespace owner can call `m3_gateway_chttp_poll_local_read_v1` to serve a
signed GET from its local CAS. The HTTP worker verifies the signature and
queues the tenant, name, size bound and deadline. The owner claims that
request and starts the existing named Object transfer with its configured
namespace lookup adapter. With the WAL adapter, ReadIndex and applied
namespace state select the manifest before the transfer verifies the bytes.
An absent name yields HTTP 404. A missing local chunk yields HTTP 503.

The application drives Raft transport and polls the namespace adapter on
its owner. Gateway polling returns `SALTS_EBUSY` while the accepted lookup
is pending. If the HTTP deadline expires first, the worker returns 504
and the original callback retains the task. Continued provider and gateway
progress releases that claim. A close with an outstanding lookup likewise
returns `SALTS_EBUSY` until the owner drains it and retries close. The
application selects the adapter for each new claim and can use a newly
elected leader after the previous claim settles.

The three-voter test keeps both object versions in one CAS. It reads the
first version over HTTPS, isolates the leader, and commits a replacement
on the other two voters. A signed GET against the isolated leader times
out. A fresh GET using the new leader returns the replacement bytes.
The test also closes the gateway with a ReadIndex callback outstanding
and drains it by closing its WAL adapter. The three voters exchange Raft
messages in process for this case. Gateway writes through Raft and
production peer routing remain open in [#88](https://github.com/qigao/turboP2P/issues/88).

Enable `TURBOP2P_BUILD_MESH_MANAGEMENT=ON` in the optional native WAL
build from T1b.3d.10e, build it, and run the gateway and cluster tests.

```sh
ctest --test-dir build/native-wal --output-on-failure -R '^test_m3_(gateway_chttp|raft_cluster)$'
```

## T1b.3d.10l — Validate namespace writes before appending to the WAL

CI #299 passed commit `fcf9f09`. A valid Raft frame can carry an invalid
manifest, create a name beyond the namespace capacity, or update placement
for a different object version. Previously a WAL-backed leader could append
such a command and discover the error only when applying committed entries.

On the namespace owner, `m3_namespace_raft_propose_v1` now stages the
command using the same batch rules as committed replay. Validation restores
the original entries, manifests and applied index before returning. When
the leader has applied its log through the last index, it checks just the
candidate. Otherwise it loads the bounded WAL recovery, decodes the pending
namespace entries in order, and checks them together with the candidate.
TurboRaft handles membership entries itself. Checking a pending suffix
costs an additional WAL recovery read, the provider's bounded recovery
buffer, and temporary storage for the staged changes. The externally bound
service adapter retains its existing admission behavior.

A namespace validation error occurs before Raft submission. Accepted writes
still use the original term and index receipt. Storage or snapshot errors
from the subsequent service call can occur after a commit, as described
in T1b.3d.10h.

With TurboRaft 0.3.2, replacing an earlier snapshot while retaining a log
suffix can remove the old image while its record is still in a live WAL
segment. On commit `fcf9f09`, checkpointing every entry during five
pipelined PUTs produced `SALTS_EPROTO` on the subsequent checkpoint and
on WAL reopen. The adapter now returns `SALTS_EBUSY` before extending a
pending current-term batch past its checkpoint boundary. Drive Raft and
retry the write. A new leader can still submit its first current-term entry.

If other service operations or replication nevertheless request an unsafe
replacement, the adapter returns `SALTS_ENOTSUP` before touching the
checkpoint. A local checkpoint error faults the service. Reopen it with
a higher threshold or automatic snapshots disabled to replay the durable
commit and retain the pending log. A peer transfer that hits the same
restriction is rejected before acknowledging installation. These guards
can be removed once the pinned provider passes the retained-suffix
checkpoint and reopen cases with its original snapshot policy.

The three-voter regression covers a malformed manifest, competing writes for
the last free name, a conflicting placement update, and a valid overwrite.
It also reopens a WAL with an uncommitted PUT and validates another change
against the recovered version after re-election. A direct service proposal
also exercises the checkpoint guard and verifies that the replica reopens
with its committed state and pending suffix intact. Run the namespace and
cluster cases with the optional WAL build from T1b.3d.10e.

```sh
ctest --test-dir build/native-wal --output-on-failure -R '^test_m3_(namespace_local_store|namespace_raft_wal|raft_cluster)$'
```

## T1b.3d.10m — Acknowledge signed PUT after Raft applies the namespace entry

The optional CHttp gateway accepts `PUT /:bucket/:object` on the namespace
leader. Enable MeshObject, Management and the TurboRaft M3 build. On the
serialized owner, set `mesh_read_owner_generation`, `raft_writer` (an open
WAL-backed adapter), `cas`, and the read and write credentials. Leave
`namespace_store` null. Retain the adapter and CAS through gateway close.
With this profile, object bytes live in the receiving owner's CAS. Raft
replicates the name and manifest. A follower serving a GET still needs the
chunks referenced by that manifest.

The HTTP worker verifies the write signature and copies at most
`max_object_bytes` into the single owner handoff shared with GET. On the
owner, drive Raft as usual and call `m3_gateway_chttp_poll_raft_put_v1`.
Continue to poll GET with `m3_gateway_chttp_poll_local_read_v1` and the
Raft lookup adapter. PUT polling checks that the name and manifest fit the
WAL entry, verifies the signed body digest, prepares the local CAS, and
submits the manifest once. A poll returns `SALTS_ENOENT` when no PUT is
queued and `SALTS_EBUSY` while the receipt awaits application.

HTTP 200 confirms local CAS publication and application of the proposal's
exact term and index. A displaced or expired receipt, or an unavailable
leader, returns 503. The existing `read_timeout_ms` bounds the worker wait
for either method. Expiry returns 504. An unclaimed PUT expires without a
storage write. After submission, the entry may still commit even if the
client times out or the gateway closes. A subsequent signed, quorum-fenced
GET can read the current version. If checked close returns `SALTS_EBUSY`
with a claimed PUT, poll it to release the claim and close again.

The signed TLS tests with three WAL voters cover majority application,
GET of the uploaded bytes, rejection of a read credential and a bad digest,
late commit after timeout, overwrite at the same index in a newer term,
and restart after closing with a submitted PUT.

```sh
ctest --test-dir build/native-wal --output-on-failure -R '^test_m3_(raft_cluster|gateway_chttp|gateway_sigv4)$'
```

## T1b.3d.10n — Serve a signed GET from a Mesh peer

A reader with an empty CAS can serve an object written at another gateway.
The namespace lookup supplies the committed manifest. With TurboRaft enabled,
the read waits for ReadIndex confirmation. The reader checks each referenced
chunk in its own CAS and requests missing chunks by CID. HTTP 200 carries
the verified object bytes from the pinned manifest, even if the name changes
while a chunk is in flight.

Build with MeshObject, Management and Stream. Configure the gateway's Mesh
read owner and give a zero-initialized `m3_gateway_chttp_pull_reader_v1_t`
the namespace lookup adapter, destination CAS, Pull client registry and a
source-selection callback. Call `m3_gateway_chttp_poll_pull_read_v1` on the
original owner and drive namespace, Service Access and Pull registry progress
there. Use one reader per gateway and keep its address and providers stable
until close completes.

The callback receives the authenticated tenant, object name and exact missing
CID. It supplies the authorized data claim, Pull request, management ticket,
Stream configuration and absolute monotonic deadline. Returning
`MESH_ERR_BUSY` defers selection until the next poll. Denied selection or
failed Pull admission ends the GET with HTTP 503. Request expiry returns 504.
The gateway keeps the transport read timeout at least as long as the Mesh
handler deadline so a pending GET can deliver its bytes or its timeout reply.
If close reports `SALTS_EBUSY`, continue driving the original providers and
polling the reader until it releases the claim, then close again.

When the client registry reports `M3_OBJECT_PULL_AWAIT_RESPONSE_POLICY`,
the owner establishes the return-path policy and listener, then calls
`m3_object_pull_client_registry_begin_response_v1` with `reader.read.pull`
and the authorized response Stream configuration. The gateway poll releases
that handle after the transfer settles.

The routed path test sends a signed PUT, starts signed GETs against a
separate empty CAS, and checks denied selection, concurrent transfers of the
same chunk, exact response bytes and close during an admitted Pull. The
optional WAL build runs the same sequence with a single Raft voter. The
three-voter suite covers quorum loss and change of leader separately.

```sh
ctest --test-dir build/native-product --output-on-failure -R '^test_mesh_paths$'
ctest --test-dir build/native-wal --output-on-failure -R '^(test_mesh_paths|test_m3_raft_cluster)$'
```

## T1b.3d.10o — Linux CI for the WAL-backed gateway

The Linux x64 PR workflow builds the TurboRaft 0.3.2 source with the same
Clang toolchain, split Salts SDKs, CHttp and xxHash as the gateway. The
provider's lock files select the re2c and Lemon host tools. CI installs the
provider in a private prefix and enables `TURBOP2P_BUILD_TURBORAFT_M3` in
the native product build after testing the default namespace configuration.

Three CTest entries must run successfully. `test_m3_namespace_raft_wal`
reopens durable namespace state. `test_m3_raft_cluster` exercises majority
commit, leadership changes and recovery. `test_mesh_paths` sends signed
gateway requests across independent object stores using the WAL-backed
namespace and authorized Mesh Pull.

## T1b.3d.10p — Read committed objects after a Raft membership change

TurboRaft applies membership entries internally. If the latest applied entry
changed the voter set, the namespace could still report the index of the last
object write. A signed GET then returned HTTP 503 after a successful quorum
read. Reopening a WAL with the same trailing entry could also report a stale
namespace until another object write.

The WAL-backed adapter now publishes the local service's applied index after
successful replay. During reads, TurboRaft releases a ReadIndex result only
after quorum confirmation and local application through that index. The
adapter advances the namespace to that point if needed. An older queued
result preserves any newer version already applied to the namespace.

The three-voter test reads the original uploaded bytes after a membership
change. The WAL test reopens a journal ending in a membership entry with
automatic checkpoints disabled and verifies the manifest at the recovered
index.

## T1b.3d.10q — Settle pending reads after a change of leader

When a leader steps down, TurboRaft discards reads still waiting for quorum.
A namespace caller can omit its deadline. Previously such a read could keep
its callback and slot until the adapter closed, even after a new election.

The adapter tracks the last submitted request ID when the core starts a new
batch of reads. Polling delivers queued confirmations and returns
`M3_NAMESPACE_LOOKUP_UNAVAILABLE` once for any older request that Raft no
longer retains. An elapsed deadline still returns `M3_NAMESPACE_LOOKUP_TIMEOUT`.
The callback can immediately submit another lookup.

The three-voter test elects a successor and then re-elects the original
leader before the next namespace poll. It checks a previously confirmed
read, an abandoned read, a current-term read and a retry from the abandoned
read's callback.

## T1b.3d.10r — Release namespace reads when the Raft service faults

A failed checkpoint can leave the service unable to deliver even a queued
quorum confirmation. The namespace owner now settles its retained reads
during the poll that observes the fault. Each outstanding lookup receives
`M3_NAMESPACE_LOOKUP_UNAVAILABLE` unless its deadline has already expired.
The poll returns the provider error and includes those callbacks in
`out_completed`. A signed GET can then return HTTP 503 immediately. A
temporary pause for backup keeps pending reads eligible for completion.

The WAL test forces a checkpoint past its configured byte limit with a
confirmed read waiting. The three-voter test triggers the same failure
between two confirmed callbacks, with another read still awaiting quorum.
After reopening the WAL and committing a membership change in the new term,
the same gateway reads the original object bytes.

## T1b.3d.10s — Windows x64 Raft and gateway qualification

The Windows LLVM-MinGW job builds the root Release graph against the locked
split SDKs. It compiles TurboRaft 0.3.2 from the same revision as Linux,
using its locked Windows parser generators. The product links the CLANG64
OpenSSL import libraries and loads the DLLs from that same verified package.
The job checks that all five Raft, gateway and Mesh path regressions are
registered, then runs the entire configured root CTest suite. Tunnel proxy
tests load the released x64 Wintun DLL next to the test executable.

## T1b.3d.10t — Windows x64 Media and Compute

The base Windows job builds and tests the Raft-backed namespace without
restoring TurboWasm. A second clean build enables both optional modules and
runs the entire root suite. LLVM-MinGW builds the Windows product. The
guest fixtures use a host Clang with the wasm32 backend and `wasm-ld`.
The Compute suite runs those guests with the pinned TurboWasm runtime and
checks that the Windows execution node rejects initialization before opening
its store or accepting work. Media tests cover single-source and multisource
pulls alongside the index and playlist.

## T1b.3d.10v — Plan distinct replicas and record a verified remote receipt

MeshObject can plan additions to a committed V2 manifest given an ordered
list of eligible store IDs. For each chunk below the requested replica
count, at least one eligible store must have a recorded placement. The
planner assigns each missing replica to a different eligible store. It
returns an empty action count on failure. Existing receipt references count
toward the target even when their stores are outside the list. A plan
describes recorded replica debt. Checking current availability and granting
the transfer are separate responsibilities of the repair owner.

After a target publishes the chunk to its CAS, the metadata owner can use
`m3_chunk_stream_received_placement_v1` with the receipt receiver for
that transfer, its pinned manifest, chunk index and intended target ID.
It returns a placement containing the digest of the signed receipt after
the return stream closes and verifies the evidence. A store or CID
mismatch returns `MESH_ERR_CONFLICT`.

`test_m3_repair_plan` covers multiple missing replicas on the same chunk.
`test_mesh_paths` exercises a routed receipt, records its placement through
the local namespace, reopens the snapshot and verifies the manifest. The next
sections cover replicated publication and repair from an authorized local CAS.

## T1b.3d.10w — Publish repair receipts through Raft

The authorized repair owner retains the bytes and applied index from a
linearizable lookup of the target name. It verifies the remote receipt for
the intended store and the chunk in that manifest, then supplies the resulting
placement and lookup to `m3_namespace_raft_propose_placement_v1` on the WAL
leader. Retain a copy of the lookup bytes when work continues after the
lookup callback. A successful proposal returns a term and log index. Wait
for `TR_RAFT_OPERATION_APPLIED` at that pair before reporting publication.

The leader checks the name after staging its pending log entries. Both the
manifest bytes and the name's last change must agree with the pinned read.
A pending write to another name can proceed independently. If the same name
is updated, deleted or recreated, the repair returns `SALTS_EBUSY`. Read
the name again after Raft progresses and verify the receipt against that
version before retrying. A restored snapshot uses its applied index as the
last change for each restored name, so an older pin may also need refreshing.

The proposal uses the existing V2 manifest and `UPDATE_PLACEMENT` command.
It retains previous placements and appends one receipt reference. Reaffirming
an identical reference produces a new Raft receipt for the same manifest.
A conflicting digest for an existing chunk/store pair returns `SALTS_EINVAL`.
An entry that exceeds the namespace or Raft size limit returns `SALTS_EMSGSIZE`.

## T1b.3d.10x — Dispatch a repair from the source owner's CAS

For an object with missing replicas, the authorized owner can submit its
pinned manifest, ordered candidate stores, local managed node ID and replica
target to `m3_repair_plan_local_v1`. This also works when the manifest has
no placements. The planner excludes the source and already recorded stores
from the destinations for each chunk. Each existing receipt counts once
toward the requested replica count. Local CAS presence alone earns no receipt.

For each selected action, `m3_repair_start_local_v1` takes the original
manifest and candidate list, the local CAS and its byte limit, the Service
Access owners, the exact import claim and grant generation, and a fresh
ticket and Stream configuration. The claim must name the local certified
sender, planned target and exact CID on the current Network. The sender
reads and verifies the bounded local chunk before queuing the Stream.
Missing or corrupt bytes fail at the source. Revoking and regranting the
same claim requires a new acquisition.

Progress and release the sender on its existing owner. The destination
imports into its CAS and signs the receipt for the original acquisition.
The metadata owner verifies the return receipt and publishes it against
the pinned namespace read. The routed regression reopens the destination
CAS and namespace and verifies both.

## T1b.3d.10y — Batch local-source repairs and match returned receipts

The local Object owner initializes `m3_repair_batch_v1_t` with the pinned
manifest, the source's managed identity, ordered stores, the requested replica
count and caller-provided action storage. The planner must fit the whole plan
before any transfer starts. The batch borrows those inputs until destruction.
It allocates one confirmation record per planned action and owns at most one
sender buffer, bounded by the source's configured maximum chunk size.

The owner supplies a fresh authorized acquisition for the next action using
`m3_repair_batch_start_next_v1`. After advancing Fabric and Access it calls
`m3_repair_batch_progress_v1`. A gracefully drained sender increments `sent`
and frees the sender for another action. A rejected admission leaves that
action available for an explicit retry. A terminal sender failure stops new
admissions. Cancellation seals the batch and requires further progress while
the original native child drains.

A destination can return its signed receipt before or after other destinations.
Once the corresponding sender drains, pass the verified return Stream and
action index to `m3_repair_batch_confirm_v1`. It matches the request ID,
store and CID, returns the placement once and increments `confirmed`.
The owner retains each returned placement through namespace publication.
Progress reports success when all actions are confirmed. A stopped batch can
still confirm earlier successful sends until the owner destroys it.
Restart recovery uses durable namespace and CAS state to construct a fresh plan.

The routed test sends two positions of one object containing the same CID
to the same store, confirms them in reverse order and reopens the namespace
with both receipt digests. Coordination when only a remote source holds the
bytes and migration of the historical storage path remain in
[#88](https://github.com/qigao/turboP2P/issues/88).

## T1b.3d.10z — Pull a repair chunk from its recorded remote source

When the repair owner has a committed V2 manifest and no local copy of the
bytes, it can select a recorded source and an eligible destination for one
action from `m3_repair_plan_targets_v1`. The owner calls
`m3_repair_remote_prepare_v1` with that manifest, source, action and a fresh
response acquisition for that action, including repeated CIDs. It retains the chunk index, expected CID, certified
destination and receipt request ID until publication. The recorded source
must still authorize the Pull request and serve the verified bytes.

The target calls `m3_repair_remote_start_v1` with its CAS, empty transfer task,
original data and request grant generations, request ticket, Stream configuration
and absolute deadline. The owner advances its ordinary Object Pull registry,
including the transition to the separately authorized data response. On success
the task reaches `M3_OBJECT_TRANSFER_CHUNK_STORED` after verifying the CID in
the destination CAS. This operation requests exactly one chunk, including when
the target already has the bytes and needs a fresh receipt. The caller retains
the task and store until the Pull handle drains and is released.

Before releasing the handle, the destination obtains its signed receipt through
`m3_object_pull_client_registry_receipt_v1`. The metadata owner supplies this
evidence, its original repair and a positive maximum age to
`m3_repair_remote_placement_v1`. The check binds the signature, destination,
CID and acquisition ID. The returned placement can then be proposed against
the original namespace name and version.

The three-node regression starts with both chunks on A. C pulls its chunk
over B, while B pulls the other directly. Each target verifies only its own
chunk. The metadata test adds a signed placement, reopens the namespace and
checks both original source placements and the new receipt digest. Independent
deployment of the metadata controller still needs a control path to hand off
repair assignments and signed evidence. The historical store-node service and
direct transport executor also remain tracked in
[#88](https://github.com/qigao/turboP2P/issues/88).

## T1b.3d.11a — Independent repair controller

A metadata controller can assign a missing replica to a target and receive
its signed evidence over Mesh Object Streams. The controller owns the pinned
namespace lookup, chosen chunk position and original data acquisition. The
target owns its local CAS, Pull task and signing key. The source serves the
chunk under its existing Pull and data grants. This arrangement allows all
three nodes to run independently without staging object bytes at the controller.

### Wire and authorization

The controller derives the two claims with `m3_repair_control_claim_v1`.
Each claim retains the Object protocol, Network, generation and policy epoch
of the data acquisition. The assignment uses capability 8 from controller to
target. Evidence uses capability 16 from target to controller. Each direction
has its own certified principal pair, explicit grant and fresh Stream key. Both
use SHA-256 of the canonical assignment as the scope's resource digest.
Service Access looks up the signed advertisement of the grant's certified
recipient. An unrelated enrolled node with no advertisement for that action
cannot consume the control request's discovery deadline. The original grant,
Network binding and selected peer are checked through ticket admission.

| Assignment offset | Bytes | Field |
| --- | ---: | --- |
| 0 | 8 | ASCII `M3RASN1` followed by a zero byte |
| 8 | 4 | Chunk index, unsigned big-endian |
| 12 | 32 | Data source node ID |
| 44 | 32 | Data source principal public key |
| 76 | `M3_CHUNK_PULL_WIRE_SIZE` | Canonical `M3PULL1` request with CID and data delivery ticket request |

Both messages use one known-length BLOB with the existing Object content
type. Evidence carries one canonical signed chunk receipt. The target derives
its own identity from the authenticated assignment Stream and reconstructs the
requested data claim. It checks the complete assignment against the locally
granted scope. A fresh data acquisition per action binds the original chunk
position to the request retained by the controller. Local grant generations
and private keys stay with their owners.

### Owner lifecycle and publication

1. The controller prepares the remote repair from its manifest and retains the
   name and version. It sends the assignment with `m3_repair_control_start_v1`.
   The target arms `m3_repair_control_listen_v1` for the exact incoming claim
   and Stream key. It can decode the assignment without a copy of the manifest.
2. After graceful CLOSE, the target takes the verified assignment once. It
   starts `m3_repair_remote_start_v1` using its own Pull and data grants. The
   source independently admits the Pull. The target signs its receipt after
   its own CAS verifies the received bytes.
3. The target sends evidence using the separately granted return claim.
   The controller checks the original assignment, target signature, CID,
   acquisition ID and maximum receipt age. It takes one verified placement
   and submits it against its original namespace read. A concurrent namespace
   change is handled by the existing version check.
4. Owners drive Fabric, Access and the sender, and release the original
   endpoints before reusing their receiver storage. Each listener retains a
   bounded record, the original grant generation and an absolute monotonic
   deadline. Truncation, a changed assignment, a stale grant, a signature
   mismatch or cancellation prevents publication.

The existing receipt scope delivers evidence to the original data source.
Reusing it for a third principal would change the authorization of deployed
peers. The two additional scopes keep that original protocol compatible and
permit independent deployment. Older peers can continue to use their existing
grant sets. Rolling back the controller feature calls for draining outstanding
control acquisitions and withdrawing the two grants. Existing CAS, manifest,
Raft records and signed receipt encodings remain readable.

The three-node regression assigns the second chunk from C to B. B pulls its
bytes from A, then sends its signed receipt to C. The controller commits that
placement and checks the reopened namespace. The historical store-node
service and direct transport executor remain under
[#88](https://github.com/qigao/turboP2P/issues/88).
