# Split SDK production transition

The root product build now contains the actual P2P and Tunnel shared libraries.
P2P has exactly one CNet lifecycle: `p2p_create_v2`, identity/security
configuration, `p2p_start_nonblocking_v2`, `p2p_poll`, `p2p_stop_v2` and
checked `p2p_destroy_v2`. The CoroNet constructor, blocking loop, context
accessor, and adapter sources are removed. There is no compatibility runtime.

The existing `tests/salts_foundation` suite continues to build and run real
P2P/MMP/SG/Tunnel source tests (including link-wrap fault injection).
The root build runs the existing public lifecycle regression against the
actual P2P shared target, plus Tunnel tests. It is not an SDK consumer test.

The native release locks are in `cmake/dependencies/linux-clang-x64.json`
and `cmake/dependencies/windows-llvm-mingw-x64.json`. Use the selected
toolchain and SDK roots with `cmake --preset native-release`. The Linux x64 CI
job covers multiple product configurations, including Compute. The Windows
x64 LLVM-MinGW job builds Routing, VPN, Stream, Object, Management and the
TurboRaft 0.3.2 namespace. CTest runs the full Windows suite for this graph,
including the local namespace, WAL, three-voter cluster, CHttp gateway and
routed Mesh paths. The tunnel proxy tests use the pinned Wintun x64 DLL.
A second Windows x64 job enables Media and Compute against the released
TurboWasm 0.4.0 LLVM-MinGW SDK. It runs the full root suite, including
multisource media pull, real Wasm guests and the Windows execution node's
`PLATFORM_UNSUPPORTED` result. The isolated execution worker requires Linux.
Other architectures, macOS and Android still need qualification.

FlowMQ IPC still fails at configure time. The historical CoroNet test and
P2P examples remain migration inventory outside the active build. Pub/sub
semantics, cache behavior and directory transfers still need product regression
coverage.

This is a staged production boundary, not a complete TurboP2P release.

## Mesh data-plane checkpoint

The root now builds the production Mesh shared library by default, including the
existing MMP runtime and multi-network data plane. The historical control-plane
CMake graph is retained only in `mesh/ControlPlaneMigration.cmake` as migration
inventory, never included by the active build. Real path and multi-network
regressions link the production Mesh/P2P libraries. ICE signal/owner code has
been deleted; retired wire discriminants are rejected, nonempty STUN config
is unsupported, and diagnostics stay zero. No raw selected-pair transport.
Mesh/Fabric stop and destroy now return status, preserve ownership on failure,
and reject destruction during callback dispatch. Stop is terminal; callers must
check the result and retain the handle on failure. HTTP/controller/daemon,
FlowMQ/Raft/Wasm and cross-platform validation remain open. Tests and examples
outside the active target graph remain unqualified migration inventory.

## Control transport checkpoint

The production Mesh target includes the signed Agent sync codec, durable
outbox, persistence worker, Controller session, and CHttp adapters. Outbox
publication uses Base fs_replace_durable; a POSIX open-description flock (Windows
LockFileEx through Base) excludes both in-process and cross-process writers.
The Controller uses the public CHttp::App ACE graph, not the private Server
engine. One bounded App worker owns the domain; the actual disk worker owns
persistence. Both routes require H2 and the verified TLS leaf. Northbound
submit additionally checks a pinned certificate and the supplied signature
identity/command authorizer. Timeout/cancellation abandons the response,
not the accepted durable mutation. There is no automatic POST retry.
The existing session regression now also exercises the actual H2 routes and
reopens the stored ACK. The receipt is constructed by the test; the separate
Agent WAL/provider execution and rotation, CLI/daemon, and optional services
are not yet qualified. Historical Iris callers remain unported inventory.

## Agent domain and persistence checkpoint

The production Mesh library now includes the existing typed desired documents,
policy, resource and operation state, SPSC channel, domain owner, reconciler,
checkpoint, authenticated WAL and dedicated persistence worker. Port their
filesystem, queue and thread APIs directly to SaltsBase 0.1.11. The WAL and
checkpoint writer locks exclude another writer even within the same process.
Initial WAL creation, checkpoint publication and WAL compaction use Base's
fs_replace_durable; an ambiguous WAL replacement faults the handle. A failed
checkpoint publication never authorizes WAL compaction. Existing tests now
link the actual Mesh library rather than an isolated replacement build.
This is a source checkpoint awaiting native CI, not a qualified Agent runtime:
old Iris/CoroNet Agent ingress, execution provider and runtime remain unported.

## Outbound Agent composition checkpoint

The active Agent owns the authenticated WAL and its desired/observed state,
not an inbound socket. The outbound CHttp H2 client and service run on one
caller-owned domain loop with bounded synchronous exchanges; CHttp owns its
I/O threads. Signed MMP ingress checks principal, node, session, time and
policy before queue publication. The old Iris listener is not a compatibility
route; remote Agent status/events/receipt HTTP endpoints and certificate
rotation require separate CHttp ports. Local query APIs remain available to
the owner. The runtime requires the caller's TLS material and explicit signed
HELLO identity, copies the management seed, verifies its public key and
retains partially closed handles on error. Automatic TLS identity derivation
and rotation remain open.

Native regression now includes the outbound service and a real H2 Controller
to Agent run with separate signing principals. It expects no receipt/provider
start before the Agent WAL commits, a provider ACK only after the terminal WAL
record, and recovery of the terminal operation and Controller ACK from both
stores. The provider is an explicitly injected test Builtin strategy, not
qualification of the isolated Native/WASM execution provider. Pending CI.

## TurboWasm v0.3.1 runtime checkpoint

The published Linux Clang x64 TurboWasm 0.3.1 ZIP is now pinned by size and
SHA-256 in the native product lock. All five split SDK archive digests and
versions match the upstream v0.3.1 sdk-lock.json exactly. The production Mesh
target resolves TurboWasm::Runtime from the restored package; the old raw
runner is restored with the actual v0.3.1 public header layout. The root
CTest builds two real import-free wasm32 guests from C and exercises the
production runner's digest, policy, exit value, fuel and output accounting.
No FlowMQ or TurboRaft dependency is introduced. No compatibility runtime
or automatically skipped execution test is used.

This is a pending CI source checkpoint for the raw runtime only, not the
full isolated execution worker. Agent/Execution Node dispatch, durable
provider claim/result handling, remote signed RESULT/ACK, OS isolation,
capability-gated host functions and the remaining platform profiles still
need actual product qualification. The import-free guest is deliberately
not a remotely downloadable arbitrary executable.

## WASM worker and result persistence checkpoint

Restore the native execution Store, Orchestrator, Service, Worker, Egress
and Sender into the actual Mesh shared library. The Store uses the current
SaltsBase filesystem APIs and durable namespace publication, an open-file
writer lock on POSIX, and fences reads/mutations on ambiguous publication.
A missing file is distinguished from a failed lookup; an existing corrupt
snapshot is not overwritten. Interrupted RUNNING work remains
FAILED_INDETERMINATE rather than silently executed again. The store format
has integrity checks and signed results; local journal tamper/rollback
resistance still requires a separately trusted storage/key policy.

Restore the existing Store and Orchestrator regressions. The first successful
command runs a real import-free TurboWasm guest on the bounded Worker, with
a genuinely signed issuer Grant, durable signed RESULT and exact duplicate
recovery after reopen. Preserve the existing queue pressure, Egress and
sender checks; those sender checks are local callback/transport fixtures,
not a real CNet session. Native CI on this checkpoint is pending. This
does not yet activate the execution Node's network dispatch or an OS
sandbox. Egress full currently rejects publication (durable RESULT stays
in Store); explicit retry/credit and business ACK gates remain open.

## Execution Node and bounded Egress admission

Restore the production Execution Node source to the native Mesh graph.
One owner-only admission count minus the original Egress consumption
count bounds all accepted-but-undelivered jobs, including queued/running
work. Every accepted job reserves one result slot before the Worker runs.
The full Egress rejects new work as BUSY rather than losing a completion
or blocking the I/O owner. Unexpected publication failure fences further
admission and checked teardown. No second scheduler, broker or retry loop.
Native executable deployments are excluded from the raw WASM Node.

The actual Node regression uses an Egress capacity of one and a larger
Worker queue, verifies BUSY before and after publication, then consumes
and explicitly submits the duplicate to recover the identical signed
result. Enable the existing real signed multi-SG execution and disconnect
regression against the native Mesh and P2P product libraries with
MESH_SG_REAL_EXECUTION. Native write terminal and authenticated remote
result are separate facts. The existing disconnect fixture may explicitly
abandon an ephemeral retained result for cleanup, not a production ACK.
A durable remote business ACK and OS sandbox are still open. CI pending.

## Explicit failed-delivery reconciliation

After a native RESULT write failure, the original sender remains fenced.
After closing admission and joining its Worker, the owner may explicitly
park the exact failed signed result. It verifies command/correlation/digest,
requester node, trusted execution signature and byte-identical persisted
RESULT before releasing the volatile Egress head and its credit. It must
never release an in-flight callback, STATUS-only response, mismatched
head or faulted Store. This action is not delivery, does not mark business
ACK, and does not compact the journal. The original result remains in the
Store; an explicitly repeated still-authorized command on a fresh Node
can retrieve it without re-execution. No automatic network replay.

Real multi-SG disconnect regressions now use the checked production park
API instead of editing sender fields. The tests reject parking in-flight
and wrong requester/request digest, reopen the same Store after teardown,
and check the original result signature/generation. The local Node
regression also repeats the command after a full destroy/reopen.

Remote business ACK still requires a signed requester-bound receipt,
durable requester acceptance, durable executor-side ACK metadata and
a separately defined retention/retirement policy. This checkpoint does
not yet implement that wire protocol or a query after Grant expiry.

## Remote business ACK: executor-side persistence checkpoint

The raw WASM execution journal now records the authenticated requester
mesh/node/principal atomically with command admission. A same-ID command
from a different authenticated requester conflicts, even when the request
digest is identical. The canonical COMMAND_RESULT_ACK receipt is 308 bytes,
domain-separated and signed by the requester management key. It binds the
mesh, requester node/principal, executor node, command, correlation,
request digest, and BLAKE2b-256 of the full canonical signed RESULT payload.
The executor validates the known result signer, original requester binding
and exact receipt signature before durably committing ACK metadata. Repeated
identical ACKs are idempotent; conflicting or tampered receipts fail closed.

The snapshot format is explicitly v3 (980-byte records); old v1/v2 files are
rejected rather than interpreted or silently migrated. The local unbound
Store API remains a distinct local provider journal use case, not eligible
for a network ACK. Neither network send nor ACK causes automatic compaction:
network-bound terminal entries cannot be forgotten via the local-provider
retirement API until a replay-safe retention policy is designed.

The production Node regression exercises this contract using a real
TurboWasm Worker RESULT and a distinct requester test key, verifies rejection
of wrong requester/signature/digest/length, durable ACK idempotency, retained
dedupe and restart recovery. It calls the Store only after joining the
Worker. This checkpoint does NOT yet deliver ACK over CNet/MMP, persist
requester-side acceptance, or expose online executor ACK admission; the
next stage must use a bounded asynchronous Worker job rather than disk I/O
on the network owner. No implicit acknowledgement or automatic retirement.

## Requester durable RESULT inbox

The requester has its own identity-bound HMAC-authenticated ledger,
separate from executor Store. Reuse the existing durable outbox snapshot
engine as a bounded immutable record substrate (no claims, sends or
compaction exposed). Each command reserves at most two records: trusted
request binding (registered before send) and the full verified signed RESULT.
A dedicated one-thread worker owns all mutations. An operation is copied
into one fixed slot; a completion is retained until explicitly consumed.
The API never yields an ACK from an uncommitted response, unknown request,
wrong recipient/origin/signer/digest, storage failure or ambiguous publish.
After reopening, the same identity/key and exact durable binding/RESULT
produce the same deterministic requester-signed ACK. No key or identity
rebinding; no expiration-driven guest replay. The outbox open path also
distinguishes ENOENT from other filesystem lookup errors.

This is the requester persistence boundary, not automatic RPC integration.
The caller must complete REGISTER before send and submit only an owned
authenticated MMP RESULT to ACCEPT. No online ACK wire kind/dispatch or
executor asynchronous ACK admission is activated in this checkpoint.
Storage is bounded and intentionally not compacted until retention policy;
HMAC integrity does not by itself prevent rollback to older valid snapshots.

The actual Node regression now creates an independent requester inbox
before submitting the real guest. It verifies one-command capacity reserves
space for its RESULT, retained completion backpressure, immutable signer
binding, reopen of pending binding, rejection of wrong origin/signature,
durable RESULT before ACK, exact duplicate and restart recovery, wrong
authentication key rejection, and no discarded completion on close.
The resulting ACK is used by the existing executor-side Store test.
The response transport metadata is a local fixture; this is not yet an
MMP ACK round trip. Exact-head CI pending.

## Authenticated MMP RESULT_ACK network checkpoint

Reserve MMP kind 0x34 and explicitly negotiate EXECUTION_ACK alongside
TARGETED_RPC and NODE_EXECUTION. The ACK is targeted, non-forwardable,
session-authenticated, operator-authorized and carries the independently
signed canonical receipt. The outer envelope mesh/requester node/principal
and executor target must match its inner receipt. Replay gating is unchanged.
Outbound ACKs use the original terminal CNet/Noise send path (not the
synchronous result/status helper). The receiving callback copies a valid
typed event into one reserved ACK slot on the existing Execution Worker.
Only the Worker verifies the exact persisted RESULT and commits receipt
metadata; explicit completion consumption releases that slot. Checked
shutdown/destroy retains an outstanding ACK completion. No second Store
writer, no broker and no result retirement.

The real 2/4 SG Final normal-execution test registers the requester's Inbox
before sending, uses the actual authenticated RESULT event, persists and
reopens the Inbox, rejects a tampered inner receipt at send preflight,
then sends two distinct MMP envelopes carrying the same receipt. It checks
the original SG Final's native send terminal separately from executor
durable ACK completion, identical generation after duplicate ACK, exactly
one guest invocation, and the persisted receipt after executor reopen.
Existing disconnect tests still exercise retained failed RESULT delivery,
not automatic ACK retransmission. Composition is explicit in the test
application using the production APIs; general runtime clients must adopt
the Inbox/Node lifecycle and explicit retry policy. No automatic result
retirement or OS sandbox is introduced. Exact-head CI is pending.

## ACK framing correction (#165)

The initial ACK network composition passed the raw 308-byte receipt to
MMP. This violates the existing canonical-TLV requirement for every MMP
payload and the signer rejects it before transport admission. Preserve the
308-byte durable signed receipt and v3 Store format; encode a single field
(type 1, length 308) as the 312-byte network payload. Reject raw receipts,
wrong field/length and trailing bytes. Unwrap before checking the inner
signature and copying the immutable receipt to the original Worker. No
codec exception or fallback. The real SG test now distinguishes structural
rejection of raw receipt from typed AUTH_FAILED for a tampered canonical
receipt, followed by valid repeated ACKs. Keep original acceptance gates.

## Explicit ACK delivery owner

Introduce a single address-stable ACK attempt object. Prepare requires an
Inbox ACCEPT/RECOVER durable completion and exact trusted executor key
and requester receipt verification. Send binds the active runtime's
configured mesh/node/principal, constructs a fresh signed envelope using
the existing CNet terminal path, and retains one local attempt until its
original native terminal or rejected admission is explicitly taken.
Neither native success nor failure deletes durable Inbox records. A new
attempt must be explicitly prepared, preferably after recovering the same
receipt from disk, and uses only the currently authenticated session.
No replay of old encrypted bytes, hidden retry scheduler, remote
ACK-of-ACK or automatic retirement is introduced.

The new native ACK reconnect regression uses two real standalone
authenticated CNet/MMP runtimes and a genuine prestaged WASM guest.
The requester registers before send, accepts the actual RESULT on its
callback, prepares the ACK attempt, rejects a wrong-runtime identity and
premature reuse, and disconnects the executor's actual peer after ACK
admission. It waits for the original native terminal and new authenticated
connection, recovers the same receipt from reopened Inbox, then explicitly
sends a new envelope. The first native write may win or lose the actual
close race; the invariant is exactly one durable ACK generation mutation,
one guest execution, and the recovered identical ACK after executor reopen.
No claim of deterministic packet loss, automatic retry, or ACK-of-ACK.
Exact-head CI pending.

## Explicit ACKed RESULT retirement and permanent replay tombstones

Do not delete command IDs on ACK, timeout, or Grant expiry. A new Grant
or request may reuse an ID; a time-based removal alone cannot prevent
re-execution. Add v4 variable-record executor snapshot (strictly rejects
v1-v3). Full records remain 980 bytes; retired records contain the common
72-byte prefix, original 308-byte signed receipt and 32-byte original
trusted executor signer key (412 bytes, saves 568 bytes per record).
Compaction requires a terminal network-bound command, complete RESULT,
durably committed ACK and exact trusted signer verification. Use explicit
maintenance after checked Node shutdown, no pending Worker/ACK/Egress
or native terminal. Atomically replace the snapshot and retain failure
fencing. Reopen validates record sizes, exact count/consumption, checksum,
receipt structure/signature and command/digest binding. Local storage
remains trusted; this is not protection against malicious rollback.
Old valid ACK is idempotent against the tombstone; changed receipt or
signer is rejected. A repeated authenticated exact command receives
nonretryable RETIRED STATUS (9); mismatched requester/digest conflicts.
No guest reexecution, no automatic retirement or expiry. Tombstones
still occupy bounded journal slots; disk shrink is not capacity release.
A future replay-safe namespace/floor or separate bounded tombstone index
must address long-running capacity. The requester retains its actual
RESULT/ACK, and its Inbox retention remains independent.

Tests include mixed full/tombstone snapshot reopen, byte-size reduction,
no pre-ACK or live-worker retirement, invalid signer/receipt, retained
capacity and dedupe, and real WASM/ACK reconnect followed by compaction,
restart, fresh duplicate ACK and actual MMP RETIRED STATUS on replay.
Exact-head qualification pending.

## Independent active and tombstone budgets

The v4 wire/disk record layout is unchanged. Separate the active journal
from a dense sorted tombstone index (binary search on command ID), with
explicit independent capacity at open and node configuration. Compaction
atomically moves a terminal ACKed network command into the archive and
releases its active slot, within the same durable snapshot. Full archive
rejects compaction without state mutation, and the original result/receipt
remains available. Old tombstone ID is checked before active allocation,
including when active capacity is exhausted. Reopen rejects insufficient
active/archive capacity, duplicate identities across partitions and
corrupt records. No tombstone deletion, TTL or eviction. Local-only
provider storage explicitly uses zero archive capacity; the inactive
meshd composition config selects the bounded maximum (16384).
The mixed-store test now demonstrates actual active slot reuse, archive
full rejection, explicit archive expansion, preserved old receipts and
reopen of both partitions. This reclaims active capacity only up to the
configured historical budget, not unlimited lifetime operation. A future
issuer-enforced namespace/retention fence or durable indexed storage
remains a separate design. Trusted local storage assumption unchanged.
Exact-head CI pending.

## Restricted Linux WASM process execution checkpoint

Restore the existing dedicated worker to the active split SDK graph on
Linux x86-64/AArch64, using SaltsBase Core Process (no legacy process
runtime). Only trusted local prestaged worker/optional launcher files
with exact digests may be invoked; clean environment, no shell, bounded
pipe capture, request/response HMAC over a per-child key, and wall
deadline bounded by min(request deadline, policy timeout) minus parent
preflight. The HMAC is an IPC binding, not attestation of a compromised
child. Parent owns the native child/group until termination/reap.
Worker and runtime files must remain trusted/immutable (digest-to-exec
race against a malicious local file owner is outside this checkpoint).

The standalone trusted helper has no Mesh/P2P connection, Store or
management private key. It closes inherited non-stdio fds at startup,
disables dumps and applies separate hard address-space, CPU and file
size limits. Only after the exact module bytes are copied and verified,
before TurboWasm parsing/instantiation, it closes stdin, limits descriptors,
sets no_new_privs and installs an architecture-checked default-deny
seccomp filter. No filesystem open, socket, process/thread creation,
exec, executable memory mapping or ambient host APIs. Kernel >=5.9
close_range is mandatory; setup failure rejects execution. The raw
import-free ABI and TurboWasm limits remain; native binary execution
and the old direct-test bypass are removed from this active process path.
The trusted worker/loader runs before the guard; this is not a complete
hostile-local-environment or kernel-escape security proof.

Linux native tests run the real guest, actual kernel capability probes,
and separate trusted fault executables for hang, crash and output overflow.
The existing real CNet ACK reconnect/retirement regression configures
this process callback on Linux and checks exactly one launched guest even
after duplicate ACK and request replay. In-process Node mode is still
available in other existing tests/configurations; general production
composition must explicitly select the process runner. No claim of a
Windows/macOS/Android sandbox, exact guest stack enforcement, WASI or
Mesh Host APIs. Exact-head CI pending.

## Mandatory restricted execution Node composition

CI #170 qualified the initial Linux process boundary (35 native tests).
Every production Execution Node now owns and copies its configured restricted
process profile. Remove the arbitrary runner/context fields from the Node
configuration. Before opening Store or starting Worker, verify the pinned
worker/launcher digest, launch the same trusted worker with a bounded
startup probe, actually install rlimit/seccomp, and require its exact probe
response. Probe is not a guest launch or attestation. The real process runner
is the only Node execution callback. Unsupported OS builds explicitly reject
execution Node initialization; forwarding and protocol handling remain
available. No silent in-process fallback. Low-level raw runner/orchestrator
component tests remain distinct from remote production Node composition.
Node owns process lifecycle across shutdown, and copies path/argument values.
The active native Node, real 2/4 SG and ACK reconnect tests require the
actual helper executable and count its guest launches; after durable
replay/retirement the restarted Node must launch zero guests. Also reject
missing profile, wrong digest and a digest-matched unrelated successful
executable before Store creation. Inactive example composition now passes
the profile instead of injecting a callback; full meshd port remains open.
Actual Linux x64 qualification pending. Non-Linux backend support is not
claimed. Trusted local worker/launcher and immutable loader assets remain
a requirement, and isolated execution still exposes no host imports.

## First explicit Mesh Host capability: immutable inline input

CI #171 qualified mandatory isolated Execution Node ownership. This stage
introduces INPUT_READ (bit 7), with two exact profiles: raw import-free,
or raw plus INPUT_READ. The existing signed Grant, host policy and hard
policy must all authorize the new capability; input is the exact signed
request's inline bytes, at most 4096, with independent SHA-256 validation
and effective input budget checks in parent and child. No M3 object,
external filesystem, service, HTTP or provider resolution. Only the
namespace mesh.input.v1 admits read(offset,dst,len)->i32 and optional
size()->i32, with exact i32 signatures, one private memory32, no start,
duplicate/unknown import rejection. Use TurboWasm 0.3.1 protected
memory_write64, charge attempted host calls and successful cumulative
copies, trap invalid ranges, stop on quota/interrupt; do not expose
guest pointers or descriptors. Child response counters are bounded again
in parent. OS seccomp and restricted process startup are unchanged.
Real guest checks four specific bytes and repeated reads, with signed
result counters 3 calls/6 bytes. Regression includes missing capability,
bad digest, input/call/copy budgets, invalid guest destination and unknown
import. Existing CNet ACK reconnect/retirement test now sends the actual
signed inline request to the restricted child. CI pending. This is
a pure local data import, not yet an external Mesh service/object broker.

## Bounded digest-only output capability

After CI #172, add explicit OUTPUT_WRITE (bit 8), independent of INPUT_READ.
The exact profiles remain raw plus independently granted input/output bits.
mesh.output.v1.write(src,len)->i32 uses protected guest-memory reads only,
a wiped 4096-byte scratch, and an incremental SHA-256; no OS stream or
external side effect. Require OUTPUT_DIGEST, exact namespace/signature,
one private memory32 and no start; share host-call and copy budgets
across input/output; apply effective stdout budget plus a 1 MiB hard
total ceiling and 4096-byte chunk ceiling. Only a successful zero-exit
invocation commits its ordered byte count and digest into the existing
signed RESULT fields; trap, quota failure or nonzero exit discards partial
output, while actual usage remains accounted. Parent verifies output
mode, capability, counters and empty-digest semantics on authenticated
child IPC. No change to OS sandbox, RESULT wire layout, journal or ACK.
This is digest-only output: the actual bytes are not persisted or
retrievable; M3 artifact publication requires a separate durable broker
and content-addressed storage gate. Actual guest fixtures test ordered
writes, missing permission, wrong output mode, shared quotas, invalid
guest source, nonzero exit and partial-output discard. Restricted child
and real CNet ACK reconnect/retirement tests use combined I/O and exact
SHA-256 of output. Exact-head CI pending.

## First M3 broker substrate: verified local immutable object snapshots

After CI #173 (digest-only output), restore the preexisting M3 v1 chunk
CAS layout through the released SaltsBase FS API. One process-exclusive
owner, retained no-follow root handles, full chunk digest verification,
exclusive staging, Salts durable replace and ambiguous-publication fence.
Retain trusted local CAS directory/ancestor assumption for pathname-based
durable publication. Directory-creation durability and replica receipts
remain separate qualification; this is not activation of M3 distributed
storage, namespace resolver, Raft or FlowMQ.

Add a bounded, owned, read-only object snapshot: the trusted caller must
already authorize the exact SHA-256 Object CID and length; the manifest
must match it. Reconstruct manifest chunks in order, checking every
complete chunk and the final whole-object digest, with no partial
publication. Cap one snapshot at min(authorized byte budget,16 MiB),
1024 chunks and 1024 placement entries. Reads are exact bounded copies;
no path, native handle or guest pointer is exposed. The snapshot survives
CAS close/change and must be destroyed explicitly. This is a local
staging substrate, not yet an Execution Node input binding or a remote
authorization API. Tests exercise actual CAS publish/reopen, exclusive
owner, idempotency, enumeration, missing/altered chunks, swapped order,
wrong CID, limit and range rejection, final symlink denial and independent
snapshot lifetime. No new WASM capability or external I/O enabled.

## Explicit OBJECT_READ local CAS mount

CI #174 qualified CAS/snapshot. OBJECT_READ (bit 9) is separate from
INPUT_READ and mutually exclusive with it. A node with effective object
capability must configure a bounded local catalog (max 64) and exclusive
CAS. Catalog entries copy exact requester mesh/node/principal and
manifest; the signed Grant has exactly one mount ID: first 16 bytes of
BLAKE2b-256 over domain MMP-OBJ-MOUNT1 (16 bytes including zeros), mesh,
node, principal, SHA256 algorithm byte, big-endian length and full digest.
The full requester and CID must also match the trusted local entry.
Authorization precedes journal allocation; duplicate result/retired
requests check scope but never load object bytes. A fresh claimed command
stages the complete verified snapshot on the existing worker; elapsed
staging time reduces remaining execution budget. The current local
synchronous disk read cannot be interrupted mid-syscall; no remote fetch.
IPC appends exactly the object length to the authenticated canonical
request. Its digest binds the bytes, and the parent and child independently
verify them. Child applies OS resource limits before receiving the object,
rejects truncated/trailing input, and retains original seccomp guard before
Wasm parse. Only mesh.object.v1 size/read and optional independently
authorized digest output are available. Read <=4096 bytes per call;
16 MiB maximum object, input/copy/call limits apply. The real CNet
regression uses a 128 KiB object with a read crossing a two-chunk
boundary; checks out-of-scope signed mount, requester, digest and input
budget before journal mutation; then runs actual restricted guest and
ACK/compaction/restart, deletes CAS bytes and verifies RETIRED replay
launches no guest. Separate process test checks missing/tampered object
before spawn. No guest path/FD, external I/O, remote namespace lookup,
or actual output artifact publication; meshd YAML object configuration
and other OS backends remain outside this gate. Exact-head CI pending.

## TurboWasm 0.4.0 and matching SDK checkpoint

CI #175 qualified OBJECT_READ against 0.3.1. Upgrade the Linux x64
release lock as one coherent family, following the producer's
cmake/ci/sdk-lock.json at 0d844f611bf37cffc03cf6e14f4f302dee553817:
Base 0.1.11 and cache 0.1.9 unchanged; CMeta 0.1.12,
SaltsCNet 0.1.22, SaltsUtils 0.1.11, CHttp 0.1.8, TurboWasm 0.4.0.
Original published archive names, sizes and SHA-256 digests are pinned.
Keep existing Runtime-only linkage and all real native, process, CNet,
M3 object, signed RESULT/ACK and focused sanitizer regression tests.
The public Runtime/module/link/instance/value/execution/status headers
used by the isolated worker are unchanged from 0.3.1. No compatibility
shim, new probing workflow, installer or consumer test. Native producer
CI 46322196231 passed all seven platform jobs and aggregate; Android is
cross-build/install qualification only. TurboP2P's exact-head Linux x64
CI is still required.

0.4.0 exposes database lifecycle/bridge/worker/native provider SDK and
application WIT, not a WASI database standard. Keep DatabaseNative
(TurboDB 0.1.9 plus matching drivers) out of the isolated child and the
Runtime-only dependency graph. A future database capability must use
parent-side authority, explicit per-guest alias/statement templates,
bounded authenticated IPC, generation-checked pending host waits,
native worker terminal receipts and checked teardown. Do not grant
ambient SQL, paths, endpoints, credentials, direct sockets or automatic
write retry. SQLite read-only is the first intended gate; MySQL/Redis
and transactions need their own authorization and indeterminate-effect
qualification. No database integration or OBJECT_WRITE claim in this
dependency-only checkpoint.
