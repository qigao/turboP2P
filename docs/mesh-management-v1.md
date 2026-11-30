# Mesh Management Protocol (MMP) — v1 design draft

Status: management boundary refinement of existing signed MMP/1.1, not a new wire implementation. See [Fabric](mesh-fabric-v1.md), [Routing](mesh-routing-v1.md), [Transport](mesh-transport-v1.md), and [Service](mesh-service-v1.md).

Management configures the owners; it is not the foundation, data router or transport. It can use existing authenticated MMP over P2P and CHttp northbound, without another socket/poll owner. A network may run with locally provisioned signed snapshots and service grants while the management daemon is unavailable. Expiry/revocation rules remain effective; no fail-open fallback. Management cannot send traffic on behalf of a service merely because it can configure that service.

## Ownership

- Fabric owner: current signed membership/network snapshots, link lifecycle, admitted protocol frames.
- Routing owner: current topology/route policy and authorized next-hop state.
- Transport owner: limits, active channels, credit and definitive local terminals.
- Service owner: exact service grants, app resources, application completion.
- Management: desired state, configuration transactions, policy/identity provisioning, status, monitoring, audit and deployment control. Observes snapshots and submits authorized changes to the original owner; no second copy of mutable network facts.

Network-control exchanges (member admission, topology and route advertisements, transport OPEN/ACCEPT) belong to their respective layer protocols, even if management distributes a desired configuration. Administrative operations require explicit scoped management grants. Network negotiation features, node membership, transit authority, administrative permissions and application capabilities are distinct.

## MMP migration contract

Retain existing canonical signed envelope, peer/session identity, target, replay gate, expiry, bounded payload, typed dispatch and original native write terminal. MMP clock is realtime for signed envelope/certificate validation; local scheduling/leases use monotonic time. Current 0x50/0x51 scoped ticket control is optional authorized metadata and uses existing Service Authority. Do not turn it into a generic app data bus. Current execution request/status/result/ACK metadata may remain in management only for explicit administrative execution; ordinary compute/RPC uses its service protocol. ARTIFACT_REQUEST/RESPONSE bulk bytes 0x35/0x36 are temporary and must be deleted after actual File/Object transport migration. DHT service publication is reachability, not authorization. Shared Fabric must not be stopped because a management service denies an application request; physical security failures still terminate the affected peer.

## Acceptance

M1: management-only configuration independent of application targets; apply versioned signed Network/routing/service policy snapshots and verify owner status, no inferred grant. M2: real shared Fabric and independent service traffic continue with MMP absent, and under bounded concurrent management load; deny administrative operations and wrong service grants without changing unrelated data paths. Retain explicit expiry/teardown, replay, authorization and native-terminal tests, no duplicate or installer/consumer CI. Preserve #197 evidence and migrate obsolete protocol/API callers, no compatibility facade.
