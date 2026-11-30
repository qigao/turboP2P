# Mesh Routing Protocol (MRP) — v1 design draft

Status: proposed separate protocol above [Fabric](mesh-fabric-v1.md). No generic multi-hop forwarding has been qualified at baseline `a67db9e`. Routing is optional: direct Fabric links remain usable without it. Final numeric wire IDs/offsets and the routing algorithm are chosen in implementation review, not implied by this draft.

## Responsibility

Routing consumes current authenticated Fabric adjacency facts per Network and exposes an explicit routed-delivery interface. It owns topology advertisements, route computation, path selection, next-hop admission, loop prevention, route lifetime and forwarding. Fabric does not know a remote route. Routing does not inspect application payload or own stream windows, retransmission, file contents or virtual IP prefixes. Physical P2P relay/ICE and VPN subnet/exit routes are different layers.

## Protocol contract

A route control advertisement is bound to Fabric/Network UID, current network generation and policy epoch, advertising member, topology epoch/sequence, bounded adjacency/reachability records, metric and expiry, signed by the authorized origin. Propagation rules, replay protection, capacity, expiry and withdrawal are explicit. A forwarding grant is separate from mere membership; advertisements from an ungranted origin cannot install transit rights. Compute deterministic next-hop selection from authenticated live topology. Do not hard-code a centralized or decentralized algorithm before the route policy is reviewed.

A routed DATA envelope contains immutable source/destination *member* IDs, Network UID and epochs, packet ID/sequence, next-protocol ID/version, exact payload length, and an end-to-end integrity/authentication context. Mutable next-hop/hop-budget is separate from the immutable authenticated fields. Every intermediate validates incoming link, current Network and transit policy, decrements a finite hop budget, enforces replay/loop limits and forwards only to an admitted adjacent next hop. No cross-Network forwarding by default; an explicit gateway service may terminate and reauthorize in a second Network, never rewrite source provenance silently. End-to-end encryption and authentication for private/application data must be provided by the endpoint security/transport contract; hop-authenticated forwarding alone is not a proof of original sender. Forwarders never require application plaintext.

A route miss, MTU failure, expiry, hop exhaustion or unavailable next hop returns an explicit error; there is no fallback to raw P2P, VPN or a central management server. Router does not report native next-hop send success as destination receipt. No asynchronous retry at Routing; transport or app owns its retry policy.

## Implementation sequence

R1: direct-delivery and routing interfaces use the same endpoint/next-protocol contract without requiring Routing for direct-only builds. R2: choose the topology protocol and canonical wire layout, implement bounded route store and forwarding, qualify three nodes A–B–C with no direct A–C link, a second isolated Network, route withdrawal, stale epoch, loop/hop exhaustion and non-forwarding member denial. Test actual non-IP payload and end-to-end authenticated origin. Only then advertise multi-hop capability. Reuse current NativeIO/P2P owners and existing meaningful native CI.
