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

Use the locked released family in `cmake/dependencies/linux-clang-x64.json`.
After restoring the SDK roots, select native Clang (Windows: llvm-mingw) and
configure with `cmake --preset native-release` (with an explicit toolchain when
needed), then build and test that preset. CI currently qualifies Linux x64
only; Windows, macOS, ARM64 and Android require native matrix qualification.

**Incomplete:** Mesh's product entry points, ICE and CHttp control services
still need a coordinated port to the checked lifecycle and current SDK
interfaces. Enabling Mesh, FlowMQ IPC or Raft M3 is a configure error until
that migration lands. No old SDK is resolved. The historical CoroNet test
and P2P examples remain migration inventory outside the active build; their
unported scenarios are not represented as passing. Pub/sub semantics,
cache and directory transfer behavior still need real product regression
coverage. TurboWasm remains blocked on a compatible released provider.

This is a staged production boundary, not a complete TurboP2P release.
