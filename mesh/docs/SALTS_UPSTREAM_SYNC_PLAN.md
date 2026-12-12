# TurboP2P 上游 Salts SDK 同步与分阶段迁移清单

## 背景与目标

`turbo-p2p` 当前 `master` 分支仍基于旧版 CMake + `TurboUtils` / `TurboParser` / `TurboNet(CoroNet)` / `TurboHttp(Iris)` / `TurboRaft` / `FlowMQ` 依赖体系，且 `vcpkg.json` 残留未使用的 `cjson` 依赖。同级项目（`nanogui`、`salts-base`、`cmeta`、`salts-utils`、`salts-cnet`、`chttp`、`salts-net`、`turbowasm`）已全面迁至 Slate + GitHub Release 发布的模块化 Salts SDK。

本阶段先完成基础同步与事实核查：
1. 移除 `vcpkg.json` 中未使用的 `cjson`（JSON 统一由 `salts-base` 的 `json_parser` 提供，对应 `include/json_parser.h` 与 `share/slate/json_parser/pkg.json`）；
2. 参照 `C:\projects\cpp\nanogui` 新增 [`slates/SDKReleases.json`](../../slates/SDKReleases.json) 与 [`tools/slate/restore_sdks.py`](../../tools/slate/restore_sdks.py)，固定各上游 GitHub Release 版本与 SHA-256；
3. 按 `windows-llvm-mingw-x64` 恢复最新预构建 SDK 至本地 `build/sdk/windows-llvm-mingw-x64/`（不提交到 Git），并核验所有 `*-sdk-manifest.json` 与 `share/slate/*/pkg.json` 的真实依赖版本。

## 已同步上游 GitHub Release 与 ABI 核验（2026-12-11 `事实`）

恢复命令（从仓库根目录执行）：

```powershell
python tools/slate/restore_sdks.py --profile windows-llvm-mingw-x64 --sdk build/sdk/windows-llvm-mingw-x64 --archives build/sdk-archives
```

| 上游包 | 固定版本 | 本地恢复路径（`windows-llvm-mingw-x64`） | 核验结果与兼容性 |
| --- | --- | --- | --- |
| `qigao/salts-base` | `v0.1.17` | `build/sdk/windows-llvm-mingw-x64/salts-base` | 核心基座（`salts`/`json_parser`/`cmd_parser`/`selector`/`uri_parser`/`native_io`/`tinytest`），仅含 Slate `pkg.json` 与 `pkgconfig`，无 CMake config |
| `qigao/cmeta` | `v0.1.16` | `build/sdk/windows-llvm-mingw-x64/cmeta` | 与 `salts-base 0.1.17` 完全匹配（SHA-256 一致） |
| `qigao/salts-utils` | `v0.1.17` | `build/sdk/windows-llvm-mingw-x64/salts-utils` | 与 `salts-base 0.1.17` + `cmeta 0.1.16` 完全匹配 |
| `qigao/salts-cnet` | `v0.1.30` | `build/sdk/windows-llvm-mingw-x64/salts-cnet` | 与 `salts-base 0.1.17` 完全匹配，提供 `cnet` 与 `salts_crypto` |
| `qigao/chttp` | `v0.2.5` | `build/sdk/windows-llvm-mingw-x64/chttp` | 与 `salts-base 0.1.17` + `cmeta 0.1.16` + `salts-utils 0.1.17` + `salts-cnet 0.1.30` 全部精确匹配 |
| `qigao/turbowasm` | `v0.5.1` | `build/sdk/windows-llvm-mingw-x64/turbowasm` | `abi=mingw`，独立 `share/slate/turbowasm/pkg.json`（`dependencyVersions: None`），可直接配合主基座使用 |
| `qigao/salts-net` | 同级源码集成（`slates/LocalDeps.json`） | `../salts-net` | 已在阶段 8 通过同级源码构建与 `cnet 0.1.30` / `cmeta 0.1.16` 对齐，解锁 `SaltsICE` 全功能 |
| `qigao/flowmq` | 同级源码集成（`slates/LocalDeps.json`） | `../flowmq` | 已在阶段 9 通过同级源码构建对齐 `salts-base 0.1.17` / `salts-cnet 0.1.30`，解锁 `FlowMQ 1.5.0` IPC 与网络控制面 |
| `qigao/turboraft` | 同级源码集成（`slates/LocalDeps.json`） | `../turboraft` | 已在阶段 10 通过同级源码构建对齐 `windows-llvm-mingw-x64`（补齐 `cserde` 依赖），解锁 `TurboRaft 0.3.4` WAL 存储、控制面与 CNet mTLS 集群 |

## 模块与 API 映射表

| 旧依赖 / 头文件 | 新 Salts Slate Target | 新头文件 | 影响范围 |
| --- | --- | --- | --- |
| `vcpkg cjson`（未使用） | 已移除 | — | `vcpkg.json` |
| `TurboParser::Parser` JSON (`turbo_parse_json`/`turbo_json_*`) | `json_parser` (`salts-base`) | `json_parser.h` (`json_parse`/`json_object_*`/`json_serialize`) | `mesh/src/meshctl_product.c`、`mesh/src/meshctl_sse.c`、`mesh/src/mesh_product_controller_iris.c`、`mesh/src/mesh_product_controller_store.c`、`mesh/src/mesh_product_resource_compiler.c` 等 |
| `TurboParser::Parser` CLI (`turbo_cmd_*`) | 非退出静态命令表解析器（内聚于 `meshctl_product.c`） | —（上游 `cmd_arger.h` 在 `--help`/错误时调用 `exit()`，不适用于库内可测试的 `meshctl_product_parse`） | `mesh/src/meshctl_product.c`、`mesh/examples/meshctl.c` |
| `TurboParser::Selector` (`turbo_selector_*`) | `selector` (`salts-base`) | `selector.h` | `mesh/src/meshctl_product.c`、`mesh/src/mesh_product_controller_iris.c`、`mesh/src/mesh_product_inventory.c` |
| `TurboUtils::Core` (`turbo_fs`/`turbo_uuid`/`turbo_thread`/`tlog`/`platform`) | `salts` + `native_io` (`salts-base`) | `salts.h`、`core/*`、`file/*`、`threads/*`、`native_io.h` | 全仓 `p2p/`、`tunnel/`、`mesh/`（约 180 个文件） |
| `TurboNet::CoroNet` (`CoroNet.h`) | `cnet` + `salts_crypto` (`salts-cnet`) | `cnet/*`、`crypto/*` | `p2p/`、`tunnel/`、`mesh/` 所有网络与协程 owner |
| `TurboNet::Ice` (`turbo_ice.h`) | `SaltsICE` (`salts-net`) | `ice/*` | `p2p/`、`mesh/src/mesh.c` |
| `TurboHttp::TurboHttp` + `TurboHttp::Iris` | `chttp_client` / `chttp_app` / `chttp_server` / `chttp_s3` (`chttp`) | `http_client/*`、`chttp_app/*`、`http_server/*`、`s3/*` | `mesh/src/meshctl_product.c`、`mesh/src/mesh_control_iris.c`、`mesh/src/mesh_product_controller_iris.c`、`mesh/src/m3_gateway.c` |
| `TurboRuntime` | `turbowasm` (`turbowasm 0.5.1`) | `turbowasm` SDK `include/` | `mesh/src/mesh_mgmt_execution_runner.c` |
| `TinyTest`（旧断言宏） | `tinytest` (`salts-base`) | `tinytest.h` | `p2p/tests/`、`tunnel/tests/`、`mesh/tests/` |

## 分阶段迁移顺序与回滚策略

> 注意：仓库内已有历史分支 `refactor/split-sdk-integration`（`5d43b2b`），完成了部分 `p2p/`、`tunnel/` 和 `mesh/` 基础层向 Salts CNet/Core 的迁移；正式实施代码迁移前建议先评估是从 `master` 渐进迁入还是与 `refactor/split-sdk-integration` 对账合并，避免重复劳动。

1. **阶段 0（已完成）**：移除 `vcpkg.json` 的 `cjson`；落地 `slates/SDKReleases.json` 与 `tools/slate/restore_sdks.py`；恢复并验证 `windows-llvm-mingw-x64` 最新 SDK。
2. **阶段 1（已完成）**：落地根目录 [`slate.json`](../../slate.json)、[`slates/Platforms.json`](../../slates/Platforms.json)、[`slates/Toolchains.json`](../../slates/Toolchains.json)、[`slates/Dependencies.json`](../../slates/Dependencies.json)、[`slates/dependencies/qigao-x64-windows-llvm-mingw.lock.json`](../../slates/dependencies/qigao-x64-windows-llvm-mingw.lock.json)、[`tools/slate/restore_vcpkg_cache.py`](../../tools/slate/restore_vcpkg_cache.py)、[`.env.example`](../../.env.example)、[`vendor/module.json`](../../vendor/module.json)、[`mesh/module.json`](../module.json) 与 [`mesh/tests/module.json`](../tests/module.json)；接入 100% 版本对齐的 6 个 SDK（`salts-base 0.1.17`、`cmeta 0.1.16`、`salts-utils 0.1.17`、`salts-cnet 0.1.30`、`chttp 0.2.5`、`turbowasm 0.5.1`）以及 `qigao/vcpkg-cache v0.1.9` 的 `qigao-x64-windows-llvm-mingw` 依赖（`sqlite3`/`xxhash`/`zstd`/`zlib`），`slate doctor --preset release-mingw` 通过。
3. **阶段 2（已完成并全绿）**：迁移 18 个纯数据/控制面/存储模块（`mesh_mgmt_crypto`、`mesh_network_resource_id`、`meshctl_sse`、`mesh_product_resource_compiler`、`mesh_control_artifact_registry`、`mesh_product_controller_store` 等）至 `salts-base 0.1.17`（`json_parser.h`、`file/fs.h`、`threads/threads.h`、`core/uuid.h`、`tinytest.h`）、`salts-cnet 0.1.30`（`salts_crypto` RFC 8032 Ed25519 + SHA-256）、`vendor/monocypher` 与 `sqlite3`，零 OpenSSL 依赖；`slate test --preset release-mingw` 实跑 **7/7 测试套件（21 用例，391 断言）全部通过**。
4. **阶段 3（产品控制面 HTTP / Iris / CLI / Controller Runtime / 持久化 WAL & Checkpoint — 全部完成并全绿）**：
   - Wave A（纯控制面会话/outbox/调度）：迁移 `mesh_control_durable_outbox`（`salts_crypto_hmac` 替代 OpenSSL）、`mesh_control_durable_outbox_worker`（`threadpool_create_leader_followers`）、`mesh_control_controller_session`、`mesh_product_intent_dispatcher`、`mesh_product_intent_service`（含修复 `test_mesh_control_durable_outbox_worker.c` 栈结构未初始化 UB）。
   - Wave B（CHttp 0.2.5 服务端/客户端与产品 CLI）：迁移 `mesh_product_controller_iris`（通过 4 条参数化 `CHTTP_ACTION` 路由 `/v1/meshes/:mesh/:collection` 与 `/v1/meshes/:mesh/:collection/:item` 无损分发全部 29 条 AIP-136 接口 + `chttp_web_sse_stream` + CNet SHA-256 证书指纹归一化）、`mesh_product_inventory`、`mesh_product_controller_backend`、`mesh_product_controller_backend_worker`、`mesh_secure_file` 与 `meshctl_product`（迁至 `chttp_client` + `chttp_tls_profile` 严格 HTTP/2 mTLS、`chttp_body_sink` 流式 SSE、`uri_parser.h`、`selector.h`、`json_parser.h`、`file/fs.h`、`core/uuid.h` 与非退出 29 命令解析器；补齐 Windows 测试侧私钥文件 DACL 隔离）。
   - Wave C Cluster 1（证书生命周期 + Controller mTLS Runtime + Product Controller Service）：
     - `mesh_certificate_lifecycle` 完全零 OpenSSL 重写（基于 `salts_crypto` + `asn1` 的 PEM/DER 解析、序列号/UTCTime/GeneralizedTime、EKU `clientAuth`/`serverAuth`、BasicConstraints `cA=TRUE`、CA 签名验签与私钥 SPKI 匹配）；
     - `mesh_control_controller_identity`、`mesh_control_controller_iris`（`cmeta_reflect_data` 反射描述 + 互斥/条件变量单槽交接保障单 owner 线程语义）、`mesh_control_controller_runtime`（真实 `chttp_application` mTLS HTTP/2 服务端 + 可选额外控制器挂载）、`mesh_product_intent_runtime_adapter` 与 `mesh_product_controller_service`（修复析构顺序先停 `controller` 再释放 `api`/`backend_worker`）。
   - Wave C Cluster 2（持久化 WAL / WAL Worker / Checkpoint Store — 零 OpenSSL）：
     - 迁移 `mesh_control_channel`（`<queue/spsc_ring.h>`）、`mesh_mgmt_replay`、`mesh_control_owner`、`mesh_control_checkpoint`（`salts_crypto_sha256_*` 流式摘要）、`mesh_control_checkpoint_store`（`<file/fs.h>` + `salts_crypto_hmac` + 常量时间比较 `mesh_mgmt_crypto_equal_32` + `mesh_mgmt_crypto_wipe`）、`mesh_control_wal` 与 `mesh_control_wal_worker`（`threadpool_create_leader_followers` + `sync_mutex_t`，并修复早期失败路径 `wal.lock_file` 未初始化为 `SALTS_INVALID_FILE` 的隐患）。
   - 验证结果：`slate test --preset release-mingw` 实跑 **22/22 测试套件（86 用例，1,696 断言，0 失败，0 编译告警）全部通过**；`mesh/src`、`mesh/tests` 与 `vcpkg.json` 中已无任何 `cJSON`/`cjson` 引用。
5. **阶段 4（Agent 运行时、WASM 执行引擎、M3 存储/网关、同步/流媒体、Core/IPC 与 CNet 传输适配器 — 已完成并全绿）**：
   - **Cluster A（Control Plane Agent 运行时与端到端 mTLS）**：迁移 `mesh_control_iris`（CHttp 0.2.5 `CHTTP_ACTION` + `cmeta_reflect_data`）、`mesh_control_agent_http_client`（`chttp_client` + HTTP/2 mTLS）、`mesh_control_agent_service`、`mesh_control_agent_runtime` 与 `test_mesh_control_agent_controller_e2e`（真实 HTTP/2 mTLS 握手、证书轮换、旧叶 403 栅栏与 WAL/ACK 闭环）。
   - **Cluster B（节点执行引擎 + TurboWasm 0.5.1 + 零 OpenSSL）**：迁移 `mesh_mgmt_execution*`、`mesh_mgmt_execution_runner`（直连 `turbowasm 0.5.1` 静态库）、`mesh_mgmt_execution_process`（`<core/process.h>`）、`mesh_control_execution_provider`、`mesh_mgmt_execution_rpc_*` 与 `mesh_task_execution_guard`（10 个测试套件）。
   - **Cluster C（M3 存储/对象清单/SigV4/S3 网关/媒体/发布/Artifact Provider — 零 OpenSSL、零 Iris）**：迁移 `m3_chunk_store`、`m3_chunk_receipt`、`m3_chunk_replay*`、`m3_store_node`、`m3_object_manifest`、`m3_chunk_fetch_service`、`m3_object_download_service`、`m3_object_resolver`、`m3_namespace_local_store`、`m3_gateway_sigv4`（`salts_crypto_hmac`/`salts_crypto_equal`/`salts_crypto_clear`）、`m3_gateway_datapane`、`m3_repair`、`m3_gateway`（迁至 `chttp_application` + `cmeta_reflect_data`）、`mesh_media_*`、`mesh_release` 与 `mesh_control_artifact_provider`（13 个测试套件，含真实 `CHttp::App` + `CHttp::Client` 端到端 S3/SigV4/Range 206/HLS/Release 测试）。
   - **Cluster D（同步引擎、流媒体、Core/IPC 与 `CoroNet` -> `CNet 0.1.30` 传输适配器）**：
     - 同步与流媒体：`mesh_sync_engine`（`<file/fs.h>` + `<crypto/sha256.h>`）、`mesh_stream_data`、`mesh_stream_live_hls`（`<threads/threads.h>` `mtx_t`）、`mesh_stream_bind`（`salts_crypto_random`）、`mesh_stream_media_pull`、`mesh_stream_multisource` 与 13 个流媒体/同步套件；
     - Core/IPC/Mgmt：`mesh_control_outbox`（`<cstl/deque.h>` `deque_t`）、`mesh_node_ipc*`（`<queue/spsc_ring.h>` + `salts_crypto`）、`mesh_mgmt_peer_signer`（`<core/clock.h>` + `salts_crypto_random`）与 27 个核心单元套件；
     - **`CoroNet` -> `CNet 0.1.30` 适配器**：新增共享有界连接适配器 [`mesh_cnet_conn.h`](../src/mesh_cnet_conn.h) / [`mesh_cnet_conn.c`](../src/mesh_cnet_conn.c)，将 `mesh_mgmt_coronet_adapter`、`mesh_stream_coronet_adapter`（基于 `cnet_tls_export_channel_binding` 真实 RFC 9266 TLS 1.3 通道绑定）与 `mesh_stream_kcp_adapter`（基于 `cnet_packet_endpoint` + `CNET_KCP_SECURITY_PSK_V1` + `CNET_KCP_FEC_REED_SOLOMON`）全部迁至 `cnet`（4 个真实环回/协议套件）。
   - **验证结果**：`mesh/src/` 中已彻底清除所有 `openssl`、`<iris/iris.h>`、`cJSON`/`cjson`、`ring_buffer_spsc.h`、`<turbo_fs.h>`、`<turbo_thread.h>`、`<turbo_process.h>`、`<turbo_deque.h>` 依赖；`slate test --preset release-mingw` 全量实跑 **93/93 测试套件（408 用例，6,890 断言，0 失败，0 编译告警）全部通过**。
6. **阶段 5（守护进程、`tunnel/` 全模块与 `p2p/` 零 OpenSSL 基座 — 已完成并全绿）**：
   - **Mesh 守护进程与示例可执行文件**：迁移 `meshd_execution_config`（`<file/fs.h>`、`TURBO_P2P_WITH_P2P` 隔离）、`m3_gateway_main`（`chttp_application` + `m3_gateway_export_controller_v1`）、`mesh_controller_main`（移除 `<turbo_parser.h>`，使用 `<core/clock.h>`、`realtime_ms()`、`<file/fs.h>`、`sleep_ms()`）并接入 `mesh/module.json`（`mesh_execution_worker`、`m3_gateway_main`、`mesh_controller_main` 3 个可执行文件）及 `mesh/tests/module.json`（`test_meshd_key_file`、`test_meshd_execution_config` 2 个测试套件）；
   - **`tunnel/` 完整迁移至 Salts Core + `CNet 0.1.30`**：替换 `<platform.h>`、`<turbo_thread.h>`、`CoroNet`（`coro_context_t` / `turbo_stream_t`）为 `cnet_client` / `cnet_connection` / `cnet_connect` / `cnet_receive` / `cnet_send_buffer`、`sync_mutex_t`、`hrtime()`、`monotonic_ms()`、`sleep_ms()`、`<core/fmt.h>`、`<core/tlog.h>`（并修复异步 `cnet_close` 终态回调前 `tunnel_proxy_conn_destroy` 提前释放的生命周期隐患）；新增 [`tunnel/module.json`](../../tunnel/module.json) 与 [`tunnel/tests/module.json`](../../tunnel/tests/module.json)，6 个隧道测试套件全部迁至 TinyTest 2.x 并通过；
   - **`p2p/` 清除全仓最后 OpenSSL 依赖并落地 `p2p_primitives`**：`p2p/src/dht/kademlia.c` 替换 `<openssl/sha.h>` 为 `salts_crypto_digest(SALTS_CRYPTO_SHA1, ...)`，`p2p/src/crypto/p2p_crypto.c` 与 `p2p/src/security/p2p_noise_c_platform.c` 迁至 `salts_crypto` + `vendor/monocypher`；`vendor/module.json` 新增 `croar`，落地 [`p2p/module.json`](../../p2p/module.json)（`p2p_primitives`）与 [`p2p/tests/test_p2p_primitives.c`](../../p2p/tests/test_p2p_primitives.c)（验证 RFC 3174 SHA-1、RFC 4231 HMAC-SHA256、X25519、BLAKE2b、Cookie fail-closed、规范大端 Wire Codec、Vivaldi、Roaring Bitmap 与 SHA-256）；
   - **验证结果**：`mesh/src/`、`mesh/examples/`、`tunnel/`、`p2p/src/`、`p2p/include/` 全仓 **零 `openssl`、零 `<iris/iris.h>`、零 `cJSON`/`cjson`** 依赖；`slate build --preset release-mingw`（含 3 个守护进程可执行文件）与 `slate test --preset release-mingw` 全量实跑 **102/102 测试套件（533 用例，12,436 断言，0 失败，0 编译告警）全部通过**。
7. **阶段 6（固定 commit Noise-C 恢复、`p2p/` 全核心 CNet 运行时与 P2P 耦合 `mesh/` 模块 — 已完成并全绿）**：
   - **固定上游 `rweather/noise-c` 恢复脚本**：新增 [`tools/slate/restore_noise_c.py`](../../tools/slate/restore_noise_c.py) 并在 [`slate.json`](../../slate.json) 注册 `restore-noise-c` 脚本，精确拉取并校验固定 commit `cfe25410979a87391bb9ac8d4d4bef64e9f268c6` 至 `build/vendor/noise-c`；[`p2p/module.json`](../../p2p/module.json) 编译完整 `noise_protocol` 静态库（含 `p2p_noise_c_platform.c`）；
   - **`p2p/` 完整运行时迁至 `CNet 0.1.30` + Salts Core**：新增 [`p2p/src/core/p2p_cnet_runtime.h`](../../p2p/src/core/p2p_cnet_runtime.h) / [`p2p/src/core/p2p_cnet_runtime.c`](../../p2p/src/core/p2p_cnet_runtime.c)（基于 `cnet_client` / `cnet_listener` / `cnet_connect_peer` / `cnet_listener_accept_peer` / `cnet_receive` / `cnet_send_buffer`，含 `CNET_CONNECTION_CONNECTED` 建连态延迟发 recv demand、非阻塞建连立即发起并延后投递 `on_connect`、远端 EOF 透传给 cookie gate、重入安全的 `cnet_active`/`destroyed` 延迟释放、`send_hwm` 背压与有界 1024 槽 `p2p_cnet_post` 队列）；公开 [`p2p/include/p2p.h`](../../p2p/include/p2p.h) 新增 `p2p_poll`/`p2p_loop_poll`/`p2p_loop_post`/`p2p_loop_stop`；`p2p_private_key_executor` 迁至 `threadpool_create_leader_followers`；全量 `test_p2p`（**97 用例，1,416 断言**，含上游 Noise XX 向量、cookie gate、阻塞私钥执行器、Kademlia DHT 与重连收敛）与 `test_p2p_primitives`（5 用例，47 断言）全部通过；
   - **解锁 12 个 P2P 耦合 `mesh/` 模块与 7 个测试套件**：迁移并接入 `m3_chunk_mesh`、`mesh_mgmt_p2p_security`、`mesh_mgmt_p2p_adapter`、`mesh_mgmt_p2p_peer`、`mesh_mgmt_endpoint_pool`（`<cstl/vec.h>` `vec_t`）、`mesh_mgmt_endpoint_record`（并顺手修复第 263 行 `'\\0'` 恒真字符常量缺陷）、`mesh_mgmt_endpoint_publisher`、`mesh_mgmt_service_publisher`、`mesh_mgmt_agent_router`（`vec_t`）、`mesh_mgmt_agent_runtime`（`shared_mesh` 桥接按 `MESH_MGMT_WITH_SHARED_MESH` fail-closed 隔离）、`mesh_mgmt_execution_sender`、`mesh_mgmt_execution_node`，并启用 `m3_chunk_fetch_service` 的 `M3_CHUNK_FETCH_WITH_P2P=1` 与 `meshd_execution_config` 的 `TURBO_P2P_WITH_P2P=1`；7 个测试套件（`test_m3_chunk_mesh`、`test_mesh_mgmt_p2p_security`、`test_mesh_mgmt_endpoint_pool`、`test_mesh_mgmt_endpoint_record`、`test_mesh_mgmt_execution_node`、`test_mesh_mgmt_execution_orchestrator`、`test_mesh_mgmt_p2p_adapter`）全部通过；
   - **验证结果**：`mesh/src/`、`tunnel/src/`、`p2p/src/` 全仓 **零 `openssl`、零 `<iris/iris.h>`、零 `cJSON`/`cjson`**；`slate build --preset release-mingw` 与 `slate test --preset release-mingw` 全量实跑 **110/110 测试套件（653 用例，14,494 断言，0 失败，0 编译告警）全部通过**。
8. **阶段 7（全仓无阻塞可执行程序、守护进程与流媒体/隧道/P2P 示例 — 已完成并全绿）**：
   - **`p2p/` 与 `tunnel/` 示例可执行文件（3 个）**：迁移 `p2p_client`（`p2p_loop_post`/`p2p_loop_stop`、`<file/fs.h>`、`<threads/threads.h>`、`hrtime()`、Salts `tlog`）接入 [`p2p/module.json`](../../p2p/module.json)；迁移 `tunnel_example` 与 `tunnel_socks5`（Salts `tlog`）接入 [`tunnel/module.json`](../../tunnel/module.json)；
   - **`mesh/` 守护进程与流媒体工具（7 个可执行文件 + `mesh_config` 静态库）**：
     - 迁移 `m3_store_node_main`（单 owner 线程 `p2p_poll`、`realtime_ms()`、`sleep_ms()`）、`mesh_agent_main`（移除 `<turbo_parser.h>` 改为严格非退出 CLI 解析器，`realtime_ms()`、`salts_crypto_random`、`SALTS_FS_MAX_PATH`、`cnet_tls_client_config`，开启 `TURBO_P2P_ENABLE_NODE_EXECUTION=1`）、`mesh_stream_node_main`、`mesh_config`（[`mesh/include/turbo_mesh.h`](../include/turbo_mesh.h) 同步迁至 `<core/platform.h>`）；
     - 迁移 `mesh_stream_live_source_main` 与 `mesh_stream_live_hls_main` 至 `cnet_packet_endpoint`（`CNET_PACKET_KCP` + `CNET_KCP_SECURITY_PSK_V1`）+ `mesh_stream_kcp_adapter` + `sync_thread_t`；
     - 迁移 `mesh_stream_live_client_main` 与 `mesh_stream_media_main` 至同步 `chttp_client`（`<http_client/http.h>`）+ `salts_crypto_sha256_*`，完全移除 `<CoroNet.h>`、`<http/http_client.h>` 与 `<turbo_crypto.h>`；
   - **验证结果**：`slate build --preset release-mingw` 零错误零告警产出全部 **13 个可执行程序**（`mesh_execution_worker`、`m3_gateway_main`、`mesh_controller_main`、`m3_store_node_main`、`mesh_agent_main`、`mesh_stream_node_main`、`mesh_stream_live_source_main`、`mesh_stream_live_hls_main`、`mesh_stream_live_client_main`、`mesh_stream_media_main`、`p2p_client`、`tunnel_example`、`tunnel_socks5`）；`mesh_agent_main --version`、`mesh_controller_main --version` 与 `mesh_stream_node_main announce` 实跑通过；`slate test --preset release-mingw` 全量 **110/110 套件（653 用例，14,494 断言，0 失败）**持续全绿。
9. **阶段 8（`SaltsICE` 同级源码集成与 `mesh` 核心/多网络/守护进程/CLI 全量解锁 — 已完成并全绿）**：
   - 新增 [`slates/LocalDeps.json`](../../slates/LocalDeps.json) 并在 [`slate.json`](../../slate.json) / [`slates/Dependencies.json`](../../slates/Dependencies.json) 接入同级源码 `../salts-net`（`salts_ice`），无需修改同级仓库源码即与 `cnet 0.1.30` / `cmeta 0.1.16` 对齐构建；
   - 迁移并解锁 `mesh.c`、`mesh_multi_network`、`mesh_network_reconciler`、`shared_mesh` 桥接、`meshctl`、`meshd`、`mesh_demo`、`mesh_vpn` 及 8 个核心/多跳/路径/容错/多网络/RPC 测试套件，100% 通过。
10. **阶段 9（`FlowMQ 1.5.0` 同级源码集成与节点 IPC / 网络控制面解锁 — 已完成并全绿）**：
    - 通过 [`slates/LocalDeps.json`](../../slates/LocalDeps.json) 接入 `../flowmq`（`flowmq`），迁移 `mesh_node_ipc_flowmq`、`mesh_node_control_runtime`、`mesh_node_control_client_runtime`、`mesh_node_control_flowmq_provider`、`mesh_node_control_flowmq_network_provider`、`mesh_node_network_control_service` 与 `meshd_network_control`（修复 `salts_crypto_equal == SALTS_CRYPTO_OK` 判定语义与 Windows 15.6ms 计时粒度下多帧收发超时问题；在 [`p2p/module.json`](../../p2p/module.json) 为 `noise-c` 内部 `sha256_{reset,update,finish}` 添加符号前缀避免与 `libgmssl.a` 符号冲突）；
    - 为 `meshd` / `test_meshd_runtime` 开启 `TURBOP2P_ENABLE_FLOWMQ_IPC=1`、为 `mesh_agent_main` 开启 `TURBO_P2P_ENABLE_FLOWMQ_IPC=1`，解锁 `test_mesh_node_ipc_flowmq`（12 用例，333 断言）与 `test_mesh_node_ipc_flowmq_process`（跨进程 mTLS + SHA-256 指纹固定），`--label stage9` 3/3 套件全绿。
11. **阶段 10（`TurboRaft 0.3.4` WAL 存储、控制面 Raft 组、CNet mTLS 1.3 集群节点与 M3 Gateway Raft 模式 — 已完成并全绿）**：
    - 通过 [`slates/LocalDeps.json`](../../slates/LocalDeps.json) 接入 `../turboraft`（`turboraft_core`/`turboraft_wal_storage`/`turboraft_cnet` 等，补齐 `cserde` 私有依赖）；
    - 迁移 Layer A/B（`mesh_flow_ruleset_raft_adapter`、`mesh_task_lease_raft_adapter`、`mesh_control_raft`、`mesh_control_raft_mesh_bridge`、`m3_namespace_raft_adapter`、`mesh_control_raft_service`、`m3_gateway_raft`）至 `<turboraft/raft_wal_storage.h>` + `<file/fs.h>`（`:memory:` 走自动清理临时 WAL 目录，空恢复遵循 `initial_log_entries = recovery.entry_count != 0 ? recovery.entries : NULL` 契约）；
    - 将 `m3_raft_node` 完全脱离 CoroNet 重写为单 owner 非阻塞 `cnet_client` + `cnet_listener` mTLS 1.3（`CNET_TLS_CLIENT_AUTH_REQUIRED` + `cnet_tls_peer_certificate_sha256` 叶子指纹固定）+ `tr_raft_handshake_exchange_t` + `tr_raft_transport_session_t`（group 1 / wire v6），同步迁移 `m3_raft_node_main` 与 `m3_gateway`（开启 `TURBO_P2P_M3_RAFT_ENABLED=1`）及 `test_m3_gateway_datapane` / `test_m3_raft_coronet_node` / `test_m3_gateway_raft_node` / `test_m3_raft_coronet_session` / `test_m3_raft_coronet_transport` / `test_m3_raft_tls_handshake`；
    - 刷新 [`mesh/tests/data/m3tls/`](../tests/data/m3tls/) 测试夹具为符合 RFC 5280 的 CA（`CA:TRUE`）+ 叶子证书（`CA:FALSE`、`serverAuth,clientAuth`、`SAN: DNS:localhost, IP:127.0.0.1`），并同步更新 6 处引用文件的 SHA-256 指纹；
    - **全仓最终验证结果（2026-12-12 `事实`）**：
      - `slate build --preset release-mingw` 零错误零告警产出全部库与 **20 个非测试可执行程序**（含 `m3_raft_node_main --self-test` 实跑通过）；
      - `slate test --preset release-mingw` 全量实跑 **135/135 测试套件（797 用例，51,419 断言，0 失败）全部通过**（其中 `--label stage10` 16/16 全绿）；
      - `mesh/src/`、`mesh/examples/`、`p2p/src/`、`p2p/include/`、`tunnel/src/`、`tunnel/examples/` 全仓生产源码 **0 条旧依赖 `#include`**（零 `openssl/`、零 `<iris/iris.h>`、零 `cJSON.h`、零 `CoroNet`、零 `turbo_*.h`、零 `raft_sqlite_storage.h`/`raft_coronet_*`）。
12. **已删除历史遗留代码与旧 API 清理（2026-12-12 `事实`）**：
    - 已删除旧 `p2p/examples/p2p_minio_s3.c`（依赖旧 `mustache.h`/`turbo_mmap.h`/`iris` 的原型示例）与旧 `mesh/tests/test_mesh_control_agent.c`（直接耦合旧 CoroNet 内部字段的测试，已由 `test_mesh_control_agent_service`/`runtime`/`controller_e2e` 覆盖），并同步清理 `p2p/examples/CMakeLists.txt` 与 `mesh/tests/CMakeLists.txt` 引用；
    - 清理 [`p2p/include/p2p.h`](../../p2p/include/p2p.h) 中残留的 `coro_context_t` 命名，统一改为 `p2p_loop_t`；
    - 为 `test_m3_repair` 开启 `TURBO_P2P_M3_RAFT_ENABLED=1` 并修正其 Raft `UPDATE_PLACEMENT` 编解码测试中的 `TURBO_OK` -> `SALTS_OK`；
    - 全仓 `p2p/`、`tunnel/`、`mesh/`（含生产代码、示例与测试）现已彻底 **0 条旧依赖 `#include`**。

13. **退役旧 CMake 栈与分层架构整理（2026-12-12 `事实`）**：
    - 已全面移除根目录 `CMakeLists.txt`、`CMakeOptions.cmake`、`CMakePresets.json`、`CMakeUserPresets.json`、`cmake/`、`presets/` 及 `p2p/`、`tunnel/`、`mesh/`、`vendor/` 下全部 17 个 `CMakeLists.txt`，**Slate 现为本仓库唯一构建与测试管理系统**；
    - 完成物理分层重构：
      - **L0 基础依赖层**：`vendor/`、`slates/`；
      - **L1 传输与隧道层**：`p2p/`（8 个子目录）、`tunnel/`（7 个子目录）；
      - **L2 领域库层**：将原 2,395 行单文件 `mesh/module.json` 与扁平 317 文件 `mesh/src/`（连同原先混在 `mesh/examples/` 的 5 个可复用库）拆分为 **8 个物理领域 Slate 子模块**（`mesh/src/{core,mgmt,control,product,ipc,m3,stream,cli}/module.json`），每个领域只暴露本目录 `includeDirs: ["."]`，由编译器强制校验跨领域显式依赖（顺手补齐了 `mesh_node_ipc -> mesh_mgmt_codec` 与 `mesh_control_agent -> m3_object_resolver` 两处隐式依赖，并通过将 `mesh_media_*`/`mesh_release`/`mesh_sync_engine` 归入 `m3` 消除了 `core <-> m3` 双向耦合）；
      - **L3 生产应用层**：新增顶层 [`apps/module.json`](../../apps/module.json)（注册至根 [`slate.json`](../../slate.json)），按职责拆分为 `apps/{meshd,meshctl,mesh-agent,mesh-controller,mesh-execution-worker,m3-gateway,m3-store-node,m3-raft-node,mesh-stream}/` 共 13 个生产可执行程序（移除重复的 `mesh_execution_worker` 目标，保留规范名 `mesh-execution-worker`）；
      - **示例与测试隔离**：`mesh/examples/` 仅保留 2 个纯演示程序（`mesh_demo`、`mesh_vpn`），测试专用辅助可执行文件 `mesh_native_test_worker` 迁入 [`mesh/tests/module.json`](../tests/module.json)；根目录 6 个运维/冒烟脚本统一归入 `scripts/`。
14. **吸收 `master`（PR #13–#22）CNet 边界加固与 9 套新增测试套件（2026-12-12 `事实`）**：
    - **Tunnel CNet**：吸收代理自有 CNet 生命周期、停止中拒绝重启栅栏（`e346cf8`）、回调内延迟 `tunnel_destroy`/`tunnel_stop`、`tunnel_http_parse_response_frame` 粘包载荷保留及 [`tunnel/tests/test_proxy_cnet.c`](../../tunnel/tests/test_proxy_cnet.c)（22 用例，693 断言），并修正 Windows `tunnel_tun_create` 延迟加载 `wintun.dll` 至 `tunnel_tun_open`；
    - **Stream CNet**：吸收 `mesh_stream_transport` / `mesh_stream_channel` / `mesh_stream_registry` 显式异步发送终态提交与 [`mesh_stream_cnet_adapter.{h,c}`](../src/stream/mesh_stream_cnet_adapter.h)，移植 4 套测试套件（`test_mesh_stream_cnet`、`test_mesh_stream_cnet_bind`、`test_mesh_stream_cnet_channel`、`test_mesh_stream_cnet_registry`），并将原依赖 OpenSSL 的 TLS 1.2 负向测试改造为纯 CNet TLS 1.2 实现（保持零 OpenSSL）；
    - **MMP CNet Peer**：吸收 `mesh_mgmt_transport`/`connection`/`peer` 显式异步写终态与 [`mesh_mgmt_cnet_peer.{h,c}`](../src/mgmt/mesh_mgmt_cnet_peer.h)（含 `SALTS_EALREADY` 重复 close 接受与 `ENOBUFS` 重试契约），移植 `test_mesh_mgmt_cnet_peer`（11 用例，613 断言）与 `test_mesh_mgmt_cnet_tls_policy`（纯 CNet TLS 1.2 拒绝，37 断言）；
    - **P2P CNet Owner & Security**：吸收 [`p2p/src/core/cnet_transport.{h,c}`](../../p2p/src/core/cnet_transport.h) 有界连接/写字节/写条目限流、延迟 observer 回收、paused tail 保留与 `p2p_connection_close` 重入保护，移植 `test_p2p_cnet_transport`（15 用例，480 断言）与 `test_p2p_security`（14 用例，379 断言），并借由 `test_p2p_security` 修复 `p2p_crypto_hmac_sha256` 空指针与 `key_len > INT_MAX` 边界缺陷；
    - **全仓最终验证结果（2026-12-12 `事实`）**：顺手修复 [`test_mesh_node_ipc_flowmq.c`](../tests/test_mesh_node_ipc_flowmq.c) 无对端前置断言与客户端启动线程竞态；`slate build --preset release-mingw` 零错误零告警，`slate test --preset release-mingw` 全量实跑 **144/144 测试套件（908 用例，68,516 断言，0 失败）全部通过**，全仓继续保持 **0 条旧依赖 / OpenSSL `#include`**。

**回滚策略**：全仓已切换为纯 Slate 构建图与测试集，如需追溯旧 CMake 配置可直接通过 Git 历史恢复。
