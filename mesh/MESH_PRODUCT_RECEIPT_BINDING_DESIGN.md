# Product operation 与节点 receipt/observation 严格绑定设计

## 文档状态

状态：**V3 已实现并通过组件/组合测试；发布级迁移与故障注入验证尚未完成**（2026-08-14）。

本文定义 Product desired-state operation、Controller durable outbox、节点 durable receipt 与执行
observation 之间的
崩溃一致性边界。实现已经修改 Product SQLite schema、dispatcher/service 状态机和公开 store API。当前
事实源为
[`mesh_product_controller_store.c`](src/mesh_product_controller_store.c)、
[`mesh_product_intent_dispatcher.c`](src/mesh_product_intent_dispatcher.c) 和
[`mesh_product_controller_service.c`](src/mesh_product_controller_service.c) 为事实。

证据类型约定：

- `事实`：来自当前实现、测试或编码契约。
- `推论`：从现有提交顺序和故障窗口推导的影响。
- `目标`：尚未完成的发布验证或后续增强。

## 1. 问题与现有事实

`事实`：Product store 在一个 SQLite 事务内提交 desired resource、operation/event、audit、目标 sequence
和 session-independent intent job。dispatcher 领取 job 后才生成随机 `message_id`、构造签名 intent，
并先把 exact signed frame 写入 `operation_deliveries`；durable outbox 返回成功后再原子完成 job、清除 job
payload 和 retained signed frame。

`事实`：durable outbox 以 `message_id` 幂等；只有 target、request、sequence、创建时间和 payload digest
完全相同，重复提交才返回同一结果。相同 `message_id` 携带不同 frame 会返回 conflict。

`事实`：节点 receipt 只表达 agent WAL 已 durable 接受 operation。V1 receipt 固定为
`ACCEPTED + DURABLE`，并包含：

- 16-byte operation/message ID，二者必须相等；
- 16-byte request ID；
- resource kind、action、32-byte resource digest 和 desired epoch；
- agent durable index、state generation 和 checkpoint base index。

`事实`：Controller session 验证 receipt message ID 等于所 ACK 的 outbox message ID，并在 outbox ACK
durable 后保留一个 typed receipt。Product service 把它提交到 Product SQLite，严格核对 authenticated
node、message/request/resource、kind/action/epoch；只有事务成功后 session 才生成 HEARTBEAT success。

`事实`：agent-sync V1 已增加 additive `OBSERVATION` kind；其 payload 是 canonical fixed-width V1，分为
`PROVIDER_SNAPSHOT` 和 `EXECUTION_TERMINAL`。前者只能来自本机预注册 provider registry；后者只能从
agent WAL/checkpoint 已提交的 terminal operation 生成。Controller 按已认证 session 覆盖 node 身份，
Product SQLite 成功提交前不返回 HEARTBEAT success。

`HIGH 推论`：若只在 outbox 成功后写 `message_id`，进程可能在 outbox 已 durable、Product DB 未更新时
崩溃。重启后生成新 message ID 会造成重复 command，或让旧 receipt 无法关联。

`HIGH 推论`：若只在 Product DB 中预写 message ID，但不保存精确签名 frame，重启后的时钟、certificate
serial、incarnation 或密钥变化会生成不同 payload；用旧 message ID 重投时，durable outbox 会正确返回
conflict，operation 将无法恢复。

因此，`message_id` 列本身不是完整修复。

## 2. V2 决策摘要

`事实`：append-only `operation_deliveries` 把一次南向交付作为 Product operation 的持久子记录。
每个 delivery 在访问 durable outbox 前保存精确 signed frame；outbox durable 后清除该大 payload，但保留
binding 和 digest；receipt 再以 message ID 唯一定位 delivery。

固定提交顺序：

```text
claim Product intent job
-> build and sign exact MMP frame on Controller owner
-> Product SQLite PREPARE_DELIVERY(frame, binding) durable
-> durable outbox SUBMIT exact same frame/message_id
-> Product SQLite MARK_OUTBOX_DURABLE + COMPLETE_JOB
-> agent claim/execute + durable receipt
-> Product SQLite APPLY_RECEIPT(binding checks + event/audit)
-> Controller ACK response
-> agent reconcile reaches a terminal operation
-> Product SQLite APPLY_OBSERVATION(binding checks + terminal event/audit)
-> Controller ACK observation
```

Product SQLite 和 outbox 不是分布式事务，但该顺序把所有 crash window 转换为“重放相同 bytes”的幂等
恢复，不需要两阶段提交协调器，也不允许根据内存状态猜测 commit。

`事实`：Controller session 已实现内部 receipt-persist acceptance 屏障：session 保留一个待持久化 receipt，
在 Product worker 返回 `APPLY_RECEIPT=OK` 前不暴露 success response。shutdown 可以放弃未被 Product
composition 接管的 receipt 而不 ACK，使 agent 重送；Product composition 则必须继续排空 SQLite 写入。

## 3. 候选方案

| 方案 | 优点 | `HIGH` 问题 | 结论 |
|------|------|-------------|------|
| outbox 成功后写 message ID | 改动小 | 成功与回写之间崩溃会丢 binding | 拒绝 |
| message ID = Product operation UUID | receipt 可直接定位 | 仍无法在 key/time/session 变化后重建相同 frame | 只可作为辅助，不是提交协议 |
| 仅保存 unsigned author request | 比 signed frame 小 | 密钥轮换后不能证明可生成相同 bytes | 拒绝 |
| 扫描 outbox 推断 Product operation | 可找未 ACK payload | ACK 后 payload 已释放；多 mesh request ID 可歧义 | 拒绝 |
| Product DB 先保存 exact signed frame | 所有 crash window 可重放；审计明确 | 短期重复保存最多 64 KiB frame | 采用，受总 DB 配额约束 |

## 4. 单一事实源与所有权

| 状态 | 主事实源 | 所有者 |
|------|----------|--------|
| desired resource、Product operation、intent job | Product SQLite | Product persistence worker |
| delivery binding、精确 prepared frame、receipt/observation journal | Product SQLite | 同一 Product persistence worker |
| 待节点领取/已领取/已 ACK command | durable outbox | Controller outbox worker |
| 节点已接受的 operation 与 WAL index | agent WAL/checkpoint | agent owner |
| 本机 provider catalog | immutable startup registry | agent owner |
| 在线 session 与 fencing generation | Controller session owner | CoroNet owner thread |

`事实`：两个 SQLite connection 可以连接同一个 Product DB，但 dispatcher/delivery connection 仍由一个
worker 独占。Iris callback 和 CoroNet owner 不直接执行 SQLite；外部 receipt sink 已从 Product composition
移除，避免形成第二事实源。

## 5. Schema V2

V2 新增表，不就地扩宽 V1 operation 记录：

```sql
CREATE TABLE operation_deliveries(
  delivery_id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER NOT NULL,
  mesh TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  attempt INTEGER NOT NULL,
  message_id BLOB NOT NULL,
  target_node_id BLOB NOT NULL,
  resource_digest BLOB NOT NULL,
  sequence INTEGER NOT NULL,
  signed_frame BLOB,
  signed_frame_size INTEGER NOT NULL,
  signed_frame_digest BLOB NOT NULL,
  state INTEGER NOT NULL,
  issued_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  receipt_digest BLOB,
  receipt_durable_through_index INTEGER,
  receipt_state_generation INTEGER,
  receipt_checkpoint_base_index INTEGER,
  receipt_at_ms INTEGER,
  UNIQUE(message_id),
  UNIQUE(mesh, operation_id, attempt),
  FOREIGN KEY(mesh, operation_id)
    REFERENCES operations(mesh, operation_id) ON DELETE CASCADE
);

CREATE INDEX operation_deliveries_operation_idx
  ON operation_deliveries(mesh, operation_id, attempt);
```

硬约束：

- `message_id` 必须恰好 16 bytes，node/resource digest 必须恰好 32 bytes；禁止全零。
- `signed_frame` 在 `PREPARED` 状态非空且不超过 `MESH_CONTROL_MAX_FRAME_SIZE_V1`；
  `OUTBOX_DURABLE` 后必须为 NULL。
- `signed_frame_digest` 对完整 MMP signed frame 计算，不是 document digest。
- `attempt` 从 1 单调增加；同一 operation 同时最多一个非 terminal delivery。
- V2 状态固定为 `PREPARED`、`OUTBOX_DURABLE`、`RECEIPT_DURABLE`、`EXPIRED`、`FAILED`；非法跳转
  fail fast。
- V1 已完成 job 没有可证明的 delivery binding，标记为 legacy-unbound，不回填推测值。

## 6. 类型化 store 命令

V2 persistence API 以事务命令表达状态迁移，不暴露任意 SQL 或万能 map。

### `prepare_delivery`

输入：job ID、lease generation、operation ID、message ID、target、resource digest、sequence、有效期、
exact signed frame 和时间。

事务内验证：

1. job claim 仍属于调用者且 lease 未过期；
2. job、operation、target、sequence 和 decoded frame 完全一致；
3. signed frame 的 request/resource/kind/action/epoch 与 Product operation 一致；
4. message ID 未用于另一 delivery；
5. signed frame byte budget 和数据库 page 上限允许提交。

重复相同请求返回原 delivery；任何字段或 frame digest 不同返回 `CONFLICT`。

### `mark_delivery_outbox_durable`

输入：`message_id`、signed frame digest、job lease generation 和时间（`operation_deliveries` 以唯一 `message_id` 定位对应 delivery）。

事务内把 delivery 置为 `OUTBOX_DURABLE`，把 job 置为 complete，并清除 job payload 与
`signed_frame`。若 commit outcome 未知，调用方按 message ID 查询，不得生成新 attempt。

### `apply_receipt`

输入：Controller 已认证 session 的 node ID、完整 canonical receipt 和接收时间。

事务内按 message ID 唯一查找 delivery，并严格核对：

- authenticated node ID == delivery target；
- receipt operation ID == message ID；
- receipt request ID == Product request UUID bytes；
- resource kind、action、resource digest、desired epoch == Product operation/delivery；
- delivery 处于 `OUTBOX_DURABLE` 或 `PREPARED`（若 agent receipt 早于 `mark_delivery_outbox_durable` 落库，事务内原子提升为 `RECEIPT_DURABLE`、清空 `signed_frame` 并完成对应 `intent_jobs`）；
- receipt 为 canonical `DURABLE + ACCEPTED`。

首次成功写 receipt digest/indices，追加一个非 terminal `node_durable_accepted` event 和 system audit；
operation 仍为 `ACCEPTED`，因为这只证明节点 WAL 接受，不证明 reconcile 成功。重复完全相同 receipt
返回原结果且不增加 cursor；同 message ID 的不同 receipt、未知/已过期/不匹配的 receipt 返回语义错误
并在 Controller service 层显式向 agent 发送拒绝响应、计入 `receipts_rejected`（不使整个 Controller 进入 faulted）。

### `apply_observation`（Schema V3）

V3 新增 `provider_observations` 和 `execution_observations`，不把 telemetry 写回 desired resource。

- Provider observation 以 `(authenticated node_id, provider_id)` 唯一定位；generation 只能前进。同
  generation 的 runtime、availability 或 capabilities 改变返回 `CONFLICT`，较旧 observation 返回
  `FENCED`；同事实的新 observed time 作为幂等 heartbeat 更新。
- Terminal observation 以 delivery `message_id` 唯一定位，要求 delivery 已 `RECEIPT_DURABLE`，并严格
  核对 authenticated node、request UUID、resource digest、kind、action 和 desired epoch。
- 首次 terminal commit 在同一事务写 `execution_observations`、把 Product operation 置为相同 terminal
  state、推进一次 cursor，并追加 terminal SSE event/audit。完全相同重放不推进 cursor；任何绑定或结果
  改变返回 `CONFLICT`。
- `functions:catalog` 只查询 V3 Provider 表并按 mesh 中受管 target node 过滤；`function:status` 只查询
  已提交 execution observation。外部 callback、desired Function 文档和 transport success 都不是事实源。

## 7. Owner/worker 协议

当前 owner/worker 已按以下持久化屏障拆分：

```text
Product worker: claim job -> emit bounded author request
Controller owner: sign into owned bounded frame
Product worker: PREPARE_DELIVERY exact frame -> completion
Controller owner: submit exact prepared frame to outbox
Controller owner: receive outbox durable completion
Product worker: MARK_OUTBOX_DURABLE -> completion
Controller owner: receive agent receipt -> retain one bounded pending receipt
Product worker: APPLY_RECEIPT -> completion
Controller owner: expose agent success response
Agent owner: retain one canonical observation until ACK
Controller owner: retain one typed observation
Product worker: APPLY_OBSERVATION -> completion
Controller owner: expose observation success response
```

所有跨线程 payload 都必须复制到明确 owned buffer。允许的 retained slot：

- 一个 author request/document；
- 一个 signed frame，最大 64 KiB；
- 一个 persistence completion；
- 一个 outbox completion；
- 一个 Controller durable receipt；
- 一个 Agent observation payload，最大 152 bytes；
- 一个 Controller typed observation。

任一槽满返回 `RESOURCE_EXHAUSTED` 并停止上游 admission，不覆盖、不丢弃、不建立无界旁路队列。

## 8. Crash 与重试矩阵

| 失败点 | 恢复动作 | 禁止行为 |
|--------|----------|----------|
| PREPARE 前 | lease 到期后重新 claim/sign | 把内存 frame 当 durable |
| PREPARE commit unknown | 按 message ID 查询 delivery | 生成新 message ID |
| PREPARE 后、outbox 前 | 读取并重投 exact signed frame | 用新时钟/证书重新签同 ID |
| outbox commit unknown | 用相同 message/frame 重投；outbox 幂等返回 | 盲建新 attempt |
| outbox durable、Product mark 前 | exact replay outbox，再 mark | 直接 complete job 丢 binding |
| Product mark 后、receipt 前 | 等待 agent；状态保持 ACCEPTED | 把 outbox durable 当执行成功 |
| receipt commit unknown | 按 message ID/receipt digest 查询 | 重复追加 event |
| observation commit unknown | 重发相同 canonical observation；按 message ID 查询 | 改结果或盲目推进 cursor |
| 未知/legacy message receipt | quarantine + metric，保持 operation 不变 | 猜测 mesh/operation |

达到 `expires_at_ms` 的 PREPARED delivery 不能继续提交。仍持有有效 job lease generation 的 dispatcher
在同一 SQLite 事务中把 delivery 置为 `EXPIRED`、清除 signed frame 并把 job 释放为 pending；旧 owner
被 fence。新 attempt 必须使用新 message ID，旧 attempt 保留 binding/digest。agent 也以相同的
`now >= expires_at_ms` 边界拒绝旧 frame。

## 9. 容量与背压

- delivery row 数量受新增 `max_deliveries` 限制，不能随重试无限增长。
- prepared signed-frame 总 bytes 受 `max_prepared_delivery_bytes` 限制，且仍受 SQLite
  `max_page_count` 硬上限保护。
- operation admission 必须为至少一个 receipt event 和一个 terminal result event 预留 event/audit
  容量；不能等 receipt 到达后才发现 journal 已满。
- receipt/observation persistence 使用 intent/delivery worker，不使用 API worker，避免两个 connection 同时推进同一
  delivery 状态机。
- receipt slot 因 SQLite busy/full 保留并重试；在持久化成功前 session 不发布 agent success response。
  超过 service shutdown deadline 返回明确未排空状态，不销毁内存，也不把 Product 未提交伪装为 ACK。

## 10. Shutdown

```text
stop Product/Iris admission
-> stop new intent claim
-> finish or abandon-before-PREPARE current author request
-> drain PREPARE completion
-> drain known outbox commit outcome
-> persist pending durable receipt
-> persist pending observation
-> verify no unknown Product commit
-> stop Product workers
-> stop Controller runtime/outbox
-> close SQLite connections
```

一旦 PREPARE 已 durable，就不能在 shutdown 中丢弃 signed frame。若外部 deadline 到期，进程退出前保留
Product DB/outbox 状态，下一次启动按 failure matrix 恢复。

## 11. Migration 与回滚

迁移前置条件：

1. 停止 mutation admission，并完成 service drain；
2. `intent_jobs` 不存在 CLAIMED job；
3. SQLite `integrity_check` 成功，WAL checkpoint 完成；
4. 创建并校验 V1 数据库备份；
5. 在一个 `BEGIN IMMEDIATE` 事务中依次建 V2/V3 表和索引，并把 `user_version` 设为 3。

V1 pending/offline job 可以由 V2 dispatcher 首次 claim 后创建 delivery。V1 complete job 因 message ID 和
历史 digest 不可证明，只保留 legacy-unbound operation；收到相关 receipt 时隔离，不猜测回填。

回滚分两阶段：

- V2 schema 建成但尚未允许新 mutation 时，可以停机、删除 V2-only table、恢复 `user_version=1`，并运行
  V1 全量测试。
- 一旦写入 V2/V3 数据，旧 binary 不得直接打开该数据库。回滚必须恢复迁移前备份，并明确丢弃迁移后
  mutation；默认策略是修复后 roll-forward，不能静默降级。

## 12. 安全与审计

- prepared signed frame 等价于短时有效控制凭证；数据库文件、WAL、备份必须使用最小权限和生产加密
  存储，日志不得输出 frame、私钥、certificate secret 或完整 document。
- receipt 身份来自 mTLS session 和 Controller identity policy，不信任 payload 中自报 node。
- observation 身份同样来自 mTLS/HELLO session；terminal 外层 message ID 必须等于 payload 中
  operation/message ID。
- 每次 prepare、outbox durable、receipt durable、conflict/quarantine 都记录 operation/message 摘要、
  target、generation 和结果码；高频重试只计数/采样，不重复打印 payload。
- key rotation 不删除仍处于 PREPARED 的 exact frame；其到期/作废必须产生显式 delivery state 和审计。

## 13. 可观测性

`事实`（当前已提供）：

- `mesh_product_controller_service_stats_v1_t` 与 intent/dispatcher stats 中的 `receipts_persisted`、`receipts_rejected`、`observations_persisted`、`observations_rejected`、`deliveries_prepared`、`deliveries_outbox_durable`、`deliveries_expired` 等计数；
- `list_providers_v3` 目前按活跃 `resources` 引用的节点过滤 mesh 视图（尚无持久化 inventory 表写入 SQLite，完全空闲且无资源的节点暂不出现在 catalog 查询中）。

`目标`（发布前补齐）：

- `deliveries_conflict/quarantined` 与 `observations_backpressure` 细粒度拆分计数；
- prepared frame retained bytes 与高水位；
- oldest prepared/outbox-durable age；
- receipt persistence latency P50/P95/P99；
- unknown Product commit、outbox idempotent replay 和 receipt duplicate 数量；
- 每 operation delivery attempt 状态查询，不暴露 signed frame bytes。

## 14. 验证状态与剩余门槛

`事实`：当前已通过 schema V1→V3 打开迁移、exact-frame restart replay、PREPARED expiry/re-author、严格
receipt/terminal binding 与幂等、Provider generation fencing、两类 ACK acceptance gate、shutdown
abandon/retry，以及 Product 组合端到端链路。Release 相关目标测试已通过；本次 V3 仍需重新完成 ASan
扩展验证。

发布前仍必须通过：

1. V1 空库、非空库、pending job、completed legacy job 的迁移测试；非法 schema 和 claimed job fail fast。
2. 在 PREPARE、outbox submit、outbox completion、Product mark、receipt commit 每个阶段注入崩溃。
3. 重启后 exact frame bytes、message ID 和 digest 不变；outbox 重投返回幂等成功。
4. receipt 的 node、request、resource、kind、action、epoch 任一不匹配均不改变 operation/event cursor。
5. 重复相同 receipt 只产生一个 event；冲突 receipt 被隔离。
6. 重复相同 terminal observation 只产生一个 terminal event；旧 Provider generation 和冲突能力被拒绝。
7. API worker 与 delivery worker 使用独立 connection，不跨线程共享 SQLite handle。
8. queue/full/DB busy/timeout/shutdown 保留所有 owned payload，无 UAF、double-free 或静默丢失。
9. Release、ASan；支持平台上增加 TSan/长期 restart loop。
10. 迁移前备份恢复演练，以及启用 V3 write 后拒绝旧 binary 的测试。

## 15. 架构影响

- **Store**：schema V1→V3，新增 delivery/observation transaction API 和 migration gate；observation row 数
  分别复用 `max_resources/max_operations` 硬上限。
- **Dispatcher**：从“author 后直接 outbox”改为 PREPARE 屏障与 exact-frame replay 状态机。
- **Intent service**：新增 owner→worker signed-frame slot 和 worker completion；仍为单 owner、固定容量。
- **Runtime adapter**：拆分 sign 与 durable outbox submit，使 Product persistence 能位于两者之间。
- **Controller service**：用内部 delivery worker 持久化 receipt 与 observation；外部 receipt sink 已从 Product composition 移除，不再保留第二事实源。语义拒绝/隔离的 receipt 与 observation 显式回复错误并计入拒绝计数，不导致 Controller service 进入 faulted。
- **Product API**：Function catalog/status 改读 authenticated V3 observations；现有 request-ID 幂等语义不变。
- **兼容性**：agent-sync envelope version 仍为 1，新增 additive kind 与 payload schema V1；Product SQLite
  格式和内部 C API 改变，必须显式迁移。

## 16. 已批准的兼容性变化

用户已经批准并实现以下不可透明兼容变化：

1. Product SQLite `user_version` 从 1 升到 3；
2. 新增 `operation_deliveries` 和 delivery/event/audit 容量配置；
3. intent service 增加 signed-frame persistence barrier；
4. V2 write 启用后旧 binary 不允许直接打开数据库；
5. legacy-unbound receipt 只隔离和报告，不推测写回 operation。
6. 新增 agent-sync `OBSERVATION` kind、V3 observation tables，并移除 Product provider-catalog callback；
7. `functions:catalog/status` 只由 Product SQLite 中已认证 observation 产生。
