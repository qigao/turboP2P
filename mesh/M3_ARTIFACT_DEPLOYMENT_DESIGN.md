# M3 Artifact 与原子 Deployment 设计

状态：V1 内部接口与关键单元/组合测试已实现。公开 DSL、Controller authoring、生产密钥托管、
artifact GC 和跨节点 rollout 尚未形成产品闭环。本文区分当前事实与后续目标，不把组件完成度表述为
生产发布状态。

## 1. 决策摘要

节点程序采用“不可变对象 + 显式控制状态”，而不是区块链：

```text
publisher
  -> Ed25519-signed Artifact
  -> M3 immutable object (program bytes)
  -> signed Artifact intent
  -> node staging provider
  -> linearizable M3 resolve + atomic download
  -> object CID/size check + executable SHA-256 check
  -> durable registry snapshot
  -> atomic Deployment activation
  -> Function provider copy-out resolve
  -> isolated Native/TurboWASM worker
```

核心规则：

- M3 保存不可变程序 bytes；它不决定程序是否可信、是否激活或是否允许执行。
- `Artifact` 固定 M3 tenant/bucket/key、对象 CID/size、runtime、可执行文件 SHA-256 和 publisher identity。
- `Deployment` 固定 artifact、provider、runtime、config/network policy digest、capabilities 和 generation，
  不包含 URL、宿主路径、argv 或 executable bytes。
- publisher Ed25519 signature 覆盖 Artifact 的完整 canonical signed body。
- 节点只信任本机配置的 publisher key set。Controller 的 mTLS/MMP 身份不能代替 publisher signature。
- 下载完成不是激活点。只有程序 Hash 复验和 durable registry commit 成功后，Deployment 才可见。
- Function 执行从 registry 复制出 immutable deployment snapshot；不能直接修改 registry 内部状态。

## 2. 为什么不是区块链

`事实`：M3 CAS 使用内容 Hash 标识不可变对象；M3 namespace、Raft metadata、agent WAL、execution
claim journal 和本机 artifact registry 都是显式持久化状态。

`推论`：内容寻址和不可变数据是区块链也会使用的技术，但不能据此把系统称为区块链。当前设计没有：

- 全网复制的追加账本；
- PoW、PoS、代币或经济共识；
- 每个节点验证并保存全部历史；
- 用链上交易决定节点程序激活。

M3 Cluster 的 Raft 只在指定 metadata voters 之间复制 namespace/控制元数据；对象 bytes 由 CAS store
保存。节点 artifact registry 是普通持久化 snapshot，agent 使用 WAL/checkpoint 保证控制操作恢复。
因此系统是“内容寻址对象存储 + 一致性控制面”，不是区块链。

“没有外部数据库”也不等于“没有数据库”：M3 Starter 可以把 namespace 和 CAS 放在一个数据目录，
Cluster Raft adapter 当前使用 SQLite 保存 Raft 状态；Controller durable outbox、agent WAL 和 artifact
registry 都有自己的持久化文件。它们减少部署依赖，但仍是明确的数据事实源，不能靠扫描 Mesh 中的
Hash 对象推断控制状态。

## 3. 状态归属

| 状态 | 主事实源 | 是否可由 Hash 对象推断 |
|---|---|---|
| 程序 bytes | M3 immutable object/CAS | 是，完整性由 CID 验证 |
| Artifact publisher authorization | 节点 trusted publisher 配置 + Artifact signature | 否 |
| Artifact catalog | 节点 durable artifact registry | 否 |
| 当前 Deployment generation | 节点 durable artifact registry | 否 |
| Function desired/observed 与 operation | agent state + WAL/checkpoint | 否 |
| 执行副作用 claim/result | execution provider durable journal | 否 |
| M3 bucket/key 可见性 | M3 namespace（Starter local store 或 Cluster Raft） | 否 |

同一状态不得在 Controller、agent、provider 和 M3 各自独立推进。Controller 提交 desired intent；agent
WAL 是节点控制操作恢复事实；artifact registry 是本机 activation 事实；execution journal 只拥有副作用
claim/result。缓存和运行时 lookup 都从这些事实源复制或重建。

## 4. Typed 资源

### 4.1 Artifact V1

canonical document 固定为 552 bytes，其中前 488 bytes 是签名体，末尾是 64-byte Ed25519 signature。
字段包含：

- schema、runtime、flags；
- 32-byte `artifact_id`；
- 16-byte M3 tenant；
- M3 object digest 与 object size；
- executable module SHA-256；V1 下载对象即 executable bytes，因此两个 digest 必须相等；
- publisher key ID；
- 有界 bucket（64 bytes）与 object key（256 bytes）。

字符串区未使用的尾部必须为零；控制字符、NUL 和反斜杠被拒绝。document 不接受宿主绝对路径。

### 4.2 Deployment V1

canonical document 固定为 240 bytes，包含：

- 32-byte deployment resource ID；
- 16-byte execution deployment ID；
- Artifact ID、provider ID 和 module/config/network policy digests；
- runtime、generation 和 required capabilities。

Deployment 通过经过认证的 MMP control envelope 下发。其授权来自 Controller intent；其程序来源与
完整性来自 publisher-signed Artifact。两种签名解决不同问题，不能互相替代。

## 5. Staging 与激活事务

### 5.1 APPLY Artifact

```text
decode canonical Artifact
  -> resource ID equality
  -> trusted publisher lookup
  -> Ed25519 verify
  -> copy candidate registry snapshot
  -> fsync temp snapshot
  -> atomic rename
  -> publish in-memory generation
  -> completion
```

持久化失败不改变当前 registry。相同 ID 与相同内容幂等成功；相同 ID 与不同内容冲突。

### 5.2 APPLY Deployment

```text
decode canonical Deployment
  -> resource/generation equality
  -> resolve verified Artifact
  -> derive managed path from activation root + module digest + runtime
  -> if managed path absent:
       linearizable M3 namespace lookup
       -> atomic object download to isolated staging path (<managed_path>.stage)
       -> compare M3 object CID and size with Artifact
  -> SHA-256 hash staged (or cached) executable bytes
  -> compare runtime/artifact/module binding and enforce POSIX mode (0500 Native / 0400 WASM)
  -> no-replace atomic publish from staging path to managed path
  -> persist candidate registry snapshot (fsync + durable replace)
  -> atomically publish Deployment generation
  -> completion
```

远程输入不能选择输出路径。下载或 Hash 校验失败不会改变 activation，且失败清理仅删除临时 `.stage`
文件，从不删除已发布的受管可执行文件。若 registry commit 失败，已发布文件只是未激活的受管文件；
后续重试在复验本地文件 SHA-256 与大小匹配后可直接激活。`deactivate` 会持久化 Deployment generation
tombstone，防止旧 generation 的延迟/重放 intent 在重启后重新激活已删除部署。

### 5.3 DELETE

- DELETE Deployment 先提交 registry tombstone/移除引用；程序文件暂时保留，后续受管 GC 回收。
- DELETE Artifact 只有在没有 active Deployment 引用时才成功。
- M3 namespace DELETE 与本机 Artifact DELETE 是两个独立命令。前者移除对象可见性，后者移除执行
  授权引用；物理 CAS 回收仍由 M3 reachability/grace-period GC 决定。

这避免“删除一份文件”误删仍被快照、release、Deployment 或其他 namespace key 引用的 Hash 对象。

## 6. 并发、容量与背压

artifact staging provider 采用一个 worker、一个 in-flight request 和一个 retained completion：

- request document 在调用边界内解码/复制，不保留网络 receive buffer；
- registry 默认上限由配置给出，硬上限为 1024 Artifacts、1024 Deployments、64 trusted publishers；
- 程序大小受 `max_artifact_bytes` 和 M3 resolver 上限双重约束；
- provider busy 或 worker queue full 返回 `RESOURCE_EXHAUSTED`，不丢请求、不无界排队；
- completion 在 exact operation ID ACK 前保留；
- registry mutation 为单写者，reader 只获得 copy-out snapshot。

agent 的 WAL-before-observed 规则同时适用于 Network、Artifact 和 Deployment：外部 provider 完成后，
durable mode 先写 operation result WAL，再推进 observed state，最后 ACK provider。

## 7. 执行边界

execution provider 可使用静态 prestaged catalog，也可使用 artifact registry。动态模式在每个 Function
请求开始时按完整 tuple 解析：

```text
runtime + generation + required capabilities
+ provider ID
+ module digest
+ config digest
+ network policy digest
```

任一字段不匹配即拒绝。resolved path 是本机 registry 派生值，不来自控制消息。worker 在 STAGED
检查和实际 RUN 前仍验证 module digest；Native 与 TurboWASM 继续使用各自的隔离 worker、硬限制和
durable execution claim。

## 8. 失败语义与恢复

| 失败 | 结果 |
|---|---|
| publisher 不可信或 signature 错误 | admission/Artifact APPLY 拒绝 |
| Artifact 尚未提交 | Deployment 拒绝 |
| M3 lookup 非线性一致、不可用或无权限 | operation 失败；不 HTTP fallback |
| object CID/size 不匹配 | operation 失败；不激活 |
| executable SHA-256 不匹配 | operation 失败；不激活 |
| registry fsync/rename 失败 | 旧 generation 保持可见 |
| completion ACK 丢失 | provider 保留同一 completion；agent 按 operation ID 重试 |
| agent 在 provider 完成后崩溃 | WAL/registry 恢复并重放幂等 operation |
| 旧 Deployment generation | `STALE`/失败，不回滚 active generation |
| registry 容量或 queue 满 | fail fast；不扩容、不静默丢弃 |

shutdown 顺序是：停止接收新 intent，完成或持久化 active result，精确 ACK，关闭 provider，等待 drained，
再销毁 worker/registry/M3 resolver。未完成的异步 M3 fetch 必须回调；adapter 不允许在失败返回后再回调。

## 9. 安全边界

- mTLS 验证连接身份；MMP Ed25519 envelope 绑定 Controller principal/session/sequence/expiry。
- Artifact signature 验证软件发布者和 immutable 内容描述。
- 本机 node policy 决定 runtime 是否可用；Deployment 决定精确 provider/capability/profile。
- M3 read capability 只允许取得对象，不授予执行权限。
- registry path、activation root 和 trusted publisher key set 都来自本机配置，不来自 Mesh intent。
- 不实现自制加密算法；使用现有 Ed25519、SHA-256/BLAKE2b 和 TLS 实现。

仍需产品化的安全闸门：生产 keystore/HSM 集成、publisher key 轮换与撤销、签名审计、低权限 service
account、Windows/Linux sandbox profile、artifact 文件权限/防替换，以及独立安全审查。

## 10. 兼容性、迁移与回滚

- Resource kind 7/8 是 additive Artifact/Deployment 类型；旧节点应在 envelope validation 阶段明确拒绝。
- execution provider 保留静态 catalog；未配置 dynamic registry 时行为不变。
- agent 的 artifact provider 可选。未配置时 Artifact/Deployment intent fail closed。
- V1 registry snapshot 是内部格式，不承诺跨主版本兼容；升级前应保留 snapshot 和 M3 objects。
- 回滚可关闭 artifact provider 并恢复静态 prestaged catalog；不能在回滚时删除仍被 active registry 引用
  的 M3 object 或本地 module。

## 11. 已验证范围

当前测试覆盖：

- Artifact/Deployment canonical round-trip、padding tamper 和 signature tamper；
- trusted publisher、持久化 registry、重启恢复和 Hash 不匹配不激活；
- M3 staging 成功与 object identity mismatch；
- agent typed Artifact admission、provider dispatch、observed update、ACK 和 shutdown drain；
- execution provider 在不重启时解析原子激活 Deployment；
- 原有静态 Native/TurboWASM、durable claim 和 agent WAL/checkpoint 回归。

尚未验证：真实多节点 Controller rollout、publisher key 在线轮换、M3 Cluster 故障注入、并发大规模
artifact GC、断电文件系统矩阵及生产 sandbox。
