---
status: active
owner: synodx-remote-maintainers
last_reviewed: 2026-12-28
doc_type: reference
---

# 兼容性矩阵、密钥轮换运维与发版指南

- **范围**：定义 `synodx-remote` `v0.1.0` 与 `v0.2.0` 混部兼容性、`PROTOCOL_COMPAT_MATRIX` 契约、Relay 四阶段双密钥滚动切换手册、部署模式边界、运维恢复策略，以及 `v0.2.0` 发版检查单与 `v1.0.0` GA 晋级门禁。
- **维护责任 / 权威**：`release_compatibility_owner`；公开协议与部署契约同步受 [Remote Control Protocol v1](protocol-v1.md)、[架构说明](architecture.md) 与 `.synodx/doc-code-bindings.json` 约束。
- **状态**：有效（与 S7 / `v0.2.0` 封板代码基线对齐）。
- **关联文档**：[Remote Control Protocol v1](protocol-v1.md)、[架构说明](architecture.md)、[实施路线](roadmap.md)、[CHANGELOG.md](../CHANGELOG.md)。

---

## 1. 协议兼容基线与升级顺序

### 1.1 `PROTOCOL_COMPAT_MATRIX` 契约摘要

`@synodx/protocol`（`packages/protocol/src/types.ts`）导出机器可校验的兼容矩阵常量，作为发版脚本与跨包集成的单一基线：

| 字段 | 规范值 | 说明 |
|---|---|---|
| `protocol_package_version` | `0.2.0` | 与 6 份 `package.json` 及 `package-lock.json` 严格一致 |
| `wire_schema` | `synodx-relay-wire/1` | 中继控制帧与路由外层协议 |
| `e2ee_frame_schema` / `e2ee_info` | `synodx-e2ee-frame/1` / `synodx-e2ee/1` | AES-256-GCM 密文帧与 HKDF-SHA256 派生信息串 |
| `rpc_schema` / `mobile_feed_schema` | `synodx-rpc/1` / `synodx-mobile-feed/1` | 密文内 RPC 信封与聚合读投影 |
| `pairing_bundle_schema` | `synodx-pair-bundle/1` | `#pair=` 片段载体（S7 新增可选连续性证明字段） |
| `supported_ticket_versions` | `[1]` | 无状态 HMAC-SHA256 `relay_ticket` 版本集合 |
| `min_node_major` | `22` | 运行与构建最低 Node.js 主版本（推荐 Node 24） |
| `ws_close_codes` | `4001` / `4003` / `4004` / `1001` | `replaced` / `revoked` / `key_rotation_required` / `shutting_down` |

### 1.2 推荐升级顺序

跨版本滚动升级严格遵循 **Relay (`v0.2.0`) -> Bridge (`v0.2.0`) -> PWA (`v0.2.0`)** 三步顺序：

1. **先升级 Relay 至 `v0.2.0`**：向下兼容 `v0.1.0` 无 `key_epoch`/`iat` 票据与旧版 `revoke_channel`（映射为 `4003`），同时就绪按 epoch 分桶的环形缓冲、`4004` / `revoke_channel_ack` 与双密钥滚动能力。
2. **再升级 PC Bridge 至 `v0.2.0`**：激活 `hostKeyEpoch`、`AuthoritativeHostStateMonitor`、持久化 `pendingChannelResets`/`pendingWebPushPurges`、17 路由 deny-by-default RBAC 与 E2EE 内票据续期端点。
3. **最后升级 PWA 至 `v0.2.0`**：激活单锁多标签选主、`accessFence` 跨标签清屏、chunked 票据自动续期、`rotation_proof` 无感宿主替换与交集式受限项目选择；**在接入任何新配对的 `allowedProjects` 受限设备前，必须先完成 PWA 升级**。

---

## 2. 8 组合混部兼容矩阵（v0.1.0 与 v0.2.0）

下表完整覆盖 `(Relay, Bridge, PWA) ∈ {v0.1.0, v0.2.0}^3` 全部 8 种组合及严禁的跨状态降级场景：

| # | Relay | Bridge | PWA | 兼容状态 | 确定性行为与前提摘要 |
|---|---|---|---|---|---|
| 1 | `v0.1.0` | `v0.1.0` | `v0.1.0` | Legacy Baseline | 既有 S6 行为（仅 `4003` 吊销，无 S7 轮换/续期/受限项目扩展） |
| 2 | `v0.2.0` | `v0.1.0` | `v0.1.0` | Supported (Step 1) | `v0.2.0` Relay 兼容无 `key_epoch`/`iat` 的 `v0.1.0` 票据，旧 `revoke_channel` 按 `4003` 处理 |
| 3 | `v0.2.0` | `v0.1.0` | `v0.2.0` | Supported (Step 1b) | 同 #2；`v0.2.0` PWA 将 `/remote/session` 与 `/remote/ticket/renew` 的 `404` 优雅降级为不可续期，读流正常 |
| 4 | `v0.2.0` | `v0.2.0` | `v0.1.0` | Supported (Step 2，有前提) | 仅限未限制项目设备或显式带项目深度链接访问（见下注 4）；单标签运行 |
| 5 | `v0.2.0` | `v0.2.0` | `v0.2.0` | Supported (Target) | 完整 S7 能力集（含受限项目设备配对、轮换证明、续期、多标签选主与清屏） |
| 6 | `v0.1.0` | `v0.2.0` | `v0.2.0` | Transitional (Limited) | 旧 Relay 忽略 `reason`/`up_to_key_epoch`/`reset_id` 且无 `revoke_channel_ack`（见下注 6） |
| 7 | `v0.1.0` | `v0.2.0` | `v0.1.0` | Transitional (Limited，有前提) | 叠加 #6 的旧 Relay 限制与 #4 的旧 PWA 作用域/配对前提，轮换时按 `4003` 终态吊销（见下注 7） |
| 8 | `v0.1.0` | `v0.1.0` | `v0.2.0` | Transitional (Limited) | 在旧 Relay 上保持与 #3 相同的 `/remote/session` 与续期 `404` 优雅降级 |
| — | Any | `v0.1.0` on S7 state | Any | **Prohibited** | **无条件禁止**：S7 前 Bridge 不执行 `allowedProjects` 且会破坏 `hostKeyEpoch`/`pendingEffects`（见下注 P） |

### 关键组合规范细则

- **注 4（组合 #4：`v0.2.0` Relay + `v0.2.0` Bridge + `v0.1.0` PWA）**：仅支持未配置 `allowedProjects` 的设备，或通过显式项目作用域深度链接（`#host=...&project=<allowed>`）打开的场景。**接入任何新配对的 `allowedProjects` 受限设备前，必须先将 PWA 升级至 `v0.2.0`**（因为 `v0.1.0` PWA 配对后会重置 `activeProjectId = null` 且省略 `query.project`）。该组合忽略 `access_updated` 事件；在 `4004` 前收到 `revoke_channel` 将记为终态吊销；若仅收到独立 `4004` 而无控制帧则按重连退避处理；仅支持单标签页。
- **注 6（组合 #6：`v0.1.0` Relay + `v0.2.0` Bridge + `v0.2.0` PWA）**：`v0.1.0` Relay 忽略 `reason`、`up_to_key_epoch`、`reset_id`（一律以 `4003` 关闭、清空整桶且不回传 `revoke_channel_ack`）。`v0.2.0` Bridge 对单个 WS 会话将未确认的 `revoke_channel` 重试上限锁定为 `3` 次并记录告警；待 Relay 升级并回传 `revoke_channel_ack`，或设备以 `keyEpoch > reset.upToKeyEpoch` 的认证 E2EE 帧恢复通信后，再清理持久化的 `pendingChannelResets`。
- **注 7（组合 #7：`v0.1.0` Relay + `v0.2.0` Bridge + `v0.1.0` PWA）**：同时受制于注 6（旧 Relay 无 `4004`/无 ack）与注 4（旧 PWA 仅支持未受限或显式深度链接），密钥轮换将被旧端视为 `4003` 终态吊销。
- **注 P（禁止行：`v0.1.0` Bridge 运行于 S7 状态文件）**：Pre-S7 Bridge 既不执行 `allowedProjects` 隔离，也不识别或保留 `hostKeyEpoch`、`pendingChannelResets`、`pendingWebPushPurges`；无论是否存在历史备份，均**无条件禁止**降级运行。

---

## 3. Relay 四阶段双密钥滚动切换手册

Relay 支持对宿主鉴权密钥（`RELAY_HOST_SECRET` / `RELAY_HOST_SECRET_PREVIOUS`）与票据签名密钥（`RELAY_TICKET_SECRET` / `RELAY_TICKET_SECRET_PREVIOUS`）实施零中断滚动切换。备选旧密钥须满足 `>= 16` 字符且严格不等于主密钥，否则启动 fail-closed 拒绝。

- **零密钥启动日志**：`buildRelayStartupLog` 仅输出布尔状态 `dual_host_secret_active` 与 `dual_ticket_secret_active`，绝不记录任何密钥值。
- **零 PII 指标观测**：`GET /metrics`（`synodx-relay-metrics/1`）新增严格聚合计数器 `prev_host_secret_auths`、`prev_ticket_secret_auths` 与 `rotated_channels`。
- **排空行为**：每次 Relay 滚动重启均触发 WS `1001 relay_shutting_down` 优雅排空（`GET /health` 立即转 `503`，共享 `RELAY_DRAIN_TIMEOUT_MS` 单一截止时间），Bridge 与 PWA 自动退避重连。

| 阶段 | 执行动作 | 验收判据 |
|---|---|---|
| **1. Stage（双密钥预备）** | 在 Relay 将新密钥写入主变量（`RELAY_HOST_SECRET` / `RELAY_TICKET_SECRET`），将旧密钥写入 `*_PREVIOUS`，执行滚动重启（触发 `1001` 排空） | 启动日志显示 `dual_host_secret_active: true` / `dual_ticket_secret_active: true`，既有宿主与客户端重连成功 |
| **2. Cutover（宿主机切换）** | 依次更新所有 PC Bridge 的 `RELAY_HOST_SECRET` 与 `RELAY_TICKET_SECRET` 为新主密钥并重启守护进程 | Bridge 以新主密钥连入 Relay；新签发与 E2EE 内续期票据均由新主密钥签名 |
| **3. Overlap + Expiry Evidence（重叠观察与过期举证）** | 保持双密钥运行至少 `>= max_issued_ticket_ttl`（覆盖所有旧票据自然过期或完成 E2EE 内平滑续期） | 连续观测 `GET /metrics` 中 `prev_host_secret_auths` 与 `prev_ticket_secret_auths` 增速归零且满足过期时长 |
| **4. Retire（退役旧密钥）** | 删除 Relay 的 `RELAY_HOST_SECRET_PREVIOUS` 与 `RELAY_TICKET_SECRET_PREVIOUS` 并滚动重启 | 启动日志显示 `dual_host_secret_active: false` / `dual_ticket_secret_active: false`，旧密钥与旧票据全部拒收 |

---

## 4. 部署模式边界与运维恢复策略

### 4.1 Relay 两种部署模式

1. **零知识盲中继模式（默认，`ENABLE_WECOM_EGRESS=false`）**：
   - `packages/relay/src/cli.ts`、`deploy/.env.example` 与 `deploy/docker-compose.relay.yml` 均以盲模式为默认配置。
   - Relay 在 `/ws` 与 `/callback/wecom` 仅转发 E2EE 密文帧或不透明企微加密 XML，**零业务明文可见**、不持有 X25519/VAPID/企微回调密钥、不维护用户或项目数据库。
2. **可选固定 IP 企微出口模式（`ENABLE_WECOM_EGRESS=true`）**：
   - 保持 `/ws` 与 `/callback/wecom` 零知识边界不变，显式启用 `POST /egress/wecom`（受 `RELAY_HOST_SECRET` / `RELAY_HOST_SECRET_PREVIOUS` 鉴权，上游硬锁定 `https://qyapi.weixin.qq.com`）。
   - `/egress/wecom` 完整瞬态明文清单：`corp_id`、`corp_secret`（归宿主机 Bridge 所有，按请求瞬态透传）、`agent_id`、`to_user`、经 `sanitizeNotifySummary` 清洗的 `NotifySummary`、经 `RELAY_WECOM_ALLOWED_PWA_ORIGINS` 校验的 PWA `url`、可选 `interactive_buttons`/`task_id`，以及纯内存短期 WeCom `access_token` LRU 缓存（零落盘、零密钥日志）。

### 4.2 运维恢复与全新状态恢复

- **源码回滚（发版前 / CI）**：基于独立工作树与 `--no-ff` 合并；发版前回归直接丢弃分支或执行 `git revert -m 1 <merge_sha>`。
- **无条件禁止降级**：已部署环境严禁使用 `v0.1.0` Bridge 读写 S7 状态目录（见 §2 注 P）。
- **带证明前向恢复（Authenticated Forward Recovery，`>= v0.2.0` 且保留 `BRIDGE_STATE_DIR`）**：
  - 前向修复 Bridge 二进制，必要时执行 `bridge rotate-host-key` 轮换宿主机 X25519 密钥对。
  - Bridge 在落盘前用旧宿主机私钥签发 `rotation_proof` 并持久化 `pendingChannelResets` / `pendingWebPushPurges`；PWA 校验 `rotation_proof` 通过后自动无感替换旧主机条目并清理旧通道。
- **全新状态恢复（Fresh-State Recovery，`BRIDGE_STATE_DIR` 丢失且无旧宿主机私钥）**：
  - 重建干净的 `BRIDGE_STATE_DIR` 并重新 `bridge pair` 各设备。
  - 因缺乏旧宿主机私钥无法签发 `rotation_proof`，PWA 会保留旧主机条目与既有访问围栏，直到用户在界面中显式点击确认退役/替换旧主机；Relay 上残留的旧密文桶经有界 10 分钟环形 TTL 自动过期，或经 Relay 重启/宿主鉴权清理。已提交的密钥轮换与设备吊销在密码学上不可逆。

---

## 5. v0.2.0 发版检查单与 v1.0.0 GA 门禁

### 5.1 `v0.2.0` 发版验证检查单

1. **发布一致性门禁（`npm run check:release`）**：
   - 执行 `node scripts/release-check.mjs --tag v0.2.0 --base-ref <base_sha> --pack-dir <tmp_dir>`。
   - 校验根及 5 个工作区 `package.json`、内部 `@synodx/*` 依赖、`package-lock.json` 与 `PROTOCOL_COMPAT_MATRIX.protocol_package_version` 全量对齐 `0.2.0`。
   - 强制校验 `package-lock.json` 相对 `--base-ref` 仅允许精确 12 个工作区版本路径变更（零新增或漂移外部依赖），且 `deploy/Dockerfile` SHA-256 保持不变。
   - 校验 `CHANGELOG.md` 符合 Keep a Changelog 1.1.0 且存在非空 `[0.2.0] - YYYY-MM-DD` 节；带 `--verify-git-tag` 时校验 `git rev-parse "${tag}^{commit}" === HEAD`。
   - 复用 `runGovernanceAudit()` 与协议零 `node:*` 纯净度检查；生成 `git archive`、`release-manifest.json`（含 `published: false`）与 `SHA256SUMS`，并在独立临时目录解压核验校验和、版本号、`deploy/Dockerfile` SHA-256 及零 `coordination/`/`.env` 泄露。
2. **全链路与多端验证**：
   - 5/5 工作区 `npm run build`、`npm run typecheck`、`npm test` 与 `npm run check:governance` 全绿（含 `scripts/check-governance.test.ts` 与 `scripts/release-check.test.ts`）。
   - `npm run test:live-e2e`（`--mock-core`）、`npm run test:live-e2e:real`（`--real-core`）、`npm run test:playwright-mobile`（真实 Chromium 双标签页）与 `git diff --check` 全绿。
3. **GitHub Actions 发版流水线（`.github/workflows/release.yml`）**：
   - `actions/checkout@v4` 使用 `fetch-depth: 0`；支持 `workflow_dispatch` 演练与 `v*.*.*` Tag 触发（Tag 推送强制 `--verify-git-tag`）。
   - 演练产物通过 `release-artifacts` 上传，`release-manifest.json` 强制记录 `published: false` 且 `commit_sha === GITHUB_SHA`。

### 5.2 `v1.0.0` GA 晋级门禁（诚实外部边界 `AC-S7-EXT`）

在 `v0.2.0` 封闭可复现 CI 中，以下外部厂商与人工发布环节保持诚实未执行声明，并作为晋级 `v1.0.0` GA 的显式前置门禁：

| 外部项 | `v0.2.0` 当前状态 | `v1.0.0` GA 退出要求 |
|---|---|---|
| 真实浏览器推送云（FCM / APNs / Mozilla） | `external_vendor_not_executed`（由 loopback fixture 覆盖 RFC 8291/8292/8030） | 在真实外部推送云与移动设备上完成端到端送达、锁屏脱敏与吊销停推验收 |
| 在线企业微信 SaaS Webhook 与双向回调 | `external_vendor_not_executed`（由本地加密回环与 egress fixture 覆盖） | 在真实企微自建应用完成回调验签、卡片审批与固定 IP 出口送达验收 |
| npmjs 公开包发布与受保护 Git Tag 推送 | `awaiting_human_release_approval`（`release.yml` 保持 `published: false`） | 经维护者人工审批后执行正式 Git Tag 推送与受审分发 |
