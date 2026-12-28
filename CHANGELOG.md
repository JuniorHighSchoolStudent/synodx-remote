# Changelog

> 本文件遵循 Keep a Changelog 1.1.0，记录 `synodx-remote` 公开发行后的能力与影响变更摘要。

## [Unreleased]

- 暂无未发布变更（下一里程碑：`v1.0.0` GA 外部云推送、在线企微 SaaS 实测与人工审批公开分发门禁，见 [docs/compatibility-and-release.md](docs/compatibility-and-release.md)）。

## [0.2.0] - 2026-12-28

### Added

- **S7（密钥轮换、E2EE 内票据续期、团队项目 RBAC 与 `v0.2.0` 发版工程）**：
  - `@synodx/protocol`：新增 `REMOTE_SESSION_PATH` / `REMOTE_TICKET_RENEW_PATH`、`revoke_channel` 扩展字段与 `revoke_channel_ack`、`RelayTicketPayload` 可选 `iat`/`key_epoch`、`signHostRotationProof` / `verifyHostRotationProof` 宿主轮换连续性证明、`REMOTE_ALLOWED_RPC_ROUTES` 17 路由 deny-by-default RBAC（`packages/protocol/src/rbac.ts`，零 `node:*` 导入）及 `PROTOCOL_COMPAT_MATRIX`（`0.2.0`）。
  - `@synodx/notifier`：WebPush 在发送前先投影 `lockscreen_minimal` 并向订阅选择器传入 `NotifySummary`，支持按 `scope_project_id` 过滤订阅设备。
  - `@synodx/relay`：按 `key_epoch` 分桶隔离的 `CiphertextRingBuffer`、`4004 key_rotation_required` 与 `revoke_channel_ack` 回执、陈旧 epoch 客户端建连 HTTP `401` 拒绝、`RELAY_HOST_SECRET_PREVIOUS` / `RELAY_TICKET_SECRET_PREVIOUS` 双密钥滚动切换及 `rotated_channels` / `prev_host_secret_auths` / `prev_ticket_secret_auths` 零 PII 聚合指标。
  - `@synodx/bridge`：`AuthoritativeHostStateMonitor` 单一高水位状态监控器、事务化 `pendingChannelResets`/`pendingWebPushPurges` 持久化、`rotate-host-key`（含 `rotation_proof` 预检签发、`--revoke-all`/`--no-bundles`）、`rotate-device-key`、`update-device` 与 `pair --allowed-projects` CLI、E2EE 内 `/api/v1/remote/session` 与 `/api/v1/remote/ticket/renew`、`viewerProjection.ts` 访客投影及 Phase A→Dispatch→Phase C 三阶段重鉴权。
  - `@synodx/pwa`：单一排队 `navigator.locks` 选主（`tabLeadership.ts`，无锁环境显式降级为 `lockless_single_tab_only`）、串行化跨标签访问围栏（`accessFence.ts`）、chunked 定时器票据续期调度（`ticketRenewal.ts`）、分离 `authGenRef` vs `generationRef` 原子失效、交集式受限项目选择与空交集恢复 UI、`rotation_proof` 自动替换与全新恢复手动退役 UI、`VoiceBar` 项目作用域透传。
  - 发版工程与受管文档：新增 `scripts/release-check.mjs`（`npm run check:release`，含精确 12 路径 `package-lock.json` 白名单、`deploy/Dockerfile` SHA-256 锁定与独立 `git archive` 解压核验）、`scripts/release-check.test.ts`、`.github/workflows/release.yml`（`fetch-depth: 0`、Tag 绑定与 `published: false` 演练）及 [docs/compatibility-and-release.md](docs/compatibility-and-release.md)（8 组合混部矩阵、四阶段双密钥切换手册与 `v1.0.0` GA 门禁）。
- **S6（WebPush VAPID 推送、PWA 离线只读冻结与企业微信双向审批对齐）**：
  - `@synodx/protocol` / `@synodx/notifier`：零依赖 RFC 8291 `aes128gcm` / RFC 8292 ES256 VAPID JWT / RFC 8030 `WebPushNotifier`、`synodx-webpush-msg/1`、`WXBizMsgCrypt`（SHA-1 + AES-256-CBC + 32B PKCS#7）、仅 `owner` RBAC 的 `WeComCallbackHandler` 与 `WeComNotifier` 交互卡片。
  - `@synodx/relay` / `@synodx/bridge` / `@synodx/pwa`：`/callback/wecom` 盲隧道与 `/egress/wecom` 有界 LRU token 缓存及 `40014`/`42001` 同 `task_id` 幂等重试；`bridge vapid-keygen` 与 `WebPushSubscriptionCoordinator`；PWA `(profileGen, connGen, refreshSeq)` 只读冻结、7 态 `ApprovalSubmissionTracker`、Service Worker 敏感路由 `no-store` 与单所有者推送协调。
- **S5（Relay 生产加固、真实全栈与移动端 E2E、部署模板与 CI 闭环）**：
  - `@synodx/relay`：`TokenBucketRateLimiter`（`maxTrackedKeys = 4096` fail-closed）、`RELAY_TRUSTED_PROXIES`、`GET /health` 与 `GET /metrics`（`synodx-relay-metrics/1`）、三层限速、全局密文字节/桶上限与 `evictedSeqWatermark`、`1001` 单一截止时间优雅排空。
  - 全栈与移动端 E2E：`liveStack.e2e.test.ts`、`fullStack.e2e.test.ts`、`scripts/live-e2e.mjs`（`--mock-core` / `--real-core`）、`scripts/playwright-mobile-e2e.py`（390×844 真实 Chromium 双标签页回归）、systemd/launchd/Windows 守护模板与 `ci.yml` 全轨作业。
- **S4（SynodX 规范状态管理与治理门禁基线）**：双表路线图 DAG、`.synodx/doc-code-bindings.json`、`.synodx/state-governance-policy.json`、纯 Node 治理门禁 `scripts/check-governance.mjs` 与可移植 Git 钩子。

### Changed

- 统一将根包及 5 个工作区包版本推进至 `0.2.0`（零新增外部依赖，`deploy/Dockerfile` 保持不变）。
- 将 Relay 模板与 CLI 默认部署模式对齐为零知识盲中继（`ENABLE_WECOM_EGRESS=false`），并在 `deploy/.env.example` 与 `deploy/docker-compose.relay.yml` 中显式支持 `RELAY_HOST_SECRET_PREVIOUS` / `RELAY_TICKET_SECRET_PREVIOUS` 双密钥变量。
- 归档已完成切片 `SR-S5-LIVE-E2E-AND-RELAY-HARDENING` 与 `SR-S6-WEBPUSH-OFFLINE-AND-CHANNEL-PARITY` 至 [docs/roadmap-archive.md](docs/roadmap-archive.md)，并将 [docs/protocol-v1.md](docs/protocol-v1.md) 中配对 Schema 名称统一规范为 `synodx-pair-bundle/1`，同步刷新 [docs/architecture.md](docs/architecture.md)、[docs/roadmap.md](docs/roadmap.md) 与 [README.md](README.md)。

### Security

- 强制 `Core_authority ∩ Bridge_restrictions` 权限下界与 17 路由 deny-by-default 拦截：`viewer` 写请求返回 `403`，读响应按白名单投影（`/turns` 显式省略 `actor_id` 防上游 owner 身份泄露）；`GET /api/v1/projects` 无条件按设备 `allowedProjects` 过滤；受限设备遇到无 `project_id` 作用域的上游响应（含当前实测 Core `/api/v1/inbox`）一律 fail-closed 返回 `403 project_scope_forbidden`。
- 强制状态迁移单调不变量（同版本全量不可变、宿主机轮换必伴随存活设备 `keyEpoch` 递增与持久化清理意图），并无条件禁止 `v0.1.0` Bridge 读写 S7 状态目录。
- PWA 仅在 `verifyHostRotationProof` 验签通过时自动替换旧主机条目，缺失证明的全新恢复场景强制人工确认退役；终态 `4003`/`4004` 与非终态降级/项目移除均触发跨标签即时清屏并丢弃陈旧在途响应。
- 真实外部推送云（FCM/APNs/Mozilla）、在线企微 SaaS 端点及 npmjs/Git Tag 公开分发在封闭 CI 中诚实标记为 `external_vendor_not_executed` / `awaiting_human_release_approval`。

## [0.1.0] - 2026-12-27

### Added

- **S3 · 飞书官方 `pbbp2` 出站长连接审批、多宿主机切换与深度链接**：
  - `@synodx/protocol`：`NotifySummary` 扩展脱敏 `project_id`、`scope_project_id`、`host_id`、`expected_revision`，fail-closed 校验 `target_id` 与深度链接上限（320 字符），保持零 `node:*` 导入。
  - `@synodx/notifier`：零依赖飞书 `pbbp2.Frame` Protobuf 二进制编解码与分片重组器、`FeishuAppNotifier`（`tenant_access_token` 缓存与互动卡片发送）、官方 Schema 2.0 回调 `open_id` 白名单 RBAC 解析器及有界事件去重器。
  - `@synodx/bridge`：`FeishuLongConnClient` 纯出站二进制长连接（`< 3s` 首包生命周期截止、乱序分片重组与异步磁盘鉴权）及 `AbortSignal` 支持的本机 loopback RPC。
  - `@synodx/pwa`：单一权威 `HostProfileBook` 多宿主机切换、`#host=...&project=...` 深度链接路由与重名宿主机消歧、双门控设备密钥重置屏障及跨标签页状态同步。
- **增量受影响测试门禁与 CI 流水线**：新增 `scripts/test-affected.mjs`、`.githooks/pre-commit` 与 `.github/workflows/ci.yml`（增量受影响构建/类型检查/单测 + 全量 5 工作区回归与协议纯净度校验）。
- **S2 · 设备扫码配对 CLI、PWA 一键导入、重启安全 E2EE 续传与语音控制**：
  - `@synodx/protocol`：E2EE 序列号水位线、WebCrypto `deriveBits` 公钥校验与 `#pair=` 片段载体 `synodx-pairing-bundle/1`。
  - `@synodx/bridge`：ABA 安全的锁保护状态库（`hostStore.ts`）、重启安全 `bridge-seq.json` 与事务化子命令（`run`、`pair`、`info`、`list-devices`、`mint-ticket`、`revoke`）。
  - `@synodx/pwa`：持久化设备 X25519 身份、按通道隔离水位线、Web Locks 串行传输、`#pair=` 即时地址栏擦除导入及浏览器原生语音识别/录音控制。
- **S1 · Bridge 实时 SSE 游标订阅、聚合读投影兼容与语音闭环**：新增 `SseCursorSubscriber`（`Last-Event-ID` + `epoch:seq` 断点续订）、`/api/v1/mobile/feed` 404 降级适配、防重定向 loopback 客户端与标准 Base64 语音入库。
- **S0 · 零知识 E2EE 远程控制基础套件**：5 工作区 TypeScript + Node 24 Monorepo（`@synodx/protocol`、`@synodx/notifier`、`@synodx/relay`、`@synodx/bridge`、`@synodx/pwa`）与容器化自托管部署模板（`deploy/`）。
