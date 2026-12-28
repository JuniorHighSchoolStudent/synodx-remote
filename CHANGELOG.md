# Changelog

> 本文件遵循 Keep a Changelog 1.1.0，记录 `synodx-remote` 公开发行后的能力与影响变更摘要。

## [Unreleased]

### Added

- **SynodX 规范状态管理与治理门禁基线（S4）**：补齐 `CHANGELOG.md`、`docs/roadmap.md` 与 `docs/roadmap-archive.md` 双表切片 DAG、`.synodx/doc-code-bindings.json` 与 `.synodx/state-governance-policy.json` 声明式治理配置、零依赖 Node 治理门禁脚本（`scripts/check-governance.mjs` + `npm run check:governance`）、`.githooks/pre-push` 及可移植 `post-merge`/`post-commit` 状态投影钩子。
- **S5（Relay 生产加固、真实全栈与移动端 E2E、部署模板与 CI 闭环）**：
  - `@synodx/relay`：`TokenBucketRateLimiter`（有界硬上限 `maxTrackedKeys = 4096` 与 fail-closed）、规范化 `RELAY_TRUSTED_PROXIES`（IPv4/IPv6/CIDR 与最右非可信跳）、`GET /health` 与 `GET /metrics`（`synodx-relay-metrics/1`，鉴权保护且零 PII）、三层速率限制与连接上限、全局密文字节/桶上限与 `evictedSeqWatermark`、`1001` 单一截止时间优雅排空；模块拆分（`legacy_function_caps` 清零）。
  - 全栈与移动端 E2E：`testDomFixture.ts`、`fullStack.e2e.test.ts`、`liveStack.e2e.test.ts`、`scripts/live-e2e.mjs`（`--mock-core` / `--real-core`）及 `scripts/playwright-mobile-e2e.py`（390×844 真实 Chromium WebCrypto E2EE）。
  - 部署模板与守护脚本：三端 CLI 环境变量对齐（`deploy/.env.example`）、`deploy/docker-compose.relay.yml` 健康检查与优雅停机、systemd / launchd / Windows Task Scheduler 守护模板及 `scripts/deploy-templates.test.ts` 回归门禁。
  - 增量测试与 CI：`scripts/test-affected.mjs` 传递上游闭包与 `deploy/**` 映射，`.github/workflows/ci.yml` 新增 `--mock-core` 冒烟、`playwright-mobile-e2e` 与 `docker-smoke` 作业。
- **S6（WebPush VAPID 推送、PWA 离线只读冻结与企业微信双向审批对齐）**：
  - `@synodx/protocol`：新增 WebPush 订阅端点/消息载荷契约（`synodx-webpush-msg/1`）、`lockscreen_minimal` 投影、企微 `|` 分隔 `sx1` 动作码与回调控制帧类型。
  - `@synodx/notifier`：零依赖 RFC 8291 `aes128gcm` / RFC 8292 ES256 VAPID JWT / RFC 8030 `WebPushNotifier`（`TTL` 与 JWT `exp` 解耦、HTTPS-only、默认拒绝 loopback/私网与重定向）、`WXBizMsgCrypt`（SHA-1 + AES-256-CBC + 32B PKCS#7）、仅 `owner` RBAC 的 `WeComCallbackHandler` 与 `WeComNotifier` 交互卡片。
  - `@synodx/relay`：`/callback/wecom` 盲隧道（`GET` challenge / `POST` `template_card_event`，fail-closed `404`/`503`/`405`/`429`/`400`/`413`/`504`，零明文/零密钥）与 `/egress/wecom` 有界 LRU token 缓存及 `40014`/`42001` 同 `task_id` 幂等重试。
  - `@synodx/bridge`：`bridge vapid-keygen` CLI（`vapid-keys.json` `0o600`）、`WebPushSubscriptionCoordinator`（配对三元组绑定、跨设备 `409`、世代围栏吊销与 `404`/`410` 条件清理）、`HostOutboundBridge` 集成 `WebPushNotifier`/`WeComNotifier`/`WeComCallbackHandler`。
  - `@synodx/pwa`：`offlineState.ts` `(profileGen, connGen, refreshSeq)` 只读冻结与 7 态 `ApprovalSubmissionTracker`、正向 `resolved_help_ids` 确认、`sw.js` 敏感路由 `no-store` 与 `synodx-sw-nav/1` 校验、`webpushClient.ts` 单所有者推送协调（`synodx_remote_webpush_owner_v1`）。
  - 验证与部署：扩展全栈/实时与 Playwright 移动端 E2E、`deploy/.env.example` 与守护进程模板三端变量对齐；本地 loopback fixture 验证协议、密码学与跨包集成行为；真实第三方推送云（FCM/APNs/Mozilla）与在线企微 SaaS 投递在 hermetic CI 中明确标记为 `external_vendor_not_executed`。

### Changed

- 同步刷新 [docs/architecture.md](docs/architecture.md)、[docs/protocol-v1.md](docs/protocol-v1.md) 与 [README.md](README.md)，对齐 S1–S3 已合入能力（SSE 游标订阅、扫码配对 CLI 与重启安全 E2EE 续传、飞书 `pbbp2` 出站长连接双向审批、多宿主机切换与深度链接）及四层状态管理边界。
- 更新 [README.md](README.md)、[docs/protocol-v1.md](docs/protocol-v1.md)、`package.json`、`packages/relay/src/index.ts` 与 `.synodx/doc-code-bindings.json`，对齐 S5 Relay 生产加固契约及全栈/移动端 E2E 验证入口。
- 归档 S5 切片：将 `SR-S5-LIVE-E2E-AND-RELAY-HARDENING` 自 [docs/roadmap.md](docs/roadmap.md) 迁移至 [docs/roadmap-archive.md](docs/roadmap-archive.md)（S0–S5 归档、S6–S7 活跃）；同步刷新 [docs/protocol-v1.md](docs/protocol-v1.md)、[docs/architecture.md](docs/architecture.md) 与 [README.md](README.md)，对齐 S6 线级契约、零知识密钥边界与外部验证声明。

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
