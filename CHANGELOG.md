# Changelog

> 本文件遵循 Keep a Changelog 1.1.0，记录 `synodx-remote` 公开发行后的能力与影响变更摘要。

## [Unreleased]

### Added

- **SynodX 规范状态管理与治理门禁基线（S4）**：补齐 `CHANGELOG.md`、`docs/roadmap.md` 与 `docs/roadmap-archive.md` 双表切片 DAG、`.synodx/doc-code-bindings.json` 与 `.synodx/state-governance-policy.json` 声明式治理配置、零依赖 Node 治理门禁脚本（`scripts/check-governance.mjs` + `npm run check:governance`）、`.githooks/pre-push` 及可移植 `post-merge`/`post-commit` 状态投影钩子。

### Changed

- 同步刷新 [docs/architecture.md](docs/architecture.md)、[docs/protocol-v1.md](docs/protocol-v1.md) 与 [README.md](README.md)，对齐 S1–S3 已合入能力（SSE 游标订阅、扫码配对 CLI 与重启安全 E2EE 续传、飞书 `pbbp2` 出站长连接双向审批、多宿主机切换与深度链接）及四层状态管理边界。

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
