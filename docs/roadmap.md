---
status: active
owner: synodx-remote-maintainers
last_reviewed: 2026-12-28
doc_type: explanation
---

# 实施路线

这是 `synodx-remote` 的产品切片路线，不是已批准的逐步编码计划；每个多文件/架构切片开工前仍须遵循跨家族方案评审冻结边界。总体分层架构见 [架构说明](architecture.md)，线级协议契约见 [Remote Control Protocol v1](protocol-v1.md)。

## 当前交付

- **当前主线基线（`v0.1.0` + S0–S4 已合入 `main`）**：涵盖 5 个 TypeScript 工作区（`@synodx/protocol`、`@synodx/notifier`、`@synodx/relay`、`@synodx/bridge`、`@synodx/pwa`）、252+ 单元/集成测试、仓内纯 Node 治理门禁与 GitHub Actions 双轨 CI。完整公开变更由 [CHANGELOG.md](../CHANGELOG.md) 维护，派生实时状态由 `synodx docs sync-status` 投影至 `.git/synodx/derived-status/`。
- **近期主线交付**：
  - **S4 状态管理与文档治理基线**：补齐 `CHANGELOG.md`、双表路线图 DAG、`.synodx/doc-code-bindings.json`、`.synodx/state-governance-policy.json`、纯 Node 治理门禁 `scripts/check-governance.mjs` 与可移植 Git 钩子（`pre-push` / `post-merge` / `post-commit`）。
  - **S3 飞书 `pbbp2` 出站长连接审批与多宿主机切换**：落地零依赖 Protobuf 长连接客户端、Schema 2.0 `open_id` 白名单回调、单权威 `HostProfileBook`、`#host=...&project=...` 深度链接与增量影响域测试门禁。
  - **S2 扫码配对与重启安全 E2EE 续传**：落地 `bridge pair/info/list-devices/mint-ticket/revoke`、`#pair=` 无痕导入、ABA 安全 `hostStore` 与 5 元组水位线持久化。
  - **S1 实时 SSE 订阅与语音闭环**：落地 `Last-Event-ID` 游标续订、`/api/v1/mobile/feed` 404 降级适配与标准 Base64 语音提交。
- **后续排期主线**：① **S5**：真实 `synodx` 内核联调 E2E + Playwright 移动端回归 + Relay 生产限流/优雅下线与运维闭环；② **S6**：WebPush VAPID 推送、PWA 离线只读降级体验强化与企业微信双向审批对齐；③ **S7**：密钥轮换与票据平滑续期、多成员团队项目权限管理与 `v0.2.0`/`v1.0.0` 正式发版工程。
- 已完成的 S0–S4 历史切片 DAG 见 [历史切片归档](roadmap-archive.md)。

## 状态管理四层边界（对齐 SynodX 规范）

| 层级 | 仓内权威与机械门禁 | 不可回收豁免红线 |
|---|---|---|
| **L1 活跃视图与活文档** | `docs/architecture.md`、`docs/protocol-v1.md`、`docs/roadmap.md`、`README.md`；由 `npm run check:governance` 校验链接/锚点、体积/行宽、代码绑定哈希与禁词 | 历史流水仅入 `CHANGELOG.md` 与 `coordination/requests/*/result.md`，禁止回灌活文档 |
| **L2 历史归档与压缩** | `CHANGELOG.md` + `docs/roadmap-archive.md` 双表 DAG；本地请求终态 `result.md` 必须声明 YAML `status` 与 `terminal_exit: true` 供 `synodx gc coordination-exit` 校验 | 未闭合阻断、审计回执与 `archive-hold` 项永不自动删除 |
| **L3 运行态与临时存储** | 派生状态投影落盘 `.git/synodx/derived-status/`（由 `post-merge`/`post-commit` 自动刷新，禁止手改）；本地 `.runtime/` 受 `runtime_gc_policy` 策略保护 | 未显式配置保留策略与校验前禁止自动清理 |
| **L4 调度与会话记忆态** | 业务调度权威永远归属宿主机 `synodx` 内核；`synodx-remote` 仅持久设备密钥、序列号水位线（`bridge-seq.json`）与 `HostProfileBook` | 严禁在 `relay` 或 `pwa` 复制第二状态权威 |

## 当前与后续受管产品切片矩阵

下表为人类审阅、`scripts/check-governance.mjs` 与 `synodx docs sync-status` 共同消费的活跃切片定义，与 [历史切片归档](roadmap-archive.md) 联合构成完整 DAG：

| `roadmap_item_id` | `work_ref` | `coverage` | `depends_on` | `requirement` |
|---|---|---|---|---|
| `SR-S5-LIVE-E2E-AND-RELAY-HARDENING` | `slice-sr-s5-live-e2e-and-relay-hardening` | `full_item` | `SR-S4-STATE-GOVERNANCE-CLOSURE` | 真实 synodx 联调与 Playwright E2E 回归、Relay 限流/优雅下线/零 PII 指标、`deploy/.env.example` 全量同步与守护进程运维模板 |
| `SR-S6-WEBPUSH-OFFLINE-AND-CHANNEL-PARITY` | `slice-sr-s6-webpush-offline-and-channel-parity` | `full_item` | `SR-S5-LIVE-E2E-AND-RELAY-HARDENING` | WebPush VAPID 脱敏推送闭环、PWA 断连只读冻结与幂等重试体验强化、企业微信回调白名单 RBAC 与出口加固 |
| `SR-S7-TEAM-RBAC-KEY-ROTATION-AND-RELEASE` | `slice-sr-s7-team-rbac-key-rotation-and-release` | `full_item` | `SR-S6-WEBPUSH-OFFLINE-AND-CHANNEL-PARITY` | 宿主机/设备 `key_epoch` 轮换与 `relay_ticket` 平滑续期、多成员项目权限降级清屏及 `v0.2.0`/`v1.0.0` 发版流水线 |

## 历史交付入口

- [CHANGELOG.md](../CHANGELOG.md)：按版本倒序的公开交付摘要与未发布变更（历史交付唯一入口）。
- [历史切片归档](roadmap-archive.md)：已完成并合入 `main` 的 S0–S4 历史切片 DAG 归档表。

## 阶段推进与验收退出标准（S5–S7）

| 切片 | 核心交付范围 | 退出验收判据（可重跑门禁） |
|---|---|---|
| **S5** | 真实 `synodx <-> bridge <-> relay <-> pwa` 联调 E2E、Playwright 移动端回归、Relay 限流与 SIGTERM 排空、部署配置对齐 | 全量单测 + 联调/Playwright E2E + Docker 镜像构建冒烟全绿；无函数超 100 物理行 |
| **S6** | WebPush VAPID 通道（仅发 `NotifySummary`）、PWA 断连 `stale` 冻结横幅与 CAS 冲突恢复、企微回调 RBAC | 通知通道单元/集成回归 + PWA 离线/重连测试 + 零明文泄露断言全绿 |
| **S7** | `bridge rotate-host-key`、E2EE 内票据续期、成员 `4003` 吊销与降级清屏、版本兼容矩阵与发版检查单 | 密钥轮换/重放/跨标签降级清屏 E2E 全绿，完成 `CHANGELOG` 封板与受审发布 |
