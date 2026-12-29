---
status: active
owner: synodx-remote-maintainers
last_reviewed: 2026-12-28
doc_type: explanation
---

# 实施路线

这是 `synodx-remote` 的产品切片路线，不是已批准的逐步编码计划；每个多文件/架构切片开工前仍须遵循跨家族方案评审冻结边界。总体分层架构见 [架构说明](architecture.md)，线级协议契约见 [Remote Control Protocol v1](protocol-v1.md)，混部兼容与发版检查单见 [兼容性矩阵与发版指南](compatibility-and-release.md)。

## 当前交付

- **当前主线基线（`v0.2.0` 封板候选，S0–S6 已合入并归档，S7 交付收口中）**：涵盖 5 个 TypeScript 工作区（`@synodx/protocol`、`@synodx/notifier`、`@synodx/relay`、`@synodx/bridge`、`@synodx/pwa`）、仓内纯 Node 治理与发版门禁、全栈/真实 Core/双标签 Playwright E2E 与 GitHub Actions CI/Release 双轨流水线。完整公开变更由 [CHANGELOG.md](../CHANGELOG.md) 维护，派生实时状态由 `synodx docs sync-status` 投影至 `.git/synodx/derived-status/`。
- **近期主线交付**：
  - **S7 密钥轮换、E2EE 票据续期、团队项目 RBAC 与 `v0.2.0` 发版工程（当前封板切片）**：
    - 协议与双端轮换/续期：落地 `rotate-host-key`/`rotate-device-key`/`update-device` 与 `rotation_proof`、`AuthoritativeHostStateMonitor` 与持久化 `pendingChannelResets`/`pendingWebPushPurges`、per-epoch 环形缓冲与 `4004`/`revoke_channel_ack`、Relay 四阶段双密钥切换及 E2EE 内 `POST /api/v1/remote/ticket/renew` 续期调度。
    - 团队 RBAC 与发版工程：落地 17 路由 deny-by-default RBAC 与 `Core ∩ Bridge` 脱敏投影、PWA 单锁主备选主与跨标签 `accessFence` 清屏、`scripts/release-check.mjs`、`.github/workflows/release.yml` 及 [兼容性矩阵与发版指南](compatibility-and-release.md)。
  - **S6 WebPush、PWA 离线只读冻结与企业微信双向审批（已合入 `9ad5945` 并归档）**：落地零依赖 RFC 8291/8292/8030 WebPush VAPID 脱敏推送、`bridge vapid-keygen`、PWA 断连只读冻结与 7 态审批提交追踪、企微盲隧道回调仅 `owner` RBAC 与 `/egress/wecom` 加固。
  - **S5 真实联调 E2E 与 Relay 生产加固（已归档）**：落地 `--mock-core`/`--real-core` 全栈联调、Playwright 移动端回归、Relay 三层限速/零 PII 指标/`1001` 优雅排空与三端守护进程模板。
  - **S0–S4 基础套件、配对、飞书长连接与状态治理基线（已归档）**：完成 5 包 Monorepo、WebCrypto E2EE、SSE 游标续订、扫码配对与重启安全水位线、飞书 `pbbp2` 长连接审批、多宿主机切换与纯 Node 治理门禁。
- **下一里程碑（`v1.0.0` GA 门禁）**：在封闭 CI `v0.2.0` 封板基础上，推进真实外部浏览器推送云（FCM/APNs/Mozilla）实测、在线企业微信 SaaS Webhook 实测与人工审批的 npmjs/Git Tag 正式发布（详见 [兼容性矩阵与发版指南](compatibility-and-release.md#5-v020-发版检查单与-v100-ga-门禁)）。
- 已完成的 S0–S6 历史切片 DAG 见 [历史切片归档](roadmap-archive.md)。

## 状态管理四层边界（对齐 SynodX 规范）

| 层级 | 仓内权威与机械门禁 | 不可回收豁免红线 |
|---|---|---|
| **L1 活跃视图与活文档** | `docs/architecture.md`、`docs/protocol-v1.md`、`docs/compatibility-and-release.md`、`docs/roadmap.md`、`README.md`；由 `npm run check:governance` 校验链接/锚点、体积/行宽、代码绑定哈希与禁词 | 历史流水仅入 `CHANGELOG.md` 与 `coordination/requests/*/result.md`，禁止回灌活文档 |
| **L2 历史归档与压缩** | `CHANGELOG.md` + `docs/roadmap-archive.md` 双表 DAG；本地请求终态 `result.md` 必须声明 YAML `status` 与 `terminal_exit: true` 供 `synodx gc coordination-exit` 校验 | 未闭合阻断、审计回执与 `archive-hold` 项永不自动删除 |
| **L3 运行态与临时存储** | 派生状态投影落盘 `.git/synodx/derived-status/`（由 `post-merge`/`post-commit` 自动刷新，禁止手改）；本地 `.runtime/` 受 `runtime_gc_policy` 策略保护 | 未显式配置保留策略与校验前禁止自动清理 |
| **L4 调度与会话记忆态** | 业务调度权威永远归属宿主机 `synodx` 内核；`synodx-remote` 仅持久设备密钥、序列号水位线（`bridge-seq.json`）与 `HostProfileBook` | 严禁在 `relay` 或 `pwa` 复制第二状态权威 |

## 当前与后续受管产品切片矩阵

下表为人类审阅、`scripts/check-governance.mjs` 与 `synodx docs sync-status` 共同消费的活跃切片定义，与 [历史切片归档](roadmap-archive.md) 联合构成完整 DAG：

| `roadmap_item_id` | `work_ref` | `coverage` | `depends_on` | `requirement` |
|---|---|---|---|---|
| `SR-S7-TEAM-RBAC-KEY-ROTATION-AND-RELEASE` | `slice-sr-s7-team-rbac-key-rotation-and-release` | `full_item` | `SR-S6-WEBPUSH-OFFLINE-AND-CHANNEL-PARITY` | 宿主机/设备 `key_epoch` 轮换与 `relay_ticket` 平滑续期、多成员项目权限降级清屏及 `v0.2.0`/`v1.0.0` 发版流水线 |

## 历史交付入口

- [CHANGELOG.md](../CHANGELOG.md)：按版本倒序的公开交付摘要与未发布变更（历史交付唯一入口）。
- [历史切片归档](roadmap-archive.md)：已完成并合入 `main` 的 S0–S6 历史切片 DAG 归档表。
- [兼容性矩阵与发版指南](compatibility-and-release.md)：`v0.1.0`/`v0.2.0` 8 组合混部矩阵、双密钥切换手册与 `v0.2.0`/`v1.0.0` 发版门禁。

## 阶段推进与验收退出标准（S7 与 v1.0.0 GA）

| 里程碑 | 核心交付范围 | 退出验收判据（可重跑门禁） |
|---|---|---|
| **S7 / `v0.2.0`** | 宿主机与设备密钥轮换（`rotation_proof` / `4004`）、E2EE 票据续期、17 路由 RBAC 与 `Core ∩ Bridge` 投影、单锁选主与跨标签清屏、兼容矩阵与 `release.yml` 演练 | 5/5 build/typecheck/test + `--mock-core`/`--real-core` + 双标签 Playwright E2E + `check:governance` + `check:release`（12 路径 lockfile 白名单与独立解压）+ 远端 CI & `release.yml` dry-run 全绿（`published: false`） |
| **`v1.0.0` GA** | 外部厂商推送云实测、在线企微 SaaS 回调实测与人工审批公开分发 | 完成真实 FCM/APNs/Mozilla 推送云与在线企微 SaaS 端到端验收，并经维护者人工审批执行正式 Tag/npmjs 发布 |
