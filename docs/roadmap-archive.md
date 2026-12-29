---
status: active
owner: synodx-remote-maintainers
last_reviewed: 2026-12-28
doc_type: reference
---

# 实施路线历史切片归档

- **范围**：承接 [实施路线](roadmap.md) 已完成并合入 `main` 的历史切片（`SR-S0-FOUNDATION` 至 `SR-S6-WEBPUSH-OFFLINE-AND-CHANNEL-PARITY`）。
- **维护责任 / 权威**：`roadmap_slice_owner`，与 `docs/roadmap.md` 联合构成完整无环 DAG。
- **状态**：有效。
- **来源**：自已完成切片收敛归档，由 `scripts/check-governance.mjs` 与 `synodx docs sync-status` 联合消费。

## 历史切片归档

| `roadmap_item_id` | `work_ref` | `coverage` | `depends_on` | `requirement` |
|---|---|---|---|---|
| `SR-S0-FOUNDATION` | `slice-sr-s0-foundation` | `full_item` | `—` | 5 工作区 Monorepo、WebCrypto E2EE 原语、零知识 WSS 盲中继、出站 Bridge、飞书/企微通知、PWA 骨架与容器部署模板 |
| `SR-S1-LIVE-BRIDGE-SSE-VOICE` | `slice-sr-s1-live-bridge-sse-voice` | `full_item` | `SR-S0-FOUNDATION` | Bridge 实时 SSE 游标订阅、`/api/v1/mobile/feed` 404 降级适配、防重定向 loopback 客户端与标准 Base64 语音闭环 |
| `SR-S2-PAIRING-ONBOARDING-CONTINUITY` | `slice-sr-s2-pairing-onboarding-continuity` | `full_item` | `SR-S1-LIVE-BRIDGE-SSE-VOICE` | 配对 CLI、fragment-only `synodx-pairing-bundle/1`、PWA 一键导入、重启安全 E2EE 水位线、Web Locks 传输与语音控制 |
| `SR-S3-FEISHU-LONGCONN-MULTIHOST-DEEPLINK` | `slice-sr-s3-feishu-longconn-multihost-deeplink` | `full_item` | `SR-S2-PAIRING-ONBOARDING-CONTINUITY` | 飞书 `pbbp2` 出站长连接卡片审批、Schema 2.0 RBAC、PWA 多宿主机切换与 host+project 深度链接及增量 CI 门禁 |
| `SR-S4-STATE-GOVERNANCE-CLOSURE` | `slice-sr-s4-state-governance-closure` | `full_item` | `SR-S3-FEISHU-LONGCONN-MULTIHOST-DEEPLINK` | 对齐 SynodX 状态管理规范：补齐 CHANGELOG、双表路线图 DAG、代码绑定清单、纯 Node 治理门禁、Git 钩子与派生状态投影 |
| `SR-S5-LIVE-E2E-AND-RELAY-HARDENING` | `slice-sr-s5-live-e2e-and-relay-hardening` | `full_item` | `SR-S4-STATE-GOVERNANCE-CLOSURE` | 真实 synodx 联调与 Playwright E2E 回归、Relay 限流/优雅下线/零 PII 指标、`deploy/.env.example` 全量同步与守护进程运维模板 |
| `SR-S6-WEBPUSH-OFFLINE-AND-CHANNEL-PARITY` | `slice-sr-s6-webpush-offline-and-channel-parity` | `full_item` | `SR-S5-LIVE-E2E-AND-RELAY-HARDENING` | 零依赖 RFC 8291/8292/8030 WebPush VAPID 脱敏推送、`bridge vapid-keygen`、PWA 离线只读冻结与 7 态追踪、企微盲隧道回调仅 `owner` RBAC 与 `/egress/wecom` 加固（`9ad5945`） |
