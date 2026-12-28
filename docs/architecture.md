---
status: active
owner: synodx-remote-maintainers
last_reviewed: 2026-12-28
doc_type: explanation
---

# SynodX Remote 架构说明

- **范围**：定义 `synodx-remote` 的总体分层架构、模块依赖边界、端到端安全不变量、多设备/多成员演进模型与独立开发方式。
- **维护责任 / 权威**：`architecture_contract_owner`；与 [实施路线](roadmap.md)、[CHANGELOG.md](../CHANGELOG.md) 职责解耦，不在架构正文堆砌历史流水。
- **状态**：有效（与当前 S0–S7 / `v0.2.0` 代码实现及测试对齐）。
- **关联文档**：线级协议契约见 [Remote Control Protocol v1](protocol-v1.md)，混部兼容与发版手册见 [兼容性矩阵与发版指南](compatibility-and-release.md)。

---

## 1. 设计目标与边界定位

`synodx-remote` 是 **SynodX** 的独立远程接入套件，只负责 **传输层（E2EE 盲中继 / 直连抽象）+ 通知层（脱敏提醒与卡片交互）+ 移动交互壳（Mobile-First PWA）**。

- **单一状态权威与权限下界**：调度状态、权限账本与 CAS 写入永远归属宿主机上的 `synodx` 内核；Bridge 侧有效权限严格取 `Core_authority ∩ Bridge_restrictions`，绝不放大 Core 权限，并以 `viewer` 脱敏投影与 `allowedProjects` 作用域过滤作为纵深防御底线。
- **零入站公网端口**：宿主机侧 `bridge` 永远仅发起**出站 WSS 长连接**，无需配置端口转发、公网 IP 或在宿主机暴露非 loopback 监听端口。
- **默认零知识盲中继（显式可选出口）**：公网 `relay` 默认以零知识盲模式运行（`ENABLE_WECOM_EGRESS=false`），仅做密文帧路由与按 epoch 分桶的短时环形补帧，不持有明文密钥、不持久化业务数据、不维护用户数据库；仅当显式启用 `ENABLE_WECOM_EGRESS=true` 时才开放受鉴权的 `/egress/wecom` 瞬态出口（`/ws` 与 `/callback/wecom` 保持严格零知识，完整数据清单见 [compatibility-and-release.md](compatibility-and-release.md)）。
- **前后端共享协议与加密**：全仓采用 TypeScript + Node 24 Monorepo，使 `bridge`、`relay` 与浏览器 `pwa` 100% 共享同一套类型定义、17 路由 RBAC 规则与原生 WebCrypto 加密实现，消除跨语言漂移。

---

## 2. 总体架构

```mermaid
flowchart LR
  subgraph Client["客户端（移动端 / 浏览器）"]
    PWA["@synodx/pwa\nMobile-First PWA\n单锁选主 + accessFence + WebCrypto E2EE"]
    IM["外部通知终端\n飞书 / 企业微信(微信插件) / WebPush"]
  end

  subgraph Edge["自托管边缘节点（单容器）"]
    Relay["@synodx/relay\n默认盲中继（per-epoch 环形缓冲 + 双密钥切换）\n静态 PWA + /callback/wecom 盲隧道 + 可选 /egress/wecom"]
  end

  subgraph Host["宿主机（开发机 / 工作站）"]
    Bridge["@synodx/bridge\n纯出站守护 + AuthoritativeHostStateMonitor\nCore ∩ Bridge RBAC + 轮换证明 + VAPID/企微解密"]
    Notifier["@synodx/notifier\n白名单脱敏与作用域推送（飞书/企微/WebPush）"]
    Core["synodx 内核（独立仓库）\n仅监听 127.0.0.1 loopback\n唯一状态与安全权威"]
  end

  PWA <-->|"公网：E2EE WSS 密文帧\n局域网/Tailscale：直连 HTTPS"| Relay
  Relay <-->|"纯出站 WSS + 心跳与退避重连"| Bridge
  Bridge -->|"仅 127.0.0.1 /api/v1/*（17 路由白名单）\n按设备注入 deviceToken"| Core
  Bridge --> Notifier
  Notifier -->|"仅发脱敏 NotifySummary"| IM
  IM -.->|"点击深度链接 / 卡片审批"| PWA
```

---

## 3. Monorepo 模块分工与单向依赖

```mermaid
flowchart TD
  Proto["@synodx/protocol\n类型 / E2EE / Ticket / RBAC / 脱敏器"]
  Notif["@synodx/notifier\n飞书 / 企业微信 / WebPush 分发器"]
  Relay["@synodx/relay\nWSS 盲中继 / 静态 PWA / 受控出口"]
  Bridge["@synodx/bridge\n出站守护 / 状态监控 / RBAC 代理"]
  PWA["@synodx/pwa\n单锁选主 / 续期 / 围栏 / 审批与语音"]

  Notif --> Proto
  Relay --> Proto
  Bridge --> Proto
  Bridge --> Notif
  PWA --> Proto
```

| 工作区 | 核心源码入口 | 单一职责 | 禁止跨越的边界 |
|---|---|---|---|
| `@synodx/protocol` | `packages/protocol/src/` | Wire/RPC Schema、WebCrypto E2EE 与 `rotation_proof`、`relay_ticket`（含 `iat`/`key_epoch`）、17 路由 deny-by-default RBAC、`PROTOCOL_COMPAT_MATRIX`、`NotifySummary` 脱敏 | 零 Node 专属依赖（必须同时在 Node 与浏览器运行） |
| `@synodx/relay` | `packages/relay/src/` | `1 Host <-> N Clients` 密文路由、按 `key_epoch` 分桶的有界环形缓冲、`4004`/`revoke_channel_ack`、双密钥滚动切换、`/pwa/*` 托管、`/callback/wecom` 盲隧道与可选 `/egress/wecom` | 禁止解密或缓存明文业务载荷；禁止持有 VAPID/企微回调密钥；不持久化用户数据库 |
| `@synodx/bridge` | `packages/bridge/src/` | 出站 WSS 自愈、`AuthoritativeHostStateMonitor` 与 `hostKeyEpoch`/持久化 `pendingChannelResets`/`pendingWebPushPurges`、Phase A→Dispatch→C 重鉴权、`viewerProjection.ts`、轮换与票据续期 | 禁止访问非 loopback 目标；禁止放行白名单外路由或伪造他人 `deviceToken`；回调与 VAPID 密钥仅驻留宿主机 |
| `@synodx/notifier` | `packages/notifier/src/` | 飞书卡片/RBAC、按 `scope_project_id` 过滤的零依赖 WebPush RFC 8291/8292/8030、企微 `WXBizMsgCrypt` 与仅 `owner` 回调解析、多通道分发 | 禁止发送未经 `sanitizeNotifySummary` 脱敏的原始日志/源码/路径 |
| `@synodx/pwa` | `packages/pwa/src/` | 单锁排队选主（`tabLeadership.ts` / `lockless_single_tab_only` 降级）、`accessFence.ts` 跨标签围栏、`ticketRenewal.ts` chunked 续期、交集项目选择、分离 `authGenRef`、离线冻结与 7 态审批追踪 | 禁止在明文路径外泄私钥；无 `rotation_proof` 时禁止静默覆盖旧主机；Service Worker 对敏感路由强制 `no-store` |

---

## 4. 核心安全不变量

1. **按设备独立 E2EE 信道与单调轮换状态机**：每个配对终端拥有独立 X25519 密钥对与 `channel_id = device_id`。`HostBridgeStore` 与 `AuthoritativeHostStateMonitor` 强制 `hostKeyEpoch`、`revision` 与各设备 `keyEpoch` 单调递增且同版本全量不可变；宿主机轮换（`bridge rotate-host-key`）先以旧宿主机私钥签发 `rotation_proof`，再原子提交新密钥对、提升活跃设备 `keyEpoch` 并持久化 `pendingChannelResets` 与 `pendingWebPushPurges`，崩溃重启后仍可靠清理旧通道与旧推送订阅。单设备轮换/吊销隔离不影响其他成员。
2. **`Core ∩ Bridge` RBAC 与 `viewer` 脱敏投影底线**：`REMOTE_ALLOWED_RPC_ROUTES` 对 `/api/v1/*` 执行 17 路由 deny-by-default 拦截；每次 RPC 经历 Phase A 鉴权 → Dispatch 前重检 → Phase C 投递前重检。`GET /api/v1/projects` 对受限设备与 `viewer` 无条件执行作用域过滤；`viewerProjection.ts` 保证 `/mobile/feed`、`/projects` 与 `/turns`（显式省略 `actor_id` 防上游 owner 身份泄露）与 Core 访客投影对齐，`/inbox` 采用更严格只读子集；受限设备访问缺少 `project_id` 的上游响应一律 fail-closed 返回 `403`。
3. **单锁多标签选主与跨标签即时清屏**：
   - 浏览器侧以单一排队 `navigator.locks` 请求选举唯一 Leader 打开 WSS 连接与执行 `POST /api/v1/remote/ticket/renew`（消除双连接 `4001` 震荡）；不支持 Web Locks 时显式降级为 `lockless_single_tab_only` 单标签手动接管模式。
   - `accessFence.ts` 通过串行化 `localStorage` + `BroadcastChannel` 与分离的 `authGenRef`（非终态降级/项目移除，保留同连接可恢复）/`generationRef`（终态 `4003`/`4004`，关连并触发 WebPush 清理），确保吊销、轮换或权限收窄时所有标签页立即清屏并丢弃在途陈旧响应；受限设备严格按 `Core_visible ∩ Bridge_allowed` 交集选项目，空交集时冻结写操作并呈现恢复引导。
4. **防重放、防篡改与按 Epoch 隔离**：所有密文帧通过 AES-256-GCM 绑定 AAD（`host_id:channel_id:sender:recipient:key_epoch:seq`），接收端校验单调 `seq` 并持久化 5 元组水位线；Relay 环形缓冲按 `key_epoch` 严格隔离且以 HTTP `401` 拒绝低于活跃连接 epoch 的旧票据建连。
5. **外发推送零敏感内容与作用域隔离**：飞书、企业微信与 WebPush 仅消费白名单清洗的 `NotifySummary`，WebPush 先执行 `lockscreen_minimal` 投影再按设备 `allowedProjects` 筛选订阅，防止跨项目通知泄露。
6. **Loopback、SSRF 与零知识密钥边界**：`bridge` 强制拒绝非 loopback 目标与非白名单路由；`relay` 默认关闭 `/egress/wecom`（开启时强制鉴权并硬锁定 `https://qyapi.weixin.qq.com`）；WebPush endpoint 默认拒绝非 HTTPS、loopback/私网与重定向；VAPID 私钥与企微回调解密密钥严格驻留 PC Bridge，绝不进入 Relay 容器。

---

## 5. 独立开发与演进路线

`synodx-remote` 通过 [Remote Control Protocol v1](protocol-v1.md) 与 `synodx` 主仓彻底解耦，**无需依赖主仓代码树即可独立迭代、构建与全链路测试**：

- **本地独立测试**：`packages/bridge/src/bridge.test.ts` 与 `liveStack.e2e.test.ts`、`packages/pwa/src/fullStack.e2e.test.ts` 覆盖 Mock Core、全栈多设备与双标签页浏览器链路；`npm run check:governance` 与 `npm run check:release` 分别执行文档/代码规模治理与发版一致性校验。
- **演进路线与交付状态**：各切片验收状态与后续排期统一以 [实施路线](roadmap.md)、[CHANGELOG.md](../CHANGELOG.md) 及 [兼容性矩阵与发版指南](compatibility-and-release.md) 为单一权威，本文件不维护平行进度表。
  - **已合入与封板能力边界（S0–S7 / `v0.2.0`）**：共享 WebCrypto E2EE、默认盲中继与生产加固（限速/零 PII 指标/`1001` 排空/双密钥滚动/per-epoch 缓冲）、出站自愈 Bridge 与 SSE 游标订阅、扫码配对（`synodx-pair-bundle/1`）与重启安全 5 元组水位线、飞书 `pbbp2` 长连接审批、WebPush VAPID 脱敏推送、PWA 离线只读冻结与 7 态审批追踪、企微盲隧道双向回调、宿主机/设备密钥轮换（`rotation_proof` / `4004`）、E2EE 内票据续期、17 路由 `Core ∩ Bridge` RBAC、单锁选主与跨标签 `accessFence` 清屏、以及 `scripts/release-check.mjs` / `release.yml` 发版门禁。
  - **外部验证与 GA 边界**：真实第三方推送云（FCM/APNs/Mozilla）、在线企业微信 SaaS 端点及人工审批公开分发保持诚实未执行声明（`external_vendor_not_executed` / `awaiting_human_release_approval`），作为 `v1.0.0` GA 晋级门禁。
  - **协议复用扩展**：未来如需原生移动客户端（如 Flutter），可直接复用 `@synodx/relay` 与 `Remote Control Protocol v1`，服务端零返工。
