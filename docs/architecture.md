---
status: active
owner: synodx-remote-maintainers
last_reviewed: 2026-12-28
doc_type: explanation
---

# SynodX Remote 架构说明

- **范围**：定义 `synodx-remote` 的总体分层架构、模块依赖边界、端到端安全不变量、多设备/多成员演进模型与独立开发方式。
- **维护责任 / 权威**：`architecture_contract_owner`；与 [实施路线](roadmap.md)、[CHANGELOG.md](../CHANGELOG.md) 职责解耦，不在架构正文堆砌历史流水。
- **状态**：有效（与当前 S0–S6 代码实现及测试对齐）。
- **关联协议**：线级帧格式、加密原语与 RPC Schema 见 [Remote Control Protocol v1](protocol-v1.md)。

---

## 1. 设计目标与边界定位

`synodx-remote` 是 **SynodX** 的独立远程接入套件，只负责 **传输层（E2EE 盲中继 / 直连抽象）+ 通知层（脱敏提醒与卡片交互）+ 移动交互壳（Mobile-First PWA）**。

- **单一状态权威**：调度状态、权限账本、CAS 写入与 `viewer` 脱敏永远归属宿主机上的 `synodx` 内核；`synodx-remote` 绝不成为第二个调度器或状态库。
- **零入站公网端口**：宿主机侧 `bridge` 永远仅发起**出站 WSS 长连接**，无需配置端口转发、公网 IP 或在宿主机暴露非 loopback 监听端口。
- **零知识盲中继**：公网 `relay` 仅做密文帧路由与短时环形补帧，不持有明文密钥、不持久化业务数据、不维护用户数据库。
- **前后端共享协议与加密**：全仓采用 TypeScript + Node 24 Monorepo，使 `bridge`、`relay` 与浏览器 `pwa` 100% 共享同一套类型定义与原生 WebCrypto 加密实现，消除跨语言漂移。

---

## 2. 总体架构

```mermaid
flowchart LR
  subgraph Client["客户端（移动端 / 浏览器）"]
    PWA["@synodx/pwa\nMobile-First PWA\nWebCrypto E2EE + 语音派活 + 审批卡"]
    IM["外部通知终端\n飞书 / 企业微信(微信插件) / WebPush"]
  end

  subgraph Edge["自托管边缘节点（单容器）"]
    Relay["@synodx/relay\n零知识 WSS 盲中继 + 静态 PWA 托管\n可选 /egress/wecom 出口与 /callback/wecom 盲隧道"]
  end

  subgraph Host["宿主机（开发机 / 工作站）"]
    Bridge["@synodx/bridge\n纯出站自愈守护进程\n每设备独立 E2EE 信道 + VAPID/企微回调解密"]
    Notifier["@synodx/notifier\n白名单脱敏推送（飞书/企微/WebPush）与回调解析"]
    Core["synodx 内核（独立仓库）\n仅监听 127.0.0.1 loopback\n唯一状态与安全权威"]
  end

  PWA <-->|"公网：E2EE WSS 密文帧\n局域网/Tailscale：直连 HTTPS"| Relay
  Relay <-->|"纯出站 WSS + 心跳与退避重连"| Bridge
  Bridge -->|"仅 127.0.0.1 /api/v1/*\n按设备注入 deviceToken"| Core
  Bridge --> Notifier
  Notifier -->|"仅发脱敏 NotifySummary"| IM
  IM -.->|"点击深度链接 / 卡片审批"| PWA
```

---

## 3. Monorepo 模块分工与单向依赖

```mermaid
flowchart TD
  Proto["@synodx/protocol\n类型 / E2EE / Ticket / 脱敏器"]
  Notif["@synodx/notifier\n飞书 / 企业微信 / 分发器"]
  Relay["@synodx/relay\nWSS 盲中继 / 静态 PWA / 受控出口"]
  Bridge["@synodx/bridge\n出站守护 / 设备密钥库 / Loopback RPC"]
  PWA["@synodx/pwa\n双模 Transport / 进度 / 审批 / 语音"]

  Notif --> Proto
  Relay --> Proto
  Bridge --> Proto
  Bridge --> Notif
  PWA --> Proto
```

| 工作区 | 核心源码入口 | 单一职责 | 禁止跨越的边界 |
|---|---|---|---|
| `@synodx/protocol` | `packages/protocol/src/` | Wire/RPC Schema、WebCrypto E2EE 原语、`relay_ticket`、`NotifySummary` 脱敏、WebPush 订阅与企微动作码契约 | 零 Node 专属依赖（必须同时在 Node 与浏览器运行） |
| `@synodx/relay` | `packages/relay/src/` | `1 Host <-> N Clients` 密文路由、有界环形缓冲、`/pwa/*` 防穿越托管、`/egress/wecom` 出口与 `/callback/wecom` 盲隧道 | 禁止解密或缓存明文业务载荷；禁止持有 VAPID/企微回调密钥；不持久化用户数据库 |
| `@synodx/bridge` | `packages/bridge/src/` | 出站 WSS 自愈、每设备密钥会话、loopback 强校验代理、`bridge vapid-keygen`、WebPush 订阅协调与企微回调解密 | 禁止访问非 loopback 目标；禁止客户端伪造他人 `deviceToken`；回调密钥仅驻留宿主机 |
| `@synodx/notifier` | `packages/notifier/src/` | 飞书卡片/RBAC、WebPush RFC 8291/8292/8030 零依赖推送、企微 `WXBizMsgCrypt` 与仅 `owner` 回调解析、多通道分发 | 禁止发送未经 `sanitizeNotifySummary` 脱敏的原始日志/源码/路径 |
| `@synodx/pwa` | `packages/pwa/src/` | 双模 Transport、进度流/审批/语音、离线只读冻结、7 态审批追踪、Service Worker 与 WebPush 单所有者协调（`synodx_remote_webpush_owner_v1`） | 禁止在明文路径外泄私钥；Service Worker 对敏感路由强制 `no-store` |

---

## 4. 核心安全不变量

1. **按设备独立 E2EE 信道（单人起步 → 平滑升小团队）**：每个配对终端拥有独立 X25519 密钥对与 `channel_id = device_id`。团队场景下吊销某成员设备时，Host 仅销毁该设备会话并下发 `revoke_channel`，**其他成员密钥与在线连接完全不受影响**。
2. **宿主端权威鉴权与脱敏**：`bridge` 按已验签 E2EE 信道对应的 `device_id` 注入本机 `deviceToken` 调用 `synodx`，由 `synodx` 强制执行 `viewer / operator / owner` 权限与项目可见范围裁剪。
3. **防重放与防篡改**：所有密文帧通过 AES-256-GCM 绑定 AAD（`host_id:channel_id:sender:recipient:key_epoch:seq`），接收端严格校验单调递增 `seq`，重放或篡改一律 fail-closed 丢弃。
4. **外发推送零敏感内容**：飞书、企业微信与 WebPush 仅消费经白名单清洗的 `NotifySummary`（自动剥离本机路径、代码块与 Token），正文只传摘要与深度链接。
5. **Loopback 与 SSRF 护栏**：`bridge` 强制拒绝非 `127.0.0.1/localhost/::1` 目标与非 `/api/v1/` 路径；`relay` 的 `/egress/wecom` 强制校验 `X-Synodx-Relay-Auth` 且目标主机硬锁定为 `https://qyapi.weixin.qq.com`；WebPush endpoint 默认要求 HTTPS 并拒绝 loopback/私网目标（解析后固定 IP，禁止重定向）。
6. **零知识密钥边界**：WebPush VAPID 私钥（`vapid-keys.json` `0o600` 或 `WEBPUSH_VAPID_PRIVATE_KEY`）与企微回调解密密钥（`WECOM_CALLBACK_TOKEN`、`WECOM_ENCODING_AES_KEY`、`WECOM_USERID_BINDINGS_JSON`）严格驻留 PC Bridge，绝不出现在 Relay 容器（`docker-compose.relay.yml`）；回调经盲隧道转发，Relay 不解密不落盘明文。

---

## 5. 独立开发与演进路线

`synodx-remote` 通过 [Remote Control Protocol v1](protocol-v1.md) 与 `synodx` 主仓彻底解耦，**无需依赖主仓代码树即可独立迭代、构建与全链路测试**：

- **本地独立测试**：`packages/bridge/src/bridge.test.ts` 内置 Mock `synodx` 控制面，可直接验证 `Mock Core <-> Bridge <-> Relay <-> 多设备 E2EE Client` 全链路行为；`npm run dev -w @synodx/pwa` 可独立调试移动端界面；`npm run check:governance` 执行仓内文档与代码规模治理自查。
- **演进路线与交付状态**：各切片验收状态与后续排期（S0–S5 已归档、S6 WebPush/离线冻结/企微双向对齐本地验证完成、S7 密钥轮换与多成员发版）统一以 [实施路线](roadmap.md) 及 [CHANGELOG.md](../CHANGELOG.md) 为单一权威，本文件不再维护平行进度表。
  - **已合入能力边界（S0–S5）**：共享 WebCrypto E2EE、零知识 WSS 盲中继与生产加固（限速/指标/优雅排空）、出站自愈 Bridge 与 SSE 游标订阅、扫码一键配对 CLI（`synodx-pairing-bundle/1`）与重启安全 5 元组水位线、飞书官方 `pbbp2` 出站长连接双向卡片审批、单权威 `HostProfileBook` 多宿主机切换与深度链接、语音派活、全栈/移动端 E2E 及增量 CI 门禁。
  - **S6 能力边界（本地实现与验证）**：`HostOutboundBridge` 集成 `WebPushNotifier`、`WeComNotifier` 与 `WeComCallbackHandler`；Bridge 提供 `bridge vapid-keygen` CLI 与 `WebPushSubscriptionCoordinator`（世代围栏吊销与 `404`/`410` 条件清理）；PWA 以 `offlineState.ts` / `webpushClient.ts` / `sw.js` 实现 `(profileGen, connGen, refreshSeq)` 只读冻结、7 态审批提交追踪、敏感路由 `no-store` 与单所有者推送协调（`synodx_remote_webpush_owner_v1`）。
  - **外部验证边界**：真实第三方浏览器推送云（FCM/APNs/Mozilla）与在线企业微信 SaaS 端点需外部厂商凭据/基础设施，hermetic CI 以 loopback fixture 覆盖并显式标记 `external_vendor_not_executed`。
  - **协议复用扩展**：未来如需原生移动客户端（如 Flutter），可直接复用 `@synodx/relay` 与 `Remote Control Protocol v1`，服务端零返工。
