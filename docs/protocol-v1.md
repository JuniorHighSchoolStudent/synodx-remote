---
status: active
owner: synodx-remote-maintainers
last_reviewed: 2026-12-28
doc_type: reference
---

# Remote Control Protocol v1 协议契约

- **范围**：定义 `synodx-remote` 各组件之间及与 `synodx` 宿主机控制面的线级协议、加密规范、配对载体、RPC 信封与通知契约。
- **维护责任 / 权威**：`protocol_contract_owner`；公开 Schema 变更须同步更新本文件及 `.synodx/doc-code-bindings.json`。
- **状态**：有效（v1 基线含 S1–S3 增量，已由 `@synodx/protocol`、`@synodx/relay`、`@synodx/bridge`、`@synodx/notifier` 与 `@synodx/pwa` 实现并测试覆盖）。

---

## 1. 端到端交互时序

```mermaid
sequenceDiagram
  autonumber
  participant PWA as @synodx/pwa (客户端)
  participant Relay as @synodx/relay (盲中继)
  participant Bridge as @synodx/bridge (宿主机守护)
  participant Core as synodx (127.0.0.1 权威内核)

  Bridge->>Relay: WSS /ws?role=host&host_id=... (X-Synodx-Relay-Auth)
  Relay-->>Bridge: welcome (max_frame_bytes, server_time)

  PWA->>Relay: WSS /ws?role=client&host_id=...&device_id=...&after_seq=N&ticket=...
  Relay-->>PWA: welcome (host_online) [+ 补帧或 resync_required]

  PWA->>Relay: e2ee_frame (AES-256-GCM 密文: synodx-rpc/1 req)
  Relay->>Bridge: 原样透传密文帧（不解密）
  Bridge->>Bridge: 校验单调 seq + AEAD 解密
  Bridge->>Core: 127.0.0.1 HTTP /api/v1/* (注入绑定 deviceToken)
  Core-->>Bridge: 按角色脱敏后的 JSON / CAS 结果
  Bridge->>Relay: e2ee_frame (AES-256-GCM 密文: synodx-rpc/1 res)
  Relay->>PWA: 原样透传密文帧
```

---

## 2. 中继层协议（`synodx-relay-wire/1`）

### 2.1 连接鉴权
- **Host 建连**：`GET /ws?role=host&host_id=<host_id>`，请求头携带 `X-Synodx-Relay-Auth: Bearer <RELAY_HOST_SECRET>`（常量时间比对）。
- **Client 建连**：`GET /ws?role=client&host_id=<host_id>&device_id=<device_id>&after_seq=<n>&ticket=<relay_ticket>`。
  - `relay_ticket` 为无状态签名令牌：`base64url(payload).base64url(HMAC-SHA256(RELAY_TICKET_SECRET, body))`，载荷为 `{"v":1,"host_id":"...","device_id":"...","role":"viewer|operator|owner","exp":1798339200}`。
  - 中继无需维护用户数据库，仅验签与校验 `host_id`、`device_id`、`exp` 匹配即可放行。

### 2.2 控制帧与密文帧 Schema

```json
// 双向密文路由帧（中继仅验证路由字段与合法性，不读取 ciphertext）
{
  "schema": "synodx-e2ee-frame/1",
  "type": "e2ee_frame",
  "host_id": "pc-home",
  "channel_id": "dev-9f3a1c2b",
  "sender": "client",
  "recipient": "host",
  "key_epoch": 1,
  "seq": 17,
  "nonce": "<12-byte base64url>",
  "ciphertext": "<AES-256-GCM ciphertext+tag base64url>"
}
```

控制帧集合：
- `welcome`：`{ type, role, host_id, host_online, max_frame_bytes, server_time }`
- `ping` / `pong`：`{ type, ts }`
- `presence`：`{ type, host_id, online, since }`
- `revoke_channel`（仅 Host 可发）：`{ type, host_id, channel_id }` → 中继立刻以 `4003 channel_revoked` 关闭目标客户端并清空其环形缓冲
- `resync_required`：`{ type, reason, latest_seq }` → 提示客户端重拉完整快照

### 2.3 补帧与配额
- 单帧负载上限默认 `512 KiB`。
- 环形缓冲按 `(host_id, channel_id, recipient)` 仅保存密文，默认上限 `256` 帧、TTL `10 分钟`；重连传入 `after_seq` 自动补发缺漏帧，超出窗口返回 `resync_required`。

---

## 3. 端到端加密规范（`synodx-e2ee/1`）

- **密钥协商**：每台宿主机持有持久化 X25519 密钥对，每个客户端设备独立生成 X25519 密钥对。
- **密钥派生**：
  - `shared = X25519(local_private, peer_public)`
  - `okm = HKDF-SHA256(ikm=shared, salt=UTF8("{host_id}:{channel_id}:{key_epoch}"), info=UTF8("synodx-e2ee/1"), len=64)`
  - `host_to_client_key = okm[0..32)`，`client_to_host_key = okm[32..64)`
- **认证加密**：`AES-256-GCM`（12-byte CSPRNG `nonce`，128-bit auth tag），`AAD = UTF8("{host_id}:{channel_id}:{sender}:{recipient}:{key_epoch}:{seq}")`。
- **防重放与重启安全水位线**：接收端记录 `last_recv_seq`，任何 `seq <= last_recv_seq` 立即抛 `e2ee_replay_detected` 并拒收；双端按 5 元组 `(host_id, channel_id, key_epoch, local_pub, peer_pub)` 持久化发送/接收水位线（Bridge 落盘 `bridge-seq.json`，PWA 按通道键隔离存储并由 Web Locks 串行化）。
- **扫码配对载体（`synodx-pairing-bundle/1`）**：通过 URL fragment `#pair=<base64url>` 传递宿主机公钥、`relay_ws_url`（强制 `ws://`/`wss://` 且禁止凭据/片段）、`host_id`、`device_id`、`role` 与 `relay_ticket`（URL 总长 `<= 8192`）；PWA 导入前经 WebCrypto `deriveBits` 验公钥可用，读取后立即经 `history.replaceState` 擦除 `#pair=`。

---

## 4. 密文内 RPC 与事件协议（`synodx-rpc/1`）

解密 `ciphertext` 后得到统一业务信封，使客户端在直连与中继两种模式下共享同一套业务状态机：

```json
// 客户端 -> 宿主机请求
{
  "schema": "synodx-rpc/1",
  "kind": "req",
  "req_id": "r-101",
  "method": "POST",
  "path": "/api/v1/intents",
  "query": { "project": "synodx" },
  "body": {
    "intent_type": "resolve_help_request",
    "idempotency_key": "idem-0192",
    "expected_revision": 12,
    "payload": { "help_id": "hlp-42", "decision": "approve", "note": "确认执行" }
  }
}

// 宿主机 -> 客户端响应
{
  "schema": "synodx-rpc/1",
  "kind": "res",
  "req_id": "r-101",
  "status": 200,
  "body": { "applied": true, "inbox_revision": 13 }
}

// 宿主机 -> 客户端增量事件
{
  "schema": "synodx-rpc/1",
  "kind": "event",
  "cursor_id": "ep-9a1b2c:45",
  "event_type": "turn_awaiting_approval",
  "state_revision": "13",
  "payload": { "turn_id": "turn-1" }
}
```

### 宿主控制面依赖清单
`bridge` 仅转发 `/api/v1/*` 路径至本机 `127.0.0.1` 的 `synodx` 服务，核心消费端点包括：
- **读取与进度**：`GET /api/v1/mobile/feed`（聚合读投影 `synodx-mobile-feed/1`）、`GET /api/v1/projects`、`GET /api/v1/inbox`、`GET /api/v1/turns`
- **审批与写操作**：`POST /api/v1/intents`（CAS `expected_revision` + `idempotency_key`）、`POST /api/v1/turns`、`POST /api/v1/turns/cancel`
- **本地优先语音**：`POST /api/v1/voice/intake`、`POST /api/v1/voice/transcribe`
- **配对与吊销**：`POST /api/v1/pair/challenge`、`POST /api/v1/pair/complete`、`POST /api/v1/devices/revoke`

---

## 5. 脱敏通知与卡片回调契约

所有外发通知在进入具体通道前强制经 `sanitizeNotifySummary` 过滤，仅保留封闭白名单字段：

```json
{
  "severity": "action_required",
  "project_id": "synodx",
  "scope_project_id": "synodx",
  "host_id": "pc-home",
  "expected_revision": 12,
  "title": "待审批：发布变更确认",
  "summary": "涉及 2 个模块改动，等待 owner 确认",
  "action_kind": "turn_approval",
  "target_id": "turn-a1b2c3",
  "deep_link_fragment": "#/approvals/turn-a1b2c3?host=pc-home&project=synodx"
}
```

- **白名单与长度不变量**：`target_id` 在可执行动作下 fail-closed 严禁静默截断；`deep_link_fragment` 硬上限 `320` 字符，支持多宿主机/项目参数（`host` / `project`）并与 PWA 单一权威 `HostProfileBook` 及重名宿主机消歧联动。
- **飞书**：支持自定义群机器人 Webhook（可选 HMAC 签名）、`FeishuAppNotifier` 互动卡片推送与官方 `pbbp2` 二进制 Protobuf 纯出站长连接（`FeishuLongConnClient`，含乱序分片重组、`< 3s` 首包确认与 Schema 2.0 回调 `open_id -> (deviceId, role)` 白名单 RBAC，未授权用户或 `viewer` 一律 fail-closed 拒绝）。
- **企业微信（微信插件）**：支持直连或经 `relay` 的 `POST /egress/wecom`（受 `X-Synodx-Relay-Auth` 保护、硬锁定上游 `https://qyapi.weixin.qq.com`）转发脱敏 `textcard` 消息。
- **WebPush**：Service Worker 仅展示 `NotifySummary` 并在点击后跳转 `deep_link_fragment`（服务端 VAPID 通道规划见 [实施路线](roadmap.md) S6）。
