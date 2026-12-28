---
status: active
owner: synodx-remote-maintainers
last_reviewed: 2026-12-28
doc_type: reference
---

# Remote Control Protocol v1 协议契约

- **范围**：定义 `synodx-remote` 各组件之间及与 `synodx` 宿主机控制面的线级协议、加密规范、配对载体、RPC 信封与通知契约。
- **维护责任 / 权威**：`protocol_contract_owner`；公开 Schema 变更须同步更新本文件及 `.synodx/doc-code-bindings.json`。
- **状态**：有效（v1 基线含 S1–S6 增量，已由 `@synodx/protocol`、`@synodx/relay`、`@synodx/bridge`、`@synodx/notifier` 与 `@synodx/pwa` 实现并测试覆盖；S5 引入 Relay 生产加固：健康/指标端点、三层速率限制与可信代理、有界环形缓冲与逐出水位线、`1001` 单一截止时间优雅排空；S6 见 §6–§8）。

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

### 2.4 健康与指标 HTTP 端点（S5 生产加固）
- `GET /health`：活跃时返回 HTTP `200`（`{ ok: true, draining: false, mode: 'zero_knowledge_blind_relay', online_hosts, online_clients, routed_frames }`）；进入优雅排空后立即返回 HTTP `503`（`{ ok: false, draining: true, ... }`），供容器健康检查与负载均衡摘流。
- `GET /metrics`：须携带 `X-Synodx-Relay-Auth: Bearer <RELAY_HOST_SECRET>`，否则返回 HTTP `401`（`unauthorized`）；授权后返回 `200` 的 `synodx-relay-metrics/1` 快照：
  - `counters` 仅含严格聚合数值计数器：`routed_frames`、`replayed_frames`、`resync_required_count`、`revoked_channels`、`auth_rejected_count`、`rate_limited_upgrades`、`rate_limited_frames`、`rate_limited_egress`、`connection_cap_rejected`、`schema_violations`、`identity_mismatches`、`wecom_egress_ok`、`wecom_egress_err`。
  - 实时 gauge 字段：`draining`、`uptime_sec`、`online_hosts`、`online_clients`、`buffered_bytes`、`buffered_buckets`（及 `mode: 'zero_knowledge_blind_relay'`）。
  - **零 PII 不变量**：快照严禁包含 `host_id`、`device_id`、IP 地址、token、`relay_ticket` 或任何密文/业务 payload。

### 2.5 速率限制、可信代理与连接上限
- **Upgrade 限速**（`RELAY_UPGRADE_RATE_PER_SEC` / `RELAY_UPGRADE_BURST`，默认 `10/s`、突发 `30`）：在 `relay_ticket` 验签之前按客户端 IP 执行令牌桶检查，超限返回 HTTP `429` + `Retry-After` 并直接拒绝 socket。`X-Forwarded-For` / `X-Real-IP` 仅在 peer IP 命中 `RELAY_TRUSTED_PROXIES`（规范化 IPv4/IPv6/CIDR，按最右非可信跳解析）时采信，否则忽略；peer IP 缺失或不可解析时 fail-closed 返回 HTTP `403`。令牌桶映射硬上限 `maxTrackedKeys = 4096`：仅回收已回满的空闲桶，全部为活跃桶时 fail-closed 拒绝。
- **密文帧限速**（`RELAY_FRAME_RATE_PER_SEC` / `RELAY_FRAME_BURST`，默认 `60/s`、突发 `120`）：按 `(hostId, role, deviceId)` 会话主体分桶；超限仅下发非致命控制帧 `{ type: 'error', code: 'rate_limit_exceeded', message: 'Frame rate limit exceeded' }`，不关闭 WebSocket、不入环形缓冲，且不破坏单调 E2EE `seq`。
- **Relay 全局企业微信出口限速**（`POST /egress/wecom`，`RELAY_EGRESS_RATE_PER_SEC` / `RELAY_EGRESS_BURST`，默认 `5/s`、突发 `20`）：在鉴权后、上游 `https://qyapi.weixin.qq.com` 请求前执行全局令牌桶，超限返回 HTTP `429` + `Retry-After`；排空期间返回 HTTP `503`（`{ ok: false, error: 'relay_draining' }`）。
- **连接上限**：`RELAY_MAX_HOSTS`（跨在线 Host 与离线 Host 的 Client 统计唯一 `hostId` 命名空间，默认 `64`）与 `RELAY_MAX_CLIENTS_PER_HOST`（单 Host 客户端上限，默认 `32`）；超限以 HTTP `503` 拒绝新 Upgrade，同 ID `4001 replaced_by_newer_host` / `replaced_by_newer_client` 替换重连豁免。

### 2.6 有界密文环形缓冲与逐出水位线
- 除每桶 `256` 帧 / `10 分钟` TTL 外，全局上限 `maxBufferedBytes = 32 MiB` 与 `maxBufferedBuckets = 512`，按最旧写入逐出。
- 每桶维护 `evictedSeqWatermark`（已逐出帧最高 `seq`，初始 `0`）。仅当重连参数 `after_seq > 0` 时才触发补帧判定；`after_seq === 0` 视为 `up_to_date`。
- **`resync_required` 四类完备条件**（`ringBuffer.ts`）：① 桶不存在或保留窗口为空（`oldest === undefined`）且 `afterSeq > 0`；② `afterSeq > latestSeq`；③ `afterSeq < evictedSeqWatermark`；④ 保留窗口缺口 `afterSeq < oldest - 1`。
- 其余按 `replay` 补发（`afterSeq === latestSeq` 返回 `up_to_date`）。`afterSeq === evictedSeqWatermark` 仅在无缺口时允许补帧；若 `oldest > afterSeq + 1`，即使相等仍返回 `resync_required`。

### 2.7 优雅停机排空（WS `1001`）
- `SIGINT` / `SIGTERM` 或 `relay.close({ drainTimeoutMs })` 触发后立即置 `draining = true`（`GET /health` 返回 `503`，新 Upgrade 与 `POST /egress/wecom` 均以 `503` 拒绝）。
- 向每个已连接的 Host / Client WebSocket 仅发送一次关闭帧 `1001 relay_shutting_down`，并等待活跃连接与在途 WeCom egress 结束。
- 所有阶段共享单一绝对截止时间 `RELAY_DRAIN_TIMEOUT_MS`（默认 `3000ms`）：到期即中止在途 WeCom egress 并销毁未完成的 pending Upgrade socket，确保停机有界。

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
- **企业微信（微信插件）**：支持直连或经 `relay` 的 `POST /egress/wecom`（受 `X-Synodx-Relay-Auth` 保护、硬锁定上游 `https://qyapi.weixin.qq.com`）转发脱敏 `textcard` 消息；S6 双向回调与出口加固见 §8。
- **WebPush**：Service Worker 仅展示 `NotifySummary` 并在点击后跳转 `deep_link_fragment`；S6 VAPID 通道与本地桥订阅管理见 §6。

---

## 6. WebPush VAPID 与本地桥订阅管理（S6）

- **端点（E2EE `synodx-rpc/1` 内路由，由 PC Bridge 处理）**：`GET /api/v1/remote/webpush/vapid-key` → `{ enabled, public_key }`；`POST /api/v1/remote/webpush/subscribe`（`{ endpoint, keys: { p256dh, auth } }`）→ `{ ok: true, subscription_id }`；`POST /api/v1/remote/webpush/unsubscribe`（`{ endpoint }`）→ `{ ok: true, removed }`。
- **密码学**：零依赖实现 RFC 8291（`aes128gcm`）、RFC 8292（ES256 VAPID JWT）与 RFC 8030；`TTL` 与 JWT `exp` 解耦。Push endpoint 强制 HTTPS、禁止凭据，默认拒绝 loopback 与私网目标（解析后固定 IP，禁止重定向）。
- **载荷与所有权**：载荷仅含 `lockscreen_minimal` 投影的 `NotifySummary` 与规范化 `deep_link_fragment`（`<= 320` 字符）；订阅按 `(deviceId, clientPublicKey, keyEpoch)` 绑定，跨存活设备占用返回原子 `409`，设备吊销按世代围栏撤销清理，上游 `404`/`410` 触发条件清理。

## 7. PWA 离线只读冻结与 7 态审批提交追踪（S6）

- **只读冻结**：以 `(profileGen, connGen, refreshSeq)` 世代令牌判定刷新有效性；断连、宿主机离线、设备吊销、鉴权未就绪或快照过期时冻结全部写操作，直至收到当前世代的新鲜 HTTP `200`。
- **7 态追踪器**：`ApprovalSubmissionTracker` 严格按 `scope/validity -> non-regression -> transition` 优先级推进（`idle`、`submitting`、`confirmed_success_pending_refresh`、`unknown_outcome_reconciling`、`retry_eligible_same_decision`、`conflict_blocked`、`terminal_blocked`）；仅接受 Bridge 派生的正向 `resolved_help_ids`（`entry.help_id` 且 `entry.status === 'resolved'`）。
- **Service Worker**：敏感路由（`/api/`、`/ws`、`/synodx-relay/`、`/metrics`、`/health`、`/egress/`、`/callback/`）强制 `no-store`；点击导航仅接受规范化 fragment，并校验 `synodx-sw-nav/1` 消息的 origin 与 controller。

## 8. 企业微信双向回调与受控出口（S6）

- **回调 `/callback/wecom`**：Relay 仅作盲隧道（`GET` challenge + `POST` `template_card_event`，`wecom_callback_req`/`wecom_callback_res` 控制帧），不持有密钥、不解密；准入 fail-closed 返回 `404`/`503`/`405`/`429`/`400`/`413`/`504`。
- **Bridge 解密与 RBAC**：仅在 PC Bridge 用 `WXBizMsgCrypt`（SHA-1 验签 + AES-256-CBC + 32B PKCS#7）解密；`WECOM_USERID_BINDINGS_JSON` 映射用户，仅 `owner` 放行；`|` 分隔的 `sx1|a|r|host|project|revision|target` 动作码与有界重放去重。
- **出口 `/egress/wecom`**：硬锁定 `https://qyapi.weixin.qq.com`、`X-Synodx-Relay-Auth` 鉴权与全局限速；有界 LRU `access_token` 缓存，上游 `40014`/`42001` 以相同 `task_id` 重试一次。
