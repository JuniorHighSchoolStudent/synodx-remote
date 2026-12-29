---
status: active
owner: synodx-remote-maintainers
last_reviewed: 2026-12-28
doc_type: reference
---

# Remote Control Protocol v1 协议契约

- **范围**：定义 `synodx-remote` 各组件之间及与 `synodx` 宿主机控制面的线级协议、加密规范、配对载体、RPC 信封与通知契约。
- **维护责任 / 权威**：`protocol_contract_owner`；公开 Schema 变更须同步更新本文件及 `.synodx/doc-code-bindings.json`。
- **状态**：有效（v1 基线含 S1–S7 增量；混部兼容、双密钥切换与发版检查单见 [compatibility-and-release.md](compatibility-and-release.md)）。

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
- **Host 建连**：`GET /ws?role=host&host_id=<host_id>`，请求头携带 `X-Synodx-Relay-Auth: Bearer <RELAY_HOST_SECRET>`（支持主/备双密钥常量时间比对）。
- **Client 建连**：`GET /ws?role=client&host_id=<host_id>&device_id=<device_id>&after_seq=<n>&ticket=<relay_ticket>`。
  - `relay_ticket` 为无状态签名令牌：`base64url(payload).base64url(HMAC-SHA256(RELAY_TICKET_SECRET, body))`，载荷为 `{"v":1,"host_id":"...","device_id":"...","role":"viewer|operator|owner","exp":1798339200,"iat":1795747200,"key_epoch":1}`（`iat`/`key_epoch` 为 S7 可选字段）。
  - 中继无用户数据库，仅验签并校验 `host_id`、`device_id`、`exp`（及 `iat < exp`、防旧 `key_epoch` 回退）即可放行。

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
- `ping` / `pong`：`{ type, ts }`；`presence`：`{ type, host_id, online, since }`
- `revoke_channel`（仅 Host 可发）：`{ type, host_id, channel_id, reason?, up_to_key_epoch?, reset_id? }` → 按 `reason` 以 `4003 channel_revoked` 或 `4004 key_rotation_required` 关闭匹配 epoch 的客户端、清理缓冲并回传 `revoke_channel_ack`（详见 §9）
- `resync_required`：`{ type, reason, latest_seq }` → 提示客户端重拉完整快照

### 2.3 补帧与配额
- 单帧负载上限默认 `512 KiB`；环形缓冲按 `(host_id, channel_id, recipient, key_epoch)` 仅存密文，每桶默认 `256` 帧、TTL `10 分钟`，重连传入 `after_seq` 补发缺漏帧，超窗返回 `resync_required`。

### 2.4 健康与指标 HTTP 端点（S5）
- `GET /health`：活跃返回 `200`（`{ ok: true, draining: false, mode: 'zero_knowledge_blind_relay', online_hosts, online_clients, routed_frames }`）；排空期返回 `503`（`draining: true`）。
- `GET /metrics`：须携带 `X-Synodx-Relay-Auth`（未授权 `401`），返回 `synodx-relay-metrics/1` 快照：
  - `counters` 仅含严格聚合计数器：`routed_frames`、`replayed_frames`、`resync_required_count`、`revoked_channels`、`rotated_channels`、`prev_host_secret_auths`、`prev_ticket_secret_auths`、`auth_rejected_count`、`rate_limited_upgrades`、`rate_limited_frames`、`rate_limited_egress`、`rate_limited_callbacks`、`connection_cap_rejected`、`schema_violations`、`identity_mismatches`、`wecom_egress_ok/err`、`wecom_callback_ok/err/timeout`。
  - gauge：`draining`、`uptime_sec`、`online_hosts`、`online_clients`、`buffered_bytes`、`buffered_buckets`。**零 PII 不变量**：禁止含 `host_id`、`device_id`、IP、token 或密文。

### 2.5 速率限制、可信代理与连接上限
- **Upgrade 限速**（默认 `10/s`、突发 `30`）：在票据验签前按客户端 IP 执行令牌桶，超限 `429` + `Retry-After`。仅 peer IP 命中 `RELAY_TRUSTED_PROXIES` 时按最右非可信跳采信 `X-Forwarded-For`/`X-Real-IP`；peer IP 不可解析时 fail-closed `403`。桶表硬上限 `4096`（全活跃时 fail-closed）。
- **密文帧限速**（默认 `60/s`、突发 `120`）：按 `(hostId, role, deviceId)` 分桶；超限下发非致命 `{ type: 'error', code: 'rate_limit_exceeded', message }`，不关连接、不入缓冲、不破单调 `seq`。
- **企微出口限速**（`POST /egress/wecom`，默认 `5/s`、突发 `20`）：鉴权后全局令牌桶，超限 `429`，排空期 `503`（`relay_draining`）。
- **连接上限**：`RELAY_MAX_HOSTS`（默认 `64`）与 `RELAY_MAX_CLIENTS_PER_HOST`（默认 `32`），超限 `503`；同 ID `4001 replaced_by_newer_*` 替换重连豁免。

### 2.6 有界密文环形缓冲与逐出水位线
- 全局上限 `maxBufferedBytes = 32 MiB`、`maxBufferedBuckets = 512`（按最旧逐出），每桶维护 `evictedSeqWatermark`（初始 `0`）。仅 `after_seq > 0` 触发补帧判定，`after_seq === 0` 视作 `up_to_date`。
- **`resync_required` 四类条件**：① 桶不存在或为空且 `afterSeq > 0`；② `afterSeq > latestSeq`；③ `afterSeq < evictedSeqWatermark`；④ 窗口缺口 `afterSeq < oldest - 1`。`afterSeq === evictedSeqWatermark` 仅无缺口时允许补帧。S7 指定 `keyEpoch` 时严格仅查精确 epoch 桶，绝不跨 epoch 回退。

### 2.7 优雅停机排空（WS `1001`）
- `SIGINT`/`SIGTERM` 或 `relay.close()` 置 `draining = true`（`/health`、新 Upgrade 与 `/egress/wecom` 均返 `503`），向已连 socket 发送一次 `1001 relay_shutting_down`，所有阶段共享单一截止时间 `RELAY_DRAIN_TIMEOUT_MS`（默认 `3000ms`），运维滚动步骤见 [compatibility-and-release.md](compatibility-and-release.md)。

---

## 3. 端到端加密规范（`synodx-e2ee/1`）

- **密钥协商**：每台宿主机持有持久化 X25519 密钥对，每个客户端设备独立生成 X25519 密钥对。
- **密钥派生**：
  - `shared = X25519(local_private, peer_public)`
  - `okm = HKDF-SHA256(ikm=shared, salt=UTF8("{host_id}:{channel_id}:{key_epoch}"), info=UTF8("synodx-e2ee/1"), len=64)`
  - `host_to_client_key = okm[0..32)`，`client_to_host_key = okm[32..64)`
- **认证加密**：`AES-256-GCM`（12-byte CSPRNG `nonce`，128-bit auth tag），`AAD = UTF8("{host_id}:{channel_id}:{sender}:{recipient}:{key_epoch}:{seq}")`。
- **防重放与重启安全水位线**：接收端记录 `last_recv_seq`，任何 `seq <= last_recv_seq` 立即抛 `e2ee_replay_detected` 并拒收；双端按 5 元组 `(host_id, channel_id, key_epoch, local_pub, peer_pub)` 持久化发送/接收水位线（Bridge 落盘 `bridge-seq.json`，PWA 按通道键隔离存储并由 Web Locks 串行化）。
- **扫码配对载体（`synodx-pair-bundle/1`）**：通过 URL fragment `#pair=<base64url>` 传递 `host_pubkey`、`relay_ws_url`（强制 `ws://`/`wss://` 且禁凭据/片段）、`host_id`、`device_id`、`key_epoch`、`relay_ticket` 及可选轮换证明字段（见 §9，URL 总长 `<= 8192`）；PWA 导入前经 WebCrypto `deriveBits` 验公钥可用，读取后立即经 `history.replaceState` 擦除 `#pair=`。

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
`bridge` 仅转发受控 `/api/v1/*` 路径至本机 `127.0.0.1` 的 `synodx` 服务（S7 强制 17 路由白名单，见 §9），核心端点：
- **读取与进度**：`GET /api/v1/mobile/feed`（`synodx-mobile-feed/1`）、`GET /api/v1/projects`、`GET /api/v1/inbox`、`GET /api/v1/turns`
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

- **白名单与长度不变量**：`target_id` 在可执行动作下 fail-closed 严禁截断；`deep_link_fragment` 硬上限 `320` 字符，支持 `host`/`project` 参数并与 `HostProfileBook` 联动。
- **飞书**：支持 Webhook、互动卡片推送与官方 `pbbp2` 二进制 Protobuf 纯出站长连接（`< 3s` 首包确认、Schema 2.0 `open_id -> (deviceId, role)` 白名单 RBAC，未授权或 `viewer` fail-closed 拒绝）。
- **企业微信（微信插件）**：支持直连或经 `relay` 的 `POST /egress/wecom`（`X-Synodx-Relay-Auth` 保护、硬锁定 `https://qyapi.weixin.qq.com`）转发脱敏卡片；双向回调见 §8。
- **WebPush**：Service Worker 仅展示 `NotifySummary` 并跳转 `deep_link_fragment`；VAPID 通道与订阅管理见 §6。

---

## 6. WebPush VAPID 与本地桥订阅管理（S6）

- **Bridge 本地端点（`synodx-rpc/1`）**：`GET /api/v1/remote/webpush/vapid-key`、`POST /api/v1/remote/webpush/subscribe`、`POST /api/v1/remote/webpush/unsubscribe`。
- **密码学与安全**：零依赖 RFC 8291（`aes128gcm`）/RFC 8292（ES256 JWT）/RFC 8030（`TTL` 与 JWT `exp` 解耦）；endpoint 强制 HTTPS、禁凭据、默认拒 loopback/私网与重定向；载荷仅含 `lockscreen_minimal` 投影 `NotifySummary`（`synodx-webpush-msg/1`）且按设备 `allowedProjects` 过滤。订阅绑定 `(deviceId, clientPublicKey, keyEpoch)`，跨存活设备占坑返 `409`，吊销/轮换按世代围栏清理，上游 `404`/`410` 触发条件清理。

## 7. PWA 离线只读冻结与 7 态审批提交追踪（S6）

- **只读冻结**：以 `(profileGen, connGen, refreshSeq)` 判定刷新有效性；断连、宿主机离线、设备吊销、鉴权未就绪或快照过期时冻结写操作，直至当前世代新鲜 HTTP `200`。
- **7 态追踪器**：`ApprovalSubmissionTracker` 按 `scope/validity -> non-regression -> transition` 推进 7 态（`idle`/`submitting`/`confirmed_success_pending_refresh`/`unknown_outcome_reconciling`/`retry_eligible_same_decision`/`conflict_blocked`/`terminal_blocked`），仅接受 Bridge 正向 `resolved_help_ids`。
- **Service Worker**：敏感路由强制 `no-store`，校验 `synodx-sw-nav/1` origin 与 controller。

## 8. 企业微信双向回调与受控出口（S6）

- **回调 `/callback/wecom`**：Relay 仅作盲隧道（`wecom_callback_req`/`wecom_callback_res`），不持密钥不解密，准入 fail-closed（`404`/`503`/`405`/`429`/`400`/`413`/`504`）；Bridge 以 `WXBizMsgCrypt`（SHA-1 + AES-256-CBC + 32B PKCS#7）解密并执行 `WECOM_USERID_BINDINGS_JSON` 仅 `owner` RBAC、`|` 分隔 `sx1` 动作码与去重。
- **出口 `/egress/wecom`**：默认关闭（`ENABLE_WECOM_EGRESS=false`），显式开启时硬锁定 `qyapi.weixin.qq.com`、有界 LRU token 缓存及 `40014`/`42001` 同 `task_id` 幂等重试一次（数据清单见 [compatibility-and-release.md](compatibility-and-release.md)）。

## 9. S7 协议扩展（密钥轮换证明、票据续期与项目作用域 RBAC）

- **轮换证明（`synodx-pair-bundle/1`）**：可选 `host_key_epoch`（`>=1`）、`previous_host_pubkey`（32B、`!==host_pubkey`）、`rotation_proof`（32B，需 `host_key_epoch>=2`）：`HKDF-SHA256(X25519(prevPriv,cliPub),"synodx-host-rotate/1:"+h+":"+d,"synodx-rotation-proof/1",32)` 对 `"synodx-rotate-proof/1:"+h+":"+d+":"+prev+":"+next+":"+hEp+":"+dEp+":"+wsUrl` 做 HMAC-SHA256。
- **通道轮换**：`revoke_channel` 含 `reason`（`4003`|`4004`）、`up_to_key_epoch`、`reset_id` 并回 `revoke_channel_ack`；旧 epoch 建连返 `401`。
- **会话与续期**：`GET /api/v1/remote/session` 与 `POST /api/v1/remote/ticket/renew` 返回 `role`/`allowed_projects`/`key_epoch`/`access_revision`/`expires_at`/`issued_ttl_sec`，变更推 `access_updated`。
- **RBAC 与兼容**：17 路由 deny-by-default（5 `bridge_local`+`/projects`+3 `scoped_read`+5 `scoped_write`+3 `admin_only`，余 `403`）；`PROTOCOL_COMPAT_MATRIX` 见 [compatibility-and-release.md](compatibility-and-release.md)。
