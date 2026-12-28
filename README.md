# synodx-remote

面向 **SynodX** 的独立零知识端到端加密（E2EE）远程控制套件，统一采用 TypeScript + Node 24 Monorepo 构建，使宿主机守护进程、盲中继与移动端 PWA 100% 共享同一套协议与 WebCrypto 加密原语。

## 架构、协议与状态导航

- **[架构说明](docs/architecture.md)**：总体分层架构、模块单向依赖与端到端安全不变量
- **[Remote Control Protocol v1](docs/protocol-v1.md)**：中继帧协议（`synodx-relay-wire/1`）、端到端加密规范（`synodx-e2ee/1`）、配对载体（`synodx-pairing-bundle/1`）、密文 RPC（`synodx-rpc/1`）与脱敏通知契约
- **[实施路线](docs/roadmap.md)** 与 **[历史切片归档](docs/roadmap-archive.md)**：当前交付状态、四层状态管理边界与受管产品切片 DAG（S0–S7）
- **[CHANGELOG.md](CHANGELOG.md)**：Keep a Changelog 1.1.0 公开变更摘要唯一入口

## 工作区组成

| 包 | 职责 |
|---|---|
| `packages/protocol` | Wire/RPC Schema、WebCrypto `X25519 + HKDF-SHA256 + AES-256-GCM`、无状态 `relay_ticket` 与白名单 `NotifySummary` 脱敏器 |
| `packages/relay` | 零知识 WSS 盲中继（有界密文环形补帧）、静态 PWA 托管、受控 `/egress/wecom` 出口与 `/callback/wecom` 盲隧道 |
| `packages/bridge` | PC 端纯出站自愈守护进程（零入站端口，仅访问 `127.0.0.1` 本机控制面，管理每设备独立 E2EE 信道、`bridge vapid-keygen`、WebPush 订阅协调与企微回调解密） |
| `packages/notifier` | 脱敏推送与回调适配器（飞书卡片 / `open_id` 白名单 RBAC + 企业微信 `WXBizMsgCrypt` 双向回调 / 零依赖 WebPush VAPID RFC 8291/8292/8030） |
| `packages/pwa` | Mobile-First PWA（双模直连/E2EE WSS 自动切换、审批卡片与语音派活、离线只读冻结、7 态审批追踪、Service Worker 与单所有者 WebPush 协调） |

## 独立开发与验证

本仓库与 `synodx` 主仓通过 [Remote Control Protocol v1](docs/protocol-v1.md) 协议解耦，可直接独立开发、构建并运行包含 Mock 控制面的端到端测试：

```bash
npm install
npm run build
npm run typecheck
npm test
npm run check:governance

# 增量受影响门禁与启用本地 Git 钩子（pre-commit / pre-push / 状态投影）
npm run test:affected
npm run hooks:install

# 全栈实时 E2EE 联调与移动端浏览器 E2E
npm run test:live-e2e          # scripts/live-e2e.mjs --mock-core：Mock 控制面全栈实时联调冒烟
npm run test:live-e2e:real     # scripts/live-e2e.mjs --real-core：隔离注册表与主目录的真实 synodx Core 端到端联调；未安装 synodx 时如实退出 2 not_executed
npm run test:playwright-mobile # scripts/playwright-mobile-e2e.py：390×844 真实 Chromium WebCrypto E2EE 移动端联调（依赖 Python Playwright）

# Bridge 设备管理子命令（run / pair / info / list-devices / mint-ticket / revoke / vapid-keygen）
npm run bridge -- info
npm run bridge -- vapid-keygen

# 独立启动 PWA 前端开发服务器
npm run dev -w @synodx/pwa
```

## S6 能力与外部验证边界

- **WebPush VAPID**：零依赖 RFC 8291（`aes128gcm`）/RFC 8292（ES256 VAPID JWT）/RFC 8030 推送，仅发送 `lockscreen_minimal` 脱敏 `NotifySummary` 与规范化深度链接；`bridge vapid-keygen` 生成 `vapid-keys.json`（`0o600`）。
- **PWA 离线只读冻结与审批追踪**：断连、宿主机离线或设备吊销时以 `(profileGen, connGen, refreshSeq)` 冻结写操作直至新鲜 HTTP `200`；7 态 `ApprovalSubmissionTracker` 仅在正向 `resolved_help_ids` 确认后释放；Service Worker 对敏感路由强制 `no-store` 并校验 `synodx-sw-nav/1` 导航。
- **企业微信双向回调**：`/callback/wecom` 经 Relay 盲隧道转发至 Bridge 解密（`WXBizMsgCrypt`），仅 `owner` RBAC 放行；`/egress/wecom` 提供有界 LRU token 缓存与 `40014`/`42001` 同 `task_id` 幂等重试。
- **诚实外部验证边界**：真实第三方浏览器推送云（FCM/APNs/Mozilla）与在线企业微信 SaaS 端点需要外部厂商凭据/基础设施；hermetic CI 使用 loopback fixture 验证并显式标记 `external_vendor_not_executed`，不将其表述为已执行的真实云验证。

## 自托管部署

`deploy/` 目录提供容器化自托管部署模板：

- `deploy/Dockerfile`：多阶段 `node:24-alpine` 镜像构建（内置 `relay` 与预构建 `pwa`，支持通过 `NODE_IMAGE`、`NPM_REGISTRY`、`VITE_BASE_PATH` 构建参数定制）
- `deploy/docker-compose.relay.yml`：使用 `docker compose -f deploy/docker-compose.relay.yml up -d --build` 启动（128m 内存限额、只读根文件系统、零宿主机端口暴露）；已内置 `stop_grace_period: 10s`、`/health` 健康检查与全量 `RELAY_*` 限流/排空/可信代理环境变量透传
- **S6 环境变量分离**：Relay Compose 仅接收中继侧配置（`ENABLE_WECOM_CALLBACK`、`RELAY_WECOM_CALLBACK_HOST_ID`、`RELAY_WECOM_CALLBACK_TIMEOUT_MS`、`RELAY_CALLBACK_RATE_PER_SEC`、`RELAY_CALLBACK_BURST`、`RELAY_WECOM_EGRESS_TIMEOUT_MS`、`RELAY_WECOM_ALLOWED_PWA_ORIGINS`）。
  - VAPID 私钥（`WEBPUSH_VAPID_PRIVATE_KEY` 或宿主机 `vapid-keys.json`）与企微回调解密/绑定密钥（`WECOM_CALLBACK_TOKEN`、`WECOM_ENCODING_AES_KEY`、`WECOM_USERID_BINDINGS_JSON`）为 PC Bridge 宿主机专用，绝不注入 Relay 容器。
- `deploy/nginx.synodx.conf.snippet`：HTTPS 子路径反向代理片段（`/synodx/` + `/synodx-relay/`）
- `deploy/.env.example`：环境变量配置模板（三端 CLI 环境变量对齐）
- 后台守护进程模板：
  - `deploy/systemd/synodx-bridge.service.example`（Linux systemd）
  - `deploy/launchd/io.synodx.bridge.plist.example`（macOS LaunchAgent）
  - `deploy/windows/install-bridge-task.ps1.example`（Windows 计划任务）

## 许可协议

本项目采用 **`MITNC-1.1`（MIT + No Capture，SPDX: `LicenseRef-MITNC-1.1`，Source-Available）**，完整条款见 [LICENSE](LICENSE)（上游来源：`github.com/the-shop/mitnc`）。
