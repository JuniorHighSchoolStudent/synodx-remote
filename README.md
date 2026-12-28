# synodx-remote

面向 **SynodX** 的独立零知识端到端加密（E2EE）远程控制套件，统一采用 TypeScript + Node 24 Monorepo 构建，使宿主机守护进程、盲中继与移动端 PWA 100% 共享同一套协议、RBAC 规则与 WebCrypto 加密原语。

## 架构、协议与状态导航

- **[架构说明](docs/architecture.md)**：总体分层架构、模块单向依赖、默认盲中继/可选出口边界、`Core ∩ Bridge` RBAC 与端到端安全不变量
- **[Remote Control Protocol v1](docs/protocol-v1.md)**：中继帧协议（`synodx-relay-wire/1`）、端到端加密规范（`synodx-e2ee/1`）、配对载体（`synodx-pair-bundle/1`）、密文 RPC（`synodx-rpc/1`）、脱敏通知与 S7 轮换/续期/RBAC 扩展
- **[兼容性矩阵与发版指南](docs/compatibility-and-release.md)**：`v0.1.0`/`v0.2.0` 8 组合混部兼容矩阵、推荐升级顺序、Relay 四阶段双密钥滚动切换手册、部署模式与运维恢复策略及 `v0.2.0`/`v1.0.0` 发版门禁
- **[实施路线](docs/roadmap.md)** 与 **[历史切片归档](docs/roadmap-archive.md)**：当前交付状态、四层状态管理边界与受管产品切片 DAG（S0–S7）
- **[CHANGELOG.md](CHANGELOG.md)**：Keep a Changelog 1.1.0 公开变更摘要唯一入口

## 工作区组成

| 包 | 职责 |
|---|---|
| `packages/protocol` | Wire/RPC Schema、WebCrypto `X25519 + HKDF-SHA256 + AES-256-GCM`、`rotation_proof`、无状态 `relay_ticket`、17 路由 deny-by-default RBAC、`PROTOCOL_COMPAT_MATRIX` 与白名单 `NotifySummary` 脱敏器 |
| `packages/relay` | 默认零知识 WSS 盲中继（per-epoch 环形补帧、`4004`/`revoke_channel_ack`、双密钥滚动切换）、静态 PWA 托管、`/callback/wecom` 盲隧道与可选 `/egress/wecom` 出口 |
| `packages/bridge` | PC 端纯出站自愈守护进程（零入站端口，仅访问 `127.0.0.1` 白名单控制面，管理每设备独立 E2EE 信道、密钥轮换、票据续期、`Core ∩ Bridge` 投影与 WebPush/企微回调） |
| `packages/notifier` | 脱敏推送与回调适配器（飞书卡片 / `open_id` 白名单 RBAC + 企业微信 `WXBizMsgCrypt` 双向回调 / 作用域过滤的零依赖 WebPush VAPID RFC 8291/8292/8030） |
| `packages/pwa` | Mobile-First PWA（单锁排队选主与 `lockless_single_tab_only` 降级、`accessFence` 跨标签清屏、E2EE 自动续期、交集项目选择、离线只读冻结、7 态审批追踪与语音派活） |

## 独立开发与验证

本仓库与 `synodx` 主仓通过 [Remote Control Protocol v1](docs/protocol-v1.md) 协议解耦，可直接独立开发、构建并运行包含 Mock 控制面的端到端测试：

```bash
npm install
npm run build
npm run typecheck
npm test
npm run check:governance
npm run check:release -- --tag v0.2.0 --base-ref 9ad5945151bdbce1c19d6d5a42cb4b8a2c7947ee

# 增量受影响门禁与启用本地 Git 钩子（pre-commit / pre-push / 状态投影）
npm run test:affected
npm run hooks:install

# 全栈实时 E2EE 联调与移动端浏览器 E2E
npm run test:live-e2e          # scripts/live-e2e.mjs --mock-core：Mock 控制面全栈实时联调冒烟
npm run test:live-e2e:real     # scripts/live-e2e.mjs --real-core：隔离注册表与主目录的真实 synodx Core 端到端联调；未安装 synodx 时如实退出 2 not_executed
npm run test:playwright-mobile # scripts/playwright-mobile-e2e.py：390×844 真实 Chromium 双标签页 WebCrypto E2EE 联调（依赖 Python Playwright）

# Bridge 设备与密钥生命周期子命令
# run / info / list-devices / pair / mint-ticket / revoke / vapid-keygen / rotate-host-key / rotate-device-key / update-device
npm run bridge -- info
npm run bridge -- vapid-keygen
npm run bridge -- pair --device-id dev-member1 --client-pubkey <b64url> --role operator --allowed-projects proj-a,proj-b
npm run bridge -- mint-ticket --device-id dev-member1 --ttl-sec 86400
npm run bridge -- update-device --device-id dev-member1 --role viewer --allowed-projects proj-a
npm run bridge -- rotate-device-key --device-id dev-member1 --client-pubkey <next_b64url>
npm run bridge -- rotate-host-key                # 为所有存活设备签发含 rotation_proof 的新配对包（支持 --revoke-all / --no-bundles）

# 独立启动 PWA 前端开发服务器
npm run dev -w @synodx/pwa
```

## S6–S7 核心能力与外部验证边界

- **WebPush VAPID 与企微双向回调（S6）**：零依赖 RFC 8291/8292/8030 脱敏推送（按 `allowedProjects` 过滤）；`/callback/wecom` 经 Relay 盲隧道转发至 Bridge 解密（`WXBizMsgCrypt`），仅 `owner` RBAC 放行；PWA 离线只读冻结与 7 态 `ApprovalSubmissionTracker` 防盲重试。
- **密钥轮换、票据平滑续期与团队项目 RBAC（S7）**：
  - `rotate-host-key` 原子提升 `hostKeyEpoch` 与活跃设备 `keyEpoch` 并签发 `rotation_proof`；`rotate-device-key` 支持单设备 epoch 轮换或公钥替换；持久化 `pendingChannelResets`/`pendingWebPushPurges` 保证崩溃后仍清理旧通道（WS `4004`）与旧推送。
  - E2EE 内 `GET /api/v1/remote/session` 与 `POST /api/v1/remote/ticket/renew` 配合 PWA Leader chunked 调度器实现无感票据续期。
  - 17 路由 deny-by-default RBAC 与 `Core ∩ Bridge` 访客投影（`/turns` 显式省略 `actor_id`）；PWA 单锁选主 + `accessFence` 跨标签即时清屏与交集式项目选择。
  - `npm run check:release` 与 `.github/workflows/release.yml` 强制校验 6 份 `package.json`、精确 12 路径 `package-lock.json` 白名单与 `deploy/Dockerfile` 不变性（演练与产物显式标记 `published: false`）。
- **诚实外部验证边界**：真实第三方浏览器推送云（FCM/APNs/Mozilla）、在线企业微信 SaaS 端点及 npmjs/Git Tag 公开分发在封闭 CI 中显式标记 `external_vendor_not_executed` / `awaiting_human_release_approval`，作为 `v1.0.0` GA 晋级门禁（详查 [兼容性矩阵与发版指南](docs/compatibility-and-release.md)）。

## 自托管部署

`deploy/` 目录提供容器化自托管部署模板：

- `deploy/Dockerfile`：多阶段 `node:24-alpine` 镜像构建（内置 `relay` 与预构建 `pwa`，支持通过 `NODE_IMAGE`、`NPM_REGISTRY`、`VITE_BASE_PATH` 构建参数定制）
- `deploy/docker-compose.relay.yml`：使用 `docker compose -f deploy/docker-compose.relay.yml up -d --build` 启动（128m 内存限额、只读根文件系统、零宿主机端口暴露）；内置 `stop_grace_period: 10s`、`/health` 健康检查与全量 `RELAY_*` 环境变量透传
- **部署模式与密钥分离**：
  - 默认以零知识盲中继模式启动（`ENABLE_WECOM_EGRESS=false`）；如需固定 IP 转发企微卡片，可显式设置 `ENABLE_WECOM_EGRESS=true`（瞬态明文边界与四阶段双密钥 `RELAY_HOST_SECRET_PREVIOUS`/`RELAY_TICKET_SECRET_PREVIOUS` 滚动切换见 [compatibility-and-release.md](docs/compatibility-and-release.md)）。
  - VAPID 私钥（`WEBPUSH_VAPID_PRIVATE_KEY` 或宿主机 `vapid-keys.json`）与企微回调解密/绑定密钥（`WECOM_CALLBACK_TOKEN`、`WECOM_ENCODING_AES_KEY`、`WECOM_USERID_BINDINGS_JSON`）为 PC Bridge 宿主机专用，绝不注入 Relay 容器。
- `deploy/nginx.synodx.conf.snippet`：HTTPS 子路径反向代理片段（`/synodx/` + `/synodx-relay/`）
- `deploy/.env.example`：环境变量配置模板（三端 CLI 环境变量对齐）
- 后台守护进程模板：
  - `deploy/systemd/synodx-bridge.service.example`（Linux systemd）
  - `deploy/launchd/io.synodx.bridge.plist.example`（macOS LaunchAgent）
  - `deploy/windows/install-bridge-task.ps1.example`（Windows 计划任务）

## 许可协议

本项目采用 **`MITNC-1.1`（MIT + No Capture，SPDX: `LicenseRef-MITNC-1.1`，Source-Available）**，完整条款见 [LICENSE](LICENSE)（上游来源：`github.com/the-shop/mitnc`）。
