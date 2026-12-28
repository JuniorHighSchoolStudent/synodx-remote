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
| `packages/relay` | 零知识 WSS 盲中继（有界密文环形补帧）、静态 PWA 托管与受控企业微信出口代理 |
| `packages/bridge` | PC 端纯出站自愈守护进程（零入站端口，仅访问 `127.0.0.1` 本机控制面，管理每设备独立 E2EE 信道） |
| `packages/notifier` | 脱敏推送与回调适配器（飞书卡片 / `open_id` 白名单 RBAC 回调解析 + 企业微信自建应用/微信插件） |
| `packages/pwa` | Mobile-First PWA（免应用商店审核，支持局域网/Tailscale 直连与公网 E2EE WSS 自动切换、审批卡片与语音派活） |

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

# Bridge 设备管理子命令（run / pair / info / list-devices / mint-ticket / revoke）
npm run bridge -- info

# 独立启动 PWA 前端开发服务器
npm run dev -w @synodx/pwa
```

## 自托管部署

`deploy/` 目录提供容器化自托管部署模板：

- `deploy/Dockerfile`：多阶段 `node:24-alpine` 镜像构建（内置 `relay` 与预构建 `pwa`，支持通过 `NODE_IMAGE`、`NPM_REGISTRY`、`VITE_BASE_PATH` 构建参数定制）
- `deploy/docker-compose.relay.yml`：使用 `docker compose -f deploy/docker-compose.relay.yml up -d --build` 启动（128m 内存限额、只读根文件系统、零宿主机端口暴露）；已内置 `stop_grace_period: 10s`、`/health` 健康检查与全量 `RELAY_*` 限流/排空/可信代理环境变量透传
- `deploy/nginx.synodx.conf.snippet`：HTTPS 子路径反向代理片段（`/synodx/` + `/synodx-relay/`）
- `deploy/.env.example`：环境变量配置模板（三端 CLI 环境变量对齐）
- 后台守护进程模板：
  - `deploy/systemd/synodx-bridge.service.example`（Linux systemd）
  - `deploy/launchd/io.synodx.bridge.plist.example`（macOS LaunchAgent）
  - `deploy/windows/install-bridge-task.ps1.example`（Windows 计划任务）

## 许可协议

本项目采用 **`MITNC-1.1`（MIT + No Capture，SPDX: `LicenseRef-MITNC-1.1`，Source-Available）**，完整条款见 [LICENSE](LICENSE)（上游来源：`github.com/the-shop/mitnc`）。
