# synodx-remote

面向 **SynodX** 的独立零知识端到端加密（E2EE）远程控制套件，统一采用 TypeScript + Node 24 Monorepo 构建，使前后端与浏览器 PWA 100% 共享同一套协议与 WebCrypto 加密原语。

## 架构组件

| 包 | 职责 |
|---|---|
| `packages/protocol` | `synodx-relay-wire/1`、`synodx-e2ee/1`（X25519 + HKDF-SHA256 + AES-256-GCM）、`synodx-rpc/1`、无状态 `relay_ticket` 与白名单 `NotifySummary` 脱敏器 |
| `packages/relay` | 零知识 WSS 盲中继（按 `(host_id, channel_id, recipient)` 有界密文环形缓冲）、内嵌静态 PWA 托管与受限企业微信固定出口代理 |
| `packages/bridge` | PC 端纯出站自愈守护进程（零入站端口，仅访问 `127.0.0.1` 本机 SynodX，管理多设备独立 E2EE 信道与 SSE 转发） |
| `packages/notifier` | 脱敏推送与交互适配器（飞书群 Webhook / 交互卡片解析 + 企业微信自建应用/微信插件），强制仅发送白名单 `NotifySummary` |
| `packages/pwa` | Mobile-First PWA（免应用商店审核，支持局域网/Tailscale 直连与公网 E2EE WSS 自动切换、审批卡片与本地优先语音派活） |

## 快速验证

```bash
npm install
npm run build
npm run typecheck
npm test
```

## 自托管部署

`deploy/` 目录提供容器化自托管部署模板：

- `deploy/Dockerfile`：多阶段 `node:24-alpine` 镜像构建（内置 `relay` 与预构建 `pwa`，支持通过 `NODE_IMAGE`、`NPM_REGISTRY`、`VITE_BASE_PATH` 构建参数定制）
- `deploy/docker-compose.relay.yml`：使用 `docker compose -f deploy/docker-compose.relay.yml up -d --build` 启动（128m 内存限额、只读根文件系统、零宿主机端口暴露）
- `deploy/nginx.synodx.conf.snippet`：HTTPS 子路径反向代理片段（`/synodx/` + `/synodx-relay/`）
- `deploy/.env.example`：环境变量配置模板

## 许可协议

本项目采用 **`MITNC-1.1`（MIT + No Capture，SPDX: `LicenseRef-MITNC-1.1`，Source-Available）**，完整条款见 [LICENSE](LICENSE)（上游来源：`github.com/the-shop/mitnc`）。
