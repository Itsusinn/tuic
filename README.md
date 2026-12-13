# TUIC

[![Release](https://img.shields.io/github/v/release/Itsusinn/tuic?label=release)](https://github.com/Itsusinn/tuic/releases/latest)
[![Docker](https://img.shields.io/badge/ghcr.io-tuic--server-blue?logo=docker)](https://github.com/Itsusinn/tuic/pkgs/container/tuic-server)
[![Telegram](https://img.shields.io/badge/Telegram-2CA5E0?logo=telegram&logoColor=white)](https://t.me/gh_rustproxy)

TUIC 通过 QUIC 中继 TCP 和 UDP 流量。本仓库源自 `tuic-protocol/tuic`，实现 TUIC v5 协议，提供独立的服务端和客户端。[上游项目](https://github.com/tuic-protocol/tuic) · [中文协议规范](https://rust-proxy.github.io/wind/zh/protocols/tuic/) · [English specification](https://rust-proxy.github.io/wind/en/protocols/tuic/)

- **`tuic-server`** 支持 UUID 和密码认证、TLS 证书与 ACME 自动签发、ACL 和 Clash 规则路由、可配置出站及 REST 管理 API。[服务端文档](https://rust-proxy.github.io/tuic/server/)
- **`tuic-client`** 提供本地 SOCKS5、TCP 和 UDP 端口转发，并支持断线重连。[客户端文档](https://rust-proxy.github.io/tuic/client/)

两端均接受 TOML、JSON/JSON5 和 YAML。可以在浏览器中本地生成配置。[服务端配置工作室](https://rust-proxy.github.io/config-studio/?schema=tuic-server) · [客户端配置工作室](https://rust-proxy.github.io/config-studio/?schema=tuic-client)

## 快速开始

按操作系统和 CPU 架构下载对应的程序。[下载稳定版](https://github.com/Itsusinn/tuic/releases/latest) · [全部版本](https://github.com/Itsusinn/tuic/releases)

站点手册包含源码构建、服务端与客户端配置，以及 SOCKS5 连通性验证步骤。[快速入门](https://rust-proxy.github.io/tuic/getting-started/) · [Docker 部署](https://rust-proxy.github.io/tuic/docker/)

## v2.3.0 配置变更

- 两端都在 `[security]` 设置 `prefer-post-quantum`。服务端的 `drop_loopback` 和 `drop_private` 也移到这里。三项默认开启，旧配置仍可读取。
- 使用 Quinn 时，两端可在顶层启用 `zero_rtt_handshake`，再在 `[experimental]` 启用 `early_auth`。两项默认关闭。**早数据可能被重放**，目标端可能重复收到 TCP 数据或 UDP 数据报。
- 客户端可设置 `experimental.disable_heartbeat = true` 停止周期性保活。空闲超时后，有新业务且允许重连时才重新连接。

[查看两端配置示例、握手优化与旧配置迁移说明](docs/experimental.md)

## 测试与开发

工作区包含 `tuic-server`、`tuic-client` 和 `tuic-tests`。`tuic-tests` 覆盖协议行为及端到端代理链路。[测试分类与运行命令](crates/tuic-tests/TESTING.md)

```console
cargo +nightly fmt --all --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

欢迎提交 Issue 和 Pull Request。请从 `main` 创建分支并向 `main` 提交 PR。`next` 等开发分支的提交历史可能重写。使用 AI 辅助时，请遵循仓库的披露要求。[LLM.md](LLM.md)

## 致谢

感谢原始 TUIC 项目、Wind 框架和所有贡献者。[TUIC](https://github.com/tuic-protocol/tuic) · [Wind](https://github.com/rust-proxy/wind) · [贡献者](https://github.com/Itsusinn/tuic/graphs/contributors)

## 许可证

本仓库代码依据 GNU General Public License v3.0 or later 发布。[许可证全文](LICENSE)
