# tuic-server

TUIC 协议服务端实现。

安装、启动、完整配置与 TLS/ACME 说明见使用文档：

- 服务端：<https://rust-proxy.github.io/tuic/server/>
- 快速开始：<https://rust-proxy.github.io/tuic/getting-started/>
- Docker 部署：<https://rust-proxy.github.io/tuic/docker/>
- 配置工作室：<https://rust-proxy.github.io/config-studio/?schema=tuic-server>

回环和私有地址限制移至 `[security]`，默认仍开启。Quinn 提前认证默认关闭，启用前请了解[早数据的重放风险](../../docs/experimental.md)。

协议规范见 <https://rust-proxy.github.io/wind/zh/protocols/tuic/>。

## 许可证

GNU General Public License v3.0 or later，详见 [LICENSE](https://github.com/Itsusinn/tuic/blob/main/LICENSE)。
