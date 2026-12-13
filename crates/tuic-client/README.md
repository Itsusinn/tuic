# tuic-client

TUIC 协议客户端实现，提供本地 SOCKS5 服务与 TCP/UDP 端口转发。

安装、启动与完整配置说明见使用文档：

- 客户端：<https://rust-proxy.github.io/tuic/client/>
- 快速开始：<https://rust-proxy.github.io/tuic/getting-started/>
- 配置工作室：<https://rust-proxy.github.io/config-studio/?schema=tuic-client>

客户端可关闭周期性保活，空闲超时后按需重连。Quinn 提前认证默认关闭，启用前请了解[早数据的重放风险](../../docs/experimental.md)。

协议规范见 <https://rust-proxy.github.io/wind/zh/protocols/tuic/>。

## 许可证

GNU General Public License v3.0 or later，详见 [LICENSE](https://github.com/Itsusinn/tuic/blob/main/LICENSE)。
