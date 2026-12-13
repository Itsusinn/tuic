# 安全与实验选项

TUIC v2.3.0 的正式构建已包含以下选项。示例只列出需要合并的字段。顶层字段写在第一个表头之前，已有的表请直接补充字段。示例开启了 0-RTT，默认配置仍关闭 0-RTT 和提前认证。

## 安全设置

```toml
[security]
prefer-post-quantum = true
# 以下两项仅服务端使用
drop_loopback = true
drop_private = true
```

三项默认均为 true。两端接受 `prefer_post_quantum` 别名。优先协商混合后量子密钥交换仍允许经典算法，实际结果取决于双方支持的组和后端的协商顺序。两个 drop 选项继续保护服务端的出站目标。

## 选择连接行为

| 使用场景 | 两端设置 | 恢复会话时的行为 |
| --- | --- | --- |
| 默认 | 保持 `zero_rtt_handshake = false` | 握手后认证并转发 |
| 提前提交连接请求 | 两端 Quinn 启用 `zero_rtt_handshake`，保留 `early_auth = false` | 客户端可提前发送 CONNECT，等待握手完成再认证并发送首段数据 |
| 提前转发 | 两端 Quinn 同时开启 `zero_rtt_handshake` 和 `experimental.early_auth` | 可提前认证、连接目标并转发首段 TCP 数据或 UDP 数据报 |

**早数据可能被重放。** 只有能接受目标连接和写入重复执行时才启用提前转发。首次连接没有可恢复的会话，无法获得 0-RTT 的延迟收益。服务端开启提前认证后仍接受常规认证，旧客户端可以继续使用。先升级服务端，再开启客户端的提前认证。

## 客户端

```toml
zero_rtt_handshake = true

[experimental]
early_auth = false
handshake_buffer = true
fast_handshake_recovery = true
disable_heartbeat = true
max_idle_time = "5m"
idle_padding = true
idle_padding_threshold = "30s"
```

- `disable_heartbeat` 默认关闭。启用后停发周期性 TUIC 心跳，静默期间不会靠定时 PING 维持连接。连接仍有效时可迁移到新路径。连接空闲超时后，下一笔业务按需尝试重连和会话恢复。设置 `reconnect = false` 则不会自动重连。原有流不会复活。`lazy` 仍决定是否等首次业务到达后才建立连接。
- 从 v2.3.1 起，若 `disable_heartbeat = true`，客户端空闲超时默认变为 5 分钟，Quinn 还会默认启用 `idle_padding`。保留心跳时，默认超时仍为 30 秒，填充默认关闭。显式配置的值始终优先，包括 `"0s"` 和 `false`。使用 v2.3.0 时请按示例显式设置。
- Quinn 客户端在 `[experimental]` 中设置 `max_idle_time`，服务端在 `[backend.quinn]` 中设置。Quiche 两端均在 `[backend.quiche]` 中设置。实际生效的是双方非零上限的较小值，两端都设为 `"0s"` 才会取消协商的空闲上限。NAT 映射仍可能过期。
- `idle_padding` 仅适用于 Quinn。超过 `idle_padding_threshold` 后，客户端将首个符合条件的小数据报填充到 1,200 字节，无业务时不主动发包。阈值默认 30 秒，启用时必须为正。

## 服务端

```toml
zero_rtt_handshake = true

[backend.quinn]
max_idle_time = "5m"

[experimental]
early_auth = false
handshake_buffer = true
fast_handshake_recovery = true
handshake_copy = false
handshake_copy_delay = "10ms"
```

两端的 `handshake_buffer` 和 `fast_handshake_recovery` 分别控制密钥就绪前的有限乱序缓冲以及提前恢复与跨包号空间探测。省略时沿用 Quinn 的默认值，两项均开启。显式启用要求 Quinn 且 `zero_rtt_handshake = true`。关闭后仍保留正常的丢包恢复。

服务端 `handshake_copy = true` 还要求 `early_auth = true`。补发仅涉及握手数据，默认延迟 10 ms，设为 `"0ms"` 会立即安排补发。仅设置延迟不会启动定时器。省略开关时沿用环境变量 `WIND_TUIC_HANDSHAKE_COPY_MS`，两者均省略时不主动补发。显式设为 false 会覆盖环境变量。

## 兼容旧配置

- `[experimental]` 也可写作 `[experiment]`，同一份配置只能使用其中一个。可以将 `zero_rtt_handshake` 放进该表，序列化时仍写在顶层。
- 旧的 `[tls]` 后量子偏好、服务端 `[experimental]` 中的两个 drop、顶层 `early_auth` 和客户端原有的顶层静默选项仍可读取。客户端也保留旧的 `[relay]` 迁移逻辑。
- 新旧位置同时存在时，逐字段使用新位置的显式值。
