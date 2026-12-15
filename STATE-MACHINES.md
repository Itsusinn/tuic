# TUIC application state machines

## Application and listener lifecycle

| Flow | Transitions and ownership | Implementation |
| --- | --- | --- |
| Startup and rollback | `Runtime` starts Wind's `App::run_until_with_ready` and waits for listener readiness. Wind owns plugin setup and drains tasks on failure. Failed startup preserves the caller's token. | [Shared runtime](crates/runtime.rs) |
| Listener readiness | The client waits for the SOCKS5 address. The server waits for the TUIC address, then for the REST bind result if management is enabled. A bind failure, closed channel, task exit, or cancellation ends startup. Only successful readiness returns a guard. | [Client](crates/tuic-client/src/lib.rs), [server](crates/tuic-server/src/lib.rs), [REST bind result](crates/tuic-server/src/restful.rs) |
| Supervision | Each CLI waits for a shutdown signal or `guard.wait()`. Wind cancels its internal token before draining tasks and flushing traffic. The CLI waits for the final result and exits with an error if the application or its task fails. | [Client CLI](crates/tuic-client/src/main.rs), [server CLI](crates/tuic-server/src/main.rs) |
| Shutdown | `shutdown_result()` cancels the caller's token and Wind's handle. A cancelled wait or shutdown can resume on the same guard without resetting the ten-second shutdown deadline. Completion or timeout consumes the task once. Timeout and guard drop abort any outstanding task. The consuming `shutdown()` logs errors. | [Runtime and cancellation tests](crates/runtime.rs) |

## Client relay

| Flow | Transitions and ownership | Implementation |
| --- | --- | --- |
| Initial dial | With lazy startup and reconnect enabled, concurrent requests share one dial. After a failed dial, new traffic can retry after the configured backoff. Local TLS configuration errors remain terminal. With reconnect disabled, the first error remains cached. After success, Wind owns reconnects. | [First dial](crates/tuic-client/src/plugin.rs), [loopback recovery](crates/tuic-tests/tests/e2e/lazy_recovery.rs) |
| Local authentication | Validation accepts absent credentials or a complete username/password pair. A partial pair fails before binding. The validated pair selects the SOCKS authentication mode. | [Validation](crates/tuic-client/src/config.rs), [listener setup](crates/tuic-client/src/plugin.rs) |
| Forwarding sockets | `BoundForwarders` acquires all TCP and UDP listeners before relay setup. Eager setup connects immediately. Lazy setup defers the connection to the first traffic through `LazyOutbound`. Registration transfers the sockets to the app. Failure or cancellation releases sockets still owned by the builder. | [Client plugin](crates/tuic-client/src/plugin.rs) |
| Relay establishment | `RelayPath::Direct` dials the resolved peer under the app context. `Proxied` owns a SOCKS UDP chain, uses its socket factory and child token, and enforces a handshake timeout. For either backend, a successful dial produces a `ConnectedRelay`. Only successful supervisor startup publishes the outbound. A proxied outbound takes ownership of the chain for the rest of its lifetime. | [Relay setup](crates/tuic-client/src/plugin.rs), [chain ownership](crates/tuic-client/src/upstream_proxy.rs) |

## Server connections and certificates

| Flow | Transitions and ownership | Implementation |
| --- | --- | --- |
| Per-user admission | Connect creates a pending reservation. Authentication checks capacity and reserves the slot under one lock. Repeated authentication by the same user consumes one slot. A capacity rejection leaves the connection pending. Disconnect removes the entry by connection ID and releases only a reserved slot. Late authentication cannot recreate it. | [Admission hooks and concurrency tests](crates/tuic-server/src/connection_limit.rs) |
| Online tracking and management | Connect records the remote address, authentication assigns a user, and disconnect removes the entry. Total connections include pending entries. Per-UUID detail includes only authenticated connections. When management is enabled, its handlers share the inbound's kick registry, statistics collector, and tracker. With only a quota enabled, admission runs independently of the REST listener. | [Server wiring](crates/tuic-server/src/plugin.rs), [tracker and handlers](crates/tuic-server/src/restful.rs) |
| Certificate selection | Both backends use `CertificateSource` to select configured files, self-signed credentials, or ACME. Self-signing takes precedence when both historical switches are on. Quinn uses a dynamic resolver for ACME. Quiche provisions files before staging them. | [Selection](crates/tuic-server/src/config.rs), [Quinn setup](crates/tuic-server/src/plugin.rs) |
| Quiche certificate staging | `StagedQuicheTls` owns the private directory and validated certificate store, including any configured ECH key. Preparation errors and abandoned staging release the directory. Activation transfers cleanup to the app context. Only successfully provisioned ACME credentials carry a renewal task into activation. | [Staging, activation and cleanup tests](crates/tuic-server/src/quiche_tls.rs) |
| Quiche renewal | After initial provisioning, the renewal loop waits twelve hours before its first check. Each attempt returns to waiting, including failures. A failed update retains the current certificate. Cancellation interrupts both waiting and a pending renewal. | [Renewal loop](crates/tuic-server/src/cert_renewal.rs), [hot-reload integration test](crates/tuic-tests/tests/integration/quiche_cert_reload.rs) |
| Checked forwarding and UDP drain | TCP checks the resolved destination before handing it to the outbound. UDP checks each packet. If input closes first, the relay drains accepted packets. If the relay exits first, forwarding stops. Dropping the session drops both futures. | [Destination guard](crates/tuic-server/src/destination_guard.rs) |

Configuration decoding, legacy migration, rule compilation, and TLS configuration construction are one-shot operations that propagate errors through `Result`. Their order is visible in the [client configuration](crates/tuic-client/src/config.rs), [server configuration](crates/tuic-server/src/config.rs), and [router construction](crates/tuic-server/src/wind_adapter.rs).

The pinned Wind dependency owns QUIC handshakes and 0-RTT, TUIC authentication and heartbeat, reconnects, UDP associations and fragmentation, SOCKS sessions, HTTP/3 masquerade, and traffic sampling. The [test index](crates/tuic-tests/TESTING.md) maps those integration boundaries to client/server loopback tests.
