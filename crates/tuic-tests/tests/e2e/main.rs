//! Complete application paths through public network entry points.

#[path = "../support/forward.rs"]
mod forward;
#[path = "../support/upstream_proxy.rs"]
pub mod proxy_fixture;
#[path = "../support/relay.rs"]
mod relay;

mod concurrency;
#[cfg(not(target_arch = "loongarch64"))]
mod ech;
mod forwarding;
mod ipv6;
mod lazy_recovery;
mod masquerade;
mod payload_sizes;
#[cfg(not(target_arch = "loongarch64"))]
mod reconnect_quiche;
mod reconnect_quinn;
mod relay_semantics;
mod restful_traffic_stats;
mod tls_sniffer;
#[cfg(not(target_arch = "loongarch64"))]
mod udp_fragmentation_quiche;
mod udp_fragmentation_quinn;
mod upstream_proxy;
mod zero_rtt_config;
