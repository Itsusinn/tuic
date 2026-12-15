//! Assemble a generic UDP tunnel and SOCKS outbound for the TUIC transport.

use std::{
	net::{IpAddr, SocketAddr},
	sync::Arc,
	time::Duration,
};

use wind_base::tunnel::TunnelUdpInbound;
use wind_core::{App, AppContext, AppHandle, types::TargetAddr};
use wind_socks::{
	action::{SocksOutbound, SocksOutboundOpts},
	udp_outbound::SocksUdpOptions,
};
use wind_tuic::quinn::outbound::UdpSocketFactory;

use crate::{
	config::{ProxyConfig, Relay},
	plugin::ClientRouter,
};

const TUNNEL_TAG: &str = "__GENERATED_CHAINPROXY__tuic";
const SOCKS_TAG: &str = "SOCKS_UPSTREAM";

pub(crate) struct ProxyChain {
	pub peer_addr: SocketAddr,
	pub socket_factory: UdpSocketFactory,
	pub ctx: Arc<AppContext>,
	handle: AppHandle,
}

impl ProxyChain {
	pub fn new(parent: &AppContext, relay: &Relay, proxy: &ProxyConfig) -> eyre::Result<Self> {
		let app = App::new().set_router(ClientRouter);
		let handle = app.handle();
		let ctx = handle.context();
		let cancel = ctx.child_token();
		let host = proxy.server.0.trim_start_matches('[').trim_end_matches(']');
		let addr = match host.parse::<IpAddr>() {
			Ok(ip) => SocketAddr::new(ip, proxy.server.1).to_string(),
			Err(_) => format!("{host}:{}", proxy.server.1),
		};
		let outbound = SocksOutbound::new(SocksOutboundOpts {
			addr,
			username: proxy.username.clone(),
			password: proxy.password.clone(),
			allow_udp: Some(true),
			stream_timeout: Duration::ZERO,
			tcp_keepalive: None,
		})
		.with_udp_options(
			SocksUdpOptions {
				timeout: relay.timeout,
				buffer_size: proxy.udp_buffer_size,
				reconnect: relay.reconnect,
				initial_backoff: relay.reconnect_initial_backoff,
				max_backoff: relay.reconnect_max_backoff,
			},
			cancel.clone(),
		)?;
		let host = relay.server.0.trim_start_matches('[').trim_end_matches(']');
		let target = match relay.ip.or_else(|| host.parse().ok()) {
			Some(ip) => SocketAddr::new(ip, relay.server.1).into(),
			None => TargetAddr::Domain(host.to_owned(), relay.server.1),
		};
		let endpoint = std::net::UdpSocket::bind("127.0.0.1:0")?;
		endpoint.set_nonblocking(true)?;
		let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
		let peer_addr = socket.local_addr()?;
		socket.connect(endpoint.local_addr()?)?;
		let inbound =
			TunnelUdpInbound::from_socket(socket, target, Duration::from_secs(60), cancel.clone())?.with_tag(TUNNEL_TAG);
		// The tunnel can also be created lazily, after the main app is ready.
		// Run it in its own scope so SOCKS EOF cancels only this relay.
		let app = app
			.add_outbound(SOCKS_TAG, Arc::new(outbound))
			.add_inbound_with_outbound(SOCKS_TAG, move |_, _| inbound);
		let parent_cancel = parent.child_token();
		parent.spawn(async move {
			let shutdown = async {
				tokio::select! {
					_ = parent_cancel.cancelled() => {},
					_ = cancel.cancelled() => {},
				}
			};
			if let Err(error) = app.run_until(shutdown).await {
				tracing::warn!("upstream proxy tunnel stopped: {error:#}");
			}
		});
		Ok(Self {
			peer_addr,
			socket_factory: Arc::new(move |_| endpoint.try_clone()),
			ctx,
			handle,
		})
	}
}

impl Drop for ProxyChain {
	fn drop(&mut self) {
		self.handle.cancel();
	}
}

#[cfg(test)]
mod tests;
