//! Graceful-shutdown test for the tuic-client tunnel inbounds.
//!
//! Each tunnel inbound (TCP/UDP) runs until its `cancel` token fires, then
//! the accept/recv loop exits and spawned tasks drain.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio_util::sync::CancellationToken;
use tuic_client::{
	plugin::ClientRouter,
	tunnel::{TunnelTcpInbound, TunnelUdpInbound},
};
use wind_core::{
	AbstractInbound, AppHandle, Dispatcher, InboundStart, Outbound, RoutedFlow,
	udp::{DatagramReceiver, UdpStream},
};

/// No-op outbound handler for testing inbound lifecycle.
struct NoopOutbound;

impl Outbound for NoopOutbound {
	async fn handle_tcp<S: wind_core::tcp::AbstractTcpStream + 'static>(
		&self,
		_ctx: RoutedFlow,
		_stream: S,
	) -> eyre::Result<()> {
		Ok(())
	}

	async fn handle_udp<D: DatagramReceiver>(&self, _ctx: RoutedFlow, _udp_stream: UdpStream<D>) -> eyre::Result<()> {
		Ok(())
	}
}

fn dispatcher() -> eyre::Result<Dispatcher<ClientRouter, NoopOutbound>> {
	let mut d = Dispatcher::new(ClientRouter, AppHandle::new().context());
	d.add_handler("default", Arc::new(NoopOutbound))?;
	Ok(d)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_tunnel_drains_on_cancel() -> eyre::Result<()> {
	let cancel = CancellationToken::new();
	let inbound = TunnelTcpInbound::bind(
		SocketAddr::from(([127, 0, 0, 1], 0)),
		("127.0.0.1".to_string(), 9),
		cancel.clone(),
	)?;

	let d = dispatcher()?;
	let join = tokio::spawn(async move { inbound.listen(InboundStart::standalone(d)).await });

	tokio::time::sleep(Duration::from_millis(100)).await;
	cancel.cancel();

	tokio::time::timeout(Duration::from_secs(5), join).await???;
	Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_tunnel_drains_on_cancel() -> eyre::Result<()> {
	let cancel = CancellationToken::new();
	let inbound = TunnelUdpInbound::new(
		SocketAddr::from(([127, 0, 0, 1], 0)),
		("127.0.0.1".to_string(), 9),
		Duration::from_secs(60),
		cancel.clone(),
	)?;

	let d = dispatcher()?;
	let join = tokio::spawn(async move { inbound.listen(InboundStart::standalone(d)).await });

	tokio::time::sleep(Duration::from_millis(100)).await;
	cancel.cancel();

	tokio::time::timeout(Duration::from_secs(5), join).await???;
	Ok(())
}
