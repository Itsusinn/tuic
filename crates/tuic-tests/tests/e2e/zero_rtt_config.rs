//! Fresh connections with 0-RTT enabled. Actual early-data acceptance is
//! covered separately by the backend-specific zero_rtt_resumption modules.

#[path = "../support/relay.rs"]
mod relay;

use tuic_tests::Backend;

#[tokio::test]
async fn quinn_zero_rtt_config_tcp_and_udp_relay() -> eyre::Result<()> {
	relay::exercise(Backend::Quinn, Backend::Quinn, true).await
}

#[cfg(not(target_arch = "loongarch64"))]
#[tokio::test]
async fn quiche_zero_rtt_config_tcp_and_udp_relay() -> eyre::Result<()> {
	relay::exercise(Backend::Quiche, Backend::Quinn, true).await
}

#[tokio::test]
async fn no_heartbeat_tcp_and_udp_relay() -> eyre::Result<()> {
	use std::time::Duration;

	use tuic_tests::{TempDataDir, install_crypto_provider, quinn_server_config, tuic_client_config};
	use uuid::Uuid;
	install_crypto_provider();
	// Allow for the QUIC minimum idle period of three PTOs and for
	// scheduling between the TCP and UDP exchanges under emulation.
	let idle = Duration::from_secs(2);
	tokio::time::timeout(Duration::from_secs(60), async {
		let dir = TempDataDir::new("no-heartbeat");
		let id = Uuid::new_v4();
		let mut server_cfg = quinn_server_config("127.0.0.1:0".parse()?, dir.path().to_path_buf(), id, "local", true);
		server_cfg.experimental.early_auth = true;
		server_cfg.experimental.handshake_copy = Some(true);
		server_cfg.experimental.fast_handshake_recovery = Some(true);
		server_cfg.experimental.handshake_buffer = Some(true);
		server_cfg.backend.quinn.max_idle_time = idle;
		let server = tuic_server::run(server_cfg).await?;
		for backend in [
			Backend::Quinn,
			#[cfg(not(target_arch = "loongarch64"))]
			Backend::Quiche,
		] {
			let mut cfg = tuic_client_config(server.local_addr.port(), 0, id, "local", true, backend);
			cfg.relay.early_auth = backend == Backend::Quinn;
			cfg.relay.disable_heartbeat = true;
			if backend == Backend::Quinn {
				cfg.relay.handshake_buffer = Some(true);
				cfg.relay.fast_handshake_recovery = Some(true);
				cfg.relay.idle_padding = true;
			}
			let client = tuic_client::run(cfg).await?;
			let socks = client.socks5_addr.to_string();
			let result = async {
				relay::exchange(&socks).await?;
				// Reopen from TCP and again from a fresh UDP association.
				tokio::time::sleep(idle * 2).await;
				relay::exchange(&socks).await?;
				tokio::time::sleep(idle * 2).await;
				relay::exchange_udp(&socks).await
			}
			.await;
			client.shutdown().await;
			result?;
		}
		server.shutdown().await;
		Ok::<_, eyre::Report>(())
	})
	.await?
}
