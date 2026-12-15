//! A first dial can time out before the connection supervisor exists.

use std::time::Duration;

use eyre::{Result, ensure};
use tokio::{net::UdpSocket, time::timeout};
use tuic_tests::{Backend, install_crypto_provider, quinn_server_config, tuic_client_config};
use uuid::Uuid;

use super::relay;

async fn first_dial(backend: Backend, reconnect: bool) -> Result<()> {
	install_crypto_provider();
	let directory = tempfile::tempdir()?;
	let user = Uuid::new_v4();
	let password = Uuid::new_v4().to_string();
	let silent = UdpSocket::bind("127.0.0.1:0").await?;
	let address = silent.local_addr()?;
	let mut config = tuic_client_config(address.port(), 0, user, &password, false, backend);
	assert!(config.relay.lazy && config.relay.reconnect);
	config.relay.reconnect = reconnect;
	config.relay.timeout = Duration::from_secs(1);
	config.relay.reconnect_initial_backoff = Duration::from_millis(50);
	let client = tuic_client::run(config).await?;
	let socks = client.socks5_addr.to_string();

	let result = async {
		// Observe the first QUIC packet and wait for the request to fail before
		// making the same endpoint available. No pre-existing session can recover.
		let mut packet = [0; 2048];
		let (sent, first) = tokio::join!(silent.recv_from(&mut packet), relay::exchange(&socks));
		sent?;
		ensure!(first.is_err(), "silent relay unexpectedly forwarded traffic");
		drop(silent);
		let server = tuic_server::run(quinn_server_config(address, directory.path().into(), user, &password, false)).await?;
		let second = relay::exchange(&socks).await;
		server.shutdown().await;
		if reconnect {
			second
		} else {
			ensure!(second.is_err(), "reconnect=false retried a failed first dial");
			Ok(())
		}
	}
	.await;
	client.shutdown().await;
	result
}

#[tokio::test]
async fn quinn_first_dial_timeout() -> Result<()> {
	timeout(Duration::from_secs(20), first_dial(Backend::Quinn, true)).await?
}

#[tokio::test]
async fn disabled_reconnect_keeps_first_dial_failure() -> Result<()> {
	timeout(Duration::from_secs(20), first_dial(Backend::Quinn, false)).await?
}

#[cfg(not(target_arch = "loongarch64"))]
#[tokio::test]
async fn quiche_first_dial_timeout() -> Result<()> {
	timeout(Duration::from_secs(20), first_dial(Backend::Quiche, true)).await?
}
