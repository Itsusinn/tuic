//! Check actual TUIC datagrams with an otherwise idle relay.
use std::{sync::Arc, time::Duration};

use tokio::time::{sleep, timeout};
use tuic_client::utils::UdpRelayMode;
use tuic_tests::{Backend, install_crypto_provider, tuic_client_config};
use uuid::Uuid;

fn listener() -> eyre::Result<quinn::Endpoint> {
	listener_with_idle(Duration::from_millis(1500))
}

fn listener_with_idle(idle: Duration) -> eyre::Result<quinn::Endpoint> {
	install_crypto_provider();
	let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
	let mut tls = rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(
		vec![cert.cert.der().clone()],
		rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
	)?;
	tls.alpn_protocols = vec![b"h3".to_vec()];
	tls.max_early_data_size = u32::MAX;
	let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
	let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
	let mut transport = quinn::TransportConfig::default();
	transport.max_idle_timeout(Some(idle.try_into()?));
	config.transport_config(Arc::new(transport));
	let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
	Ok(server)
}

async fn observe(backend: Backend, disabled: bool) -> eyre::Result<()> {
	let server = listener()?;
	let mut cfg = tuic_client_config(server.local_addr()?.port(), 0, Uuid::new_v4(), "local", false, backend);
	cfg.relay.lazy = false;
	cfg.relay.reconnect = false;
	cfg.relay.heartbeat = Duration::from_millis(40);
	cfg.relay.disable_heartbeat = disabled;
	let (client, conn) = tokio::try_join!(tuic_client::run(cfg), async {
		let peer = server.accept().await.ok_or_else(|| eyre::eyre!("listener closed"))?.await?;
		let auth = peer.accept_uni().await?.read_to_end(50).await?;
		eyre::ensure!(auth.len() == 50 && auth.starts_with(&[5, 0]), "expected Authenticate");
		Ok::<_, eyre::Report>(peer)
	})?;
	if disabled {
		// Allow handshake and path probes to settle, then observe ten periods.
		sleep(Duration::from_millis(300)).await;
		let before = conn.stats().frame_rx.ping;
		assert!(timeout(Duration::from_millis(400), conn.read_datagram()).await.is_err());
		assert_eq!(conn.stats().frame_rx.ping, before);
		assert!(conn.close_reason().is_none());
	} else {
		for _ in 0..2 {
			let data = timeout(Duration::from_secs(2), conn.read_datagram()).await??;
			assert_eq!(data.as_ref(), &[5, 4]);
		}
	}
	client.shutdown().await;
	server.close(0u32.into(), b"done");
	Ok(())
}

#[tokio::test]
async fn idle_heartbeat() -> eyre::Result<()> {
	for backend in [
		Backend::Quinn,
		#[cfg(not(target_arch = "loongarch64"))]
		Backend::Quiche,
	] {
		for disabled in [false, true] {
			timeout(Duration::from_secs(10), observe(backend, disabled)).await??;
		}
	}
	Ok(())
}


// Verify the exporter used by the TUIC application on a reconnect. Reading
// the stream after Finished must not change which token the client selected.
async fn verify_auth(early: bool) -> eyre::Result<()> {
	let server = listener()?;
	let id = Uuid::new_v4();
	let mut cfg = tuic_client_config(server.local_addr()?.port(), 0, id, "local", true, Backend::Quinn);
	cfg.relay.lazy = false;
	cfg.relay.early_auth = early;
	cfg.relay.heartbeat = Duration::from_millis(100);
	let accept = || async {
		let peer = server.accept().await.ok_or_else(|| eyre::eyre!("listener closed"))?.await?;
		let frame = peer.accept_uni().await?.read_to_end(50).await?;
		eyre::ensure!(frame.len() == 50 && frame.starts_with(&[5, 0]), "expected Authenticate");
		Ok::<_, eyre::Report>((peer, frame))
	};
	let (client, (first, _)) = tokio::try_join!(tuic_client::run(cfg), accept())?;
	// Allow delivery of the post-handshake session tickets.
	first.read_datagram().await?;
	first.close(0u32.into(), b"resume");
	let (peer, frame) = accept().await?;
	let mut resumed = [0; 32];
	peer.export_early_keying_material(&mut resumed, id.as_bytes(), b"local")
		.map_err(|_| eyre::eyre!("expected accepted resumption"))?;
	let mut ordinary = [0; 32];
	peer.export_keying_material(&mut ordinary, id.as_bytes(), b"local")
		.map_err(|_| eyre::eyre!("missing ordinary exporter"))?;
	eyre::ensure!(
		frame[18..] == if early { resumed } else { ordinary },
		"wrong authentication exporter"
	);
	client.shutdown().await;
	server.close(0u32.into(), b"done");
	Ok(())
}

#[tokio::test]
async fn early_auth_uses_selected_exporter() -> eyre::Result<()> {
	for early in [false, true] {
		timeout(Duration::from_secs(10), verify_auth(early)).await??;
	}
	Ok(())
}

// A timed-out connection cannot migrate. The supervisor must sleep
// until callers arrive and share a single replacement handshake.
async fn idle_reconnect(reconnect: bool) -> eyre::Result<()> {
	use fast_socks5::client::{Config, Socks5Stream};
	use tokio::io::AsyncWriteExt;

	let server = listener()?;
	let id = Uuid::new_v4();
	let mut cfg = tuic_client_config(server.local_addr()?.port(), 0, id, "local", true, Backend::Quinn);
	cfg.relay.lazy = false;
	cfg.relay.early_auth = true;
	cfg.relay.disable_heartbeat = true;
	cfg.relay.reconnect = reconnect;
	cfg.relay.heartbeat = Duration::from_millis(40);
	let accept = || async {
		let peer = server.accept().await.ok_or_else(|| eyre::eyre!("listener closed"))?.await?;
		let frame = peer.accept_uni().await?.read_to_end(50).await?;
		eyre::ensure!(frame.len() == 50 && frame.starts_with(&[5, 0]), "expected Authenticate");
		Ok::<_, eyre::Report>((peer, frame))
	};
	let (client, (first, _)) = tokio::try_join!(tuic_client::run(cfg), accept())?;
	assert!(matches!(first.closed().await, quinn::ConnectionError::TimedOut));
	assert!(timeout(Duration::from_millis(800), server.accept()).await.is_err());
	let request = || async {
		let mut stream = Socks5Stream::connect(
			client.socks5_addr,
			"127.0.0.1".to_string(),
			server.local_addr()?.port(),
			Config::default(),
		)
		.await?;
		stream.write_all(b"request").await?;
		Ok::<_, eyre::Report>(stream)
	};
	let (one, two) = tokio::join!(request(), request());
	if reconnect {
		let _streams = (one?, two?);
		let (peer, frame) = accept().await?;
		let mut expected = [0; 32];
		peer.export_early_keying_material(&mut expected, id.as_bytes(), b"local")
			.map_err(|_| eyre::eyre!("missing resumed exporter"))?;
		eyre::ensure!(frame[18..] == expected, "expected early authentication");
		let _first_stream = peer.accept_bi().await?;
		let _second_stream = peer.accept_bi().await?;
		assert!(timeout(Duration::from_millis(300), server.accept()).await.is_err());
	} else {
		assert!(timeout(Duration::from_millis(800), server.accept()).await.is_err());
	}
	client.shutdown().await;
	server.close(0u32.into(), b"done");
	Ok(())
}

#[tokio::test]
async fn idle_timeout_only_redials_for_demand() -> eyre::Result<()> {
	for reconnect in [true, false] {
		timeout(Duration::from_secs(12), idle_reconnect(reconnect)).await??;
	}
	Ok(())
}

// Hold all server packets on a real SOCKS-triggered redial. Neither a
// scheduler delay nor a fast loopback handshake can fake early delivery.
async fn check_early_connect(early_auth: bool, udp: Option<UdpRelayMode>) -> eyre::Result<()> {
	use fast_socks5::client::{Config, Socks5Datagram, Socks5Stream};
	use tokio::{io::AsyncWriteExt, net::UdpSocket, sync::watch};

	let server = listener()?;
	let front = UdpSocket::bind("127.0.0.1:0").await?;
	let back = UdpSocket::bind("127.0.0.1:0").await?;
	back.connect(server.local_addr()?).await?;
	let (release, mut forwards) = watch::channel(true);
	let proxy = async {
		let mut outgoing = vec![0; 65536];
		let mut incoming = vec![0; 65536];
		let (size, client_addr) = front.recv_from(&mut outgoing).await?;
		front.connect(client_addr).await?;
		back.send(&outgoing[..size]).await?;
		let upload = async {
			loop {
				let n = front.recv(&mut outgoing).await?;
				back.send(&outgoing[..n]).await?;
			}
		};
		let download = async {
			loop {
				let n = back.recv(&mut incoming).await?;
				forwards.wait_for(|&open| open).await?;
				front.send(&incoming[..n]).await?;
			}
		};
		tokio::select! { r = upload => r, r = download => r }
	};
	let exercise = async {
		let mut cfg = tuic_client_config(front.local_addr()?.port(), 0, Uuid::new_v4(), "local", true, Backend::Quinn);
		cfg.relay.lazy = false;
		cfg.relay.disable_heartbeat = true;
		cfg.relay.early_auth = early_auth;
		if let Some(mode) = udp {
			cfg.relay.udp_relay_mode = mode;
		}
		let (client, first) = tokio::try_join!(tuic_client::run(cfg), async {
			let peer = server.accept().await.ok_or_else(|| eyre::eyre!("listener closed"))?.await?;
			peer.accept_uni().await?.read_to_end(50).await?;
			Ok::<_, eyre::Report>(peer)
		})?;
		eyre::ensure!(
			matches!(first.closed().await, quinn::ConnectionError::TimedOut),
			"expected idle expiry"
		);
		// The final ACK crosses the proxy after the server starts its idle
		// timer. As in idle_reconnect, allow the client timer to expire too
		// and verify it does not redial until the SOCKS request arrives.
		assert!(timeout(Duration::from_millis(800), server.accept()).await.is_err());
		release.send(false)?;
		let request = async {
			if udp.is_some() {
				let control = tokio::net::TcpStream::connect(client.socks5_addr).await?;
				let bind = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
				let assoc = Socks5Datagram::bind(control, bind).await?;
				assoc.send_to(b"early-udp", server.local_addr()?).await?;
				return Ok::<_, eyre::Report>((None, Some(assoc)));
			}
			let mut stream = Socks5Stream::connect(
				client.socks5_addr,
				"127.0.0.1".to_string(),
				server.local_addr()?.port(),
				Config::default(),
			)
			.await?;
			stream.write_all(b"x").await?;
			Ok::<_, eyre::Report>((Some(stream), None))
		};
		let receive = async {
			let peer = server
				.accept()
				.await
				.ok_or_else(|| eyre::eyre!("listener closed"))?
				.accept()?
				.into_0rtt()
				.map_err(|_| eyre::eyre!("missing early handle"))?;
			if let Some(mode) = udp {
				let mut auth = peer.accept_uni().await?;
				assert!(auth.is_0rtt());
				assert_eq!(&auth.read_to_end(50).await?[..2], &[5, 0]);
				let packet = match mode {
					UdpRelayMode::Native => peer.read_datagram().await?.to_vec(),
					UdpRelayMode::Quic => {
						let mut recv = peer.accept_uni().await?;
						assert!(recv.is_0rtt());
						recv.read_to_end(256).await?
					}
				};
				assert!(packet.starts_with(&[5, 2]) && packet.ends_with(b"early-udp"));
				release.send(true)?;
				peer.authenticated().await?;
				return Ok::<_, eyre::Report>(());
			}
			let (_send, mut recv) = peer.accept_bi().await?;
			assert!(recv.is_0rtt());
			let mut header = [0; 9];
			recv.read_exact(&mut header).await?;
			assert_eq!(&header[..2], &[5, 1]);
			assert_eq!(&header[7..], &server.local_addr()?.port().to_be_bytes());
			if early_auth {
				let mut auth = peer.accept_uni().await?;
				assert!(auth.is_0rtt());
				assert_eq!(auth.read_to_end(50).await?.len(), 50);
			} else {
				assert!(timeout(Duration::from_millis(25), peer.accept_uni()).await.is_err());
			}
			let mut payload = [0; 1];
			if early_auth {
				recv.read_exact(&mut payload).await?;
				release.send(true)?;
			} else {
				assert!(timeout(Duration::from_millis(25), recv.read(&mut payload)).await.is_err());
				release.send(true)?;
				assert_eq!(peer.accept_uni().await?.read_to_end(50).await?.len(), 50);
				recv.read_exact(&mut payload).await?;
			}
			assert_eq!(&payload, b"x");
			Ok::<_, eyre::Report>(())
		};
		let result = tokio::try_join!(request, receive);
		client.shutdown().await;
		server.close(0u32.into(), b"done");
		result?;
		Ok::<_, eyre::Report>(())
	};
	tokio::select! { r = proxy => r, r = exercise => r }
}

#[tokio::test]
async fn early_connect_with_and_without_early_auth() -> eyre::Result<()> {
	for auth in [false, true] {
		timeout(Duration::from_secs(10), check_early_connect(auth, None)).await??;
	}
	Ok(())
}

#[tokio::test]
async fn early_udp_before_server_flight() -> eyre::Result<()> {
	for mode in [UdpRelayMode::Native, UdpRelayMode::Quic] {
		timeout(Duration::from_secs(10), check_early_connect(true, Some(mode))).await??;
	}
	Ok(())
}

// Verify the actual client configuration path as well as the Quinn packetizer.
#[tokio::test]
async fn padding_after_idle_via_socks() -> eyre::Result<()> {
	use fast_socks5::client::{Config, Socks5Stream};

	timeout(Duration::from_secs(10), async {
		let server = listener_with_idle(Duration::ZERO)?;
		let port = server.local_addr()?.port();
		let mut cfg = tuic_client_config(port, 0, Uuid::new_v4(), "local", false, Backend::Quinn);
		cfg.relay.lazy = false;
		cfg.relay.max_idle_time = Duration::ZERO;
		cfg.relay.disable_heartbeat = true;
		cfg.relay.idle_padding_threshold = Duration::from_millis(300);
		// Exercise the file default, keeping the explicit zero idle timeout.
		let mut file = serde_json::to_value(cfg)?;
		file["experimental"]
			.as_object_mut()
			.ok_or_else(|| eyre::eyre!("missing experimental section"))?
			.remove("idle_padding");
		let cfg = serde_json::from_value(file)?;
		let (client, peer) = tokio::try_join!(tuic_client::run(cfg), async {
			let conn = server.accept().await.ok_or_else(|| eyre::eyre!("listener closed"))?.await?;
			conn.accept_uni().await?.read_to_end(50).await?;
			Ok::<_, eyre::Report>(conn)
		})?;
		sleep(Duration::from_millis(800)).await;
		for padded in [true, false] {
			let before = peer.stats().udp_rx.bytes;
			let _tcp = Socks5Stream::connect(client.socks5_addr, "127.0.0.1".to_string(), port, Config::default()).await?;
			let (_send, mut recv) = peer.accept_bi().await?;
			let mut header = [0; 9];
			recv.read_exact(&mut header).await?;
			assert_eq!(&header[..2], &[5, 1]);
			assert_eq!(peer.stats().udp_rx.bytes - before >= 1200, padded);
		}
		client.shutdown().await;
		server.close(0u32.into(), b"done");
		Ok::<_, eyre::Report>(())
	})
	.await?
}
