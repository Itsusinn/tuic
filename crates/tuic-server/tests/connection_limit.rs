//! Exercise TUIC admission and malformed command handling on a live loopback server.

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use quinn::{Connection, Endpoint};
use tokio::{
	io::{AsyncReadExt, AsyncWriteExt},
	time::timeout,
};
use tuic_server::{ServerGuard, config::BackendMode};
use uuid::Uuid;
use wind_core::types::TargetAddr;
use wind_quic::{QuicSendStream as _, quinn::QuinnConnection};
use wind_tuic::proto::{ClientProtoExt as _, open_connect_stream};

const TIMEOUT: Duration = Duration::from_secs(5);

struct Harness {
	server: ServerGuard,
	endpoint: Endpoint,
	user: Uuid,
	password: String,
	_cert_dir: tempfile::TempDir,
}

impl Harness {
	async fn new(maximum: usize, restful: bool) -> eyre::Result<Self> {
		Self::with_backend(BackendMode::Quinn, maximum, restful).await
	}

	async fn with_backend(backend: BackendMode, maximum: usize, restful: bool) -> eyre::Result<Self> {
		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		let cert_dir = tempfile::tempdir()?;
		let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
		let certificate = cert_dir.path().join("cert.pem");
		let private_key = cert_dir.path().join("key.pem");
		std::fs::write(&certificate, cert.cert.pem())?;
		std::fs::write(&private_key, cert.signing_key.serialize_pem())?;
		let user = Uuid::new_v4();
		let password = Uuid::new_v4().to_string();
		let mut cfg = tuic_server::Config {
			server: SocketAddr::from(([127, 0, 0, 1], 0)),
			users: HashMap::from([(user, password.clone())]),
			..Default::default()
		};
		cfg.backend.mode = backend;
		cfg.tls.certificate = certificate;
		cfg.tls.private_key = private_key;
		cfg.tls.alpn = vec!["h3".into()];
		cfg.restful.enabled = restful;
		cfg.restful.addr = SocketAddr::from(([127, 0, 0, 1], 0));
		cfg.restful.maximum_clients_per_user = maximum;
		cfg.security.drop_loopback = false;
		cfg.security.drop_private = false;
		let mut roots = rustls::RootCertStore::empty();
		roots.add(rustls::pki_types::CertificateDer::from(cert.cert))?;
		let mut tls = rustls::ClientConfig::builder()
			.with_root_certificates(roots)
			.with_no_client_auth();
		tls.alpn_protocols = vec![b"h3".to_vec()];
		let endpoint = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
		endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
			quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
		)));
		let server = timeout(TIMEOUT, tuic_server::run(cfg)).await??;
		Ok(Self {
			server,
			endpoint,
			user,
			password,
			_cert_dir: cert_dir,
		})
	}

	async fn authenticate(&self) -> eyre::Result<Connection> {
		let connection = timeout(TIMEOUT, self.endpoint.connect(self.server.local_addr, "localhost")?).await??;
		let client = QuinnConnection::new(connection.clone());
		timeout(TIMEOUT, client.send_auth(&self.user, self.password.as_bytes())).await??;
		Ok(connection)
	}

	async fn wait_online(&self, expected: usize) -> eyre::Result<()> {
		self.wait_online_with_timeout(expected, TIMEOUT).await
	}

	async fn wait_online_with_timeout(&self, expected: usize, limit: Duration) -> eyre::Result<()> {
		let api = self.server.restful_addr.ok_or_else(|| eyre::eyre!("missing RESTful API"))?;
		let client = reqwest::Client::new();
		let expected_peers = vec![self.endpoint.local_addr()?; expected];
		let mut observed = None;
		timeout(limit, async {
			loop {
				let online = client.get(format!("http://{api}/online")).send().await?.error_for_status()?;
				let counts: HashMap<Uuid, usize> = serde_json::from_str(&online.text().await?)?;
				// A kick can clear the active registry before the connection finishes
				// draining and releases its quota and tracker permits.
				let detail = client
					.get(format!("http://{api}/detailed_online"))
					.send()
					.await?
					.error_for_status()?;
				let peers: HashMap<Uuid, Vec<SocketAddr>> = serde_json::from_str(&detail.text().await?)?;
				let count = counts.get(&self.user).copied().unwrap_or_default();
				let addresses = peers.get(&self.user).map(Vec::as_slice).unwrap_or_default();
				observed = Some((count, addresses.len()));
				if count == expected && addresses == expected_peers {
					return Ok::<_, eyre::Report>(());
				}
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await
		.map_err(|_| {
			eyre::eyre!("expected {expected} online peers within {limit:?}, last (online, detailed) counts: {observed:?}")
		})?
	}
}

impl Drop for Harness {
	fn drop(&mut self) {
		self.endpoint.close(0u32.into(), b"test finished");
		self.server.cancel.cancel();
	}
}

/// TCP round trip acknowledges that the server has actually admitted auth.
async fn assert_admitted(connection: &Connection) -> eyre::Result<()> {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
	let port = listener.local_addr()?.port();
	let forward = async {
		let client = QuinnConnection::new(connection.clone());
		let (mut send, mut recv) = open_connect_stream(&client, &TargetAddr::IPv4([127, 0, 0, 1].into(), port)).await?;
		send.write_all(&[42]).await?;
		let mut marker = [0];
		recv.read_exact(&mut marker).await?;
		send.finish()?;
		assert_eq!(marker, [42]);
		Ok::<_, eyre::Report>(())
	};
	let echo = async {
		let (mut stream, _) = listener.accept().await?;
		let marker = stream.read_u8().await?;
		tokio::io::AsyncWriteExt::write_all(&mut stream, &[marker]).await?;
		Ok::<_, eyre::Report>(())
	};
	timeout(TIMEOUT, async { tokio::try_join!(forward, echo) }).await??;
	Ok(())
}

#[tokio::test]
async fn configured_connection_limit_rejects_excess_and_releases_on_disconnect() -> eyre::Result<()> {
	let harness = Harness::new(1, true).await?;
	let first = harness.authenticate().await?;
	assert_admitted(&first).await?;
	harness.wait_online(1).await?;
	let rejected = harness.authenticate().await?;
	let error = timeout(TIMEOUT, rejected.closed()).await?;
	assert!(matches!(error, quinn::ConnectionError::ApplicationClosed(ref close) if close.reason == b"rejected"[..]));
	harness.wait_online(1).await?;
	first.close(0u32.into(), b"release slot");
	harness.wait_online(0).await?;
	let replacement = harness.authenticate().await?;
	assert_admitted(&replacement).await?;
	harness.wait_online(1).await?;
	Ok(())
}

#[tokio::test]
async fn configured_connection_limit_works_without_restful_listener() -> eyre::Result<()> {
	check_limit_without_restful(BackendMode::Quinn).await?;
	#[cfg(not(target_arch = "loongarch64"))]
	check_limit_without_restful(BackendMode::Quiche).await?;
	Ok(())
}

async fn check_limit_without_restful(backend: BackendMode) -> eyre::Result<()> {
	let mut harness = Harness::with_backend(backend, 1, false).await?;
	assert!(harness.server.restful_addr.is_none());
	let first = harness.authenticate().await?;
	assert_admitted(&first).await?;
	let rejected = harness.authenticate().await?;
	let error = timeout(TIMEOUT, rejected.closed()).await?;
	assert!(matches!(error, quinn::ConnectionError::ApplicationClosed(ref close) if close.reason == b"rejected"[..]));
	assert_admitted(&first).await?;
	first.close(0u32.into(), b"done");
	harness.server.shutdown_result().await
}

#[cfg(not(target_arch = "loongarch64"))]
#[tokio::test]
async fn quiche_management_tracks_and_kicks_the_admitted_connection() -> eyre::Result<()> {
	let mut harness = Harness::with_backend(BackendMode::Quiche, 1, true).await?;
	let first = harness.authenticate().await?;
	assert_admitted(&first).await?;
	harness.wait_online(1).await?;
	let api = harness
		.server
		.restful_addr
		.ok_or_else(|| eyre::eyre!("missing RESTful API"))?;
	let client = reqwest::Client::builder().timeout(TIMEOUT).build()?;
	let kick = client
		.post(format!("http://{api}/kick"))
		.header("content-type", "application/json")
		.body(serde_json::to_string(&[harness.user])?)
		.send()
		.await?
		.error_for_status()?;
	let result: serde_json::Value = serde_json::from_str(&kick.text().await?)?;
	assert_eq!(result["kicked"], 1);
	timeout(TIMEOUT, first.closed()).await?;
	// Quiche waits three probe timeouts before publishing final stats and
	// releasing the slot. On slow targets this can outlast the client close
	// by more than the usual five-second request deadline.
	harness.wait_online_with_timeout(0, Duration::from_secs(30)).await?;
	let replacement = harness.authenticate().await?;
	assert_admitted(&replacement).await?;
	replacement.close(0u32.into(), b"done");
	harness.server.shutdown_result().await
}

#[tokio::test]
async fn configured_zero_connection_limit_admits_multiple_connections() -> eyre::Result<()> {
	let harness = Harness::new(0, true).await?;
	let first = harness.authenticate().await?;
	let second = harness.authenticate().await?;
	assert_admitted(&first).await?;
	assert_admitted(&second).await?;
	harness.wait_online(2).await?;
	Ok(())
}

#[tokio::test]
async fn partial_auth_does_not_admit_the_connection() -> eyre::Result<()> {
	let harness = Harness::new(1, false).await?;
	let connection = timeout(TIMEOUT, harness.endpoint.connect(harness.server.local_addr, "localhost")?).await??;
	let mut send = timeout(TIMEOUT, connection.open_uni()).await??;
	send.write_all(&[5, 0, 0, 0]).await?;
	send.finish()?;
	let reason = timeout(2 * TIMEOUT, connection.closed()).await?;
	assert!(matches!(reason, quinn::ConnectionError::ApplicationClosed(ref close) if close.reason == b"auth timeout"[..]));
	assert_admitted(&harness.authenticate().await?).await
}

#[tokio::test]
async fn unknown_version_or_command_closes_non_masquerade_connection() -> eyre::Result<()> {
	let harness = Harness::new(0, false).await?;
	for prefix in [[6, 1], [5, 5]] {
		let connection = harness.authenticate().await?;
		assert_admitted(&connection).await?;
		let (mut send, _recv) = timeout(TIMEOUT, connection.open_bi()).await??;
		send.write_all(&prefix).await?;
		send.finish()?;
		let reason = timeout(TIMEOUT, connection.closed()).await?;
		assert!(matches!(reason, quinn::ConnectionError::ApplicationClosed(ref close)
			if close.error_code == 0u32.into() && close.reason.is_empty()));
	}
	Ok(())
}

#[tokio::test]
async fn invalid_command_streams_do_not_forward_data() -> eyre::Result<()> {
	let harness = Harness::new(1, false).await?;
	let connection = harness.authenticate().await?;
	assert_admitted(&connection).await?;
	for frame in [
		&[5][..], // short header
		&[5, 1, 0, 5],
		&[5, 1, 1, 127, 0, 0, 1, 0],
		&[5, 1, 0xff], // incomplete addresses and missing target
	] {
		let (mut send, mut recv) = timeout(TIMEOUT, connection.open_bi()).await??;
		send.write_all(frame).await?;
		send.finish()?;
		match timeout(TIMEOUT, recv.read_to_end(1)).await? {
			Ok(reply) => assert!(reply.is_empty()),
			Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(_))) => (),
			Err(other) => return Err(other.into()),
		}
	}
	// An incomplete Packet has a real destination but is missing one payload byte.
	let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
	let port = receiver.local_addr()?.port();
	let mut partial = vec![5, 2, 0, 7, 0, 1, 1, 0, 0, 2, 1, 127, 0, 0, 1];
	partial.extend_from_slice(&port.to_be_bytes());
	partial.push(41);
	let mut send = timeout(TIMEOUT, connection.open_uni()).await??;
	send.write_all(&partial).await?;
	send.finish()?;
	let client = QuinnConnection::new(connection);
	timeout(
		TIMEOUT,
		client.send_udp(7, 2, &TargetAddr::IPv4([127, 0, 0, 1].into(), port), vec![42].into(), false),
	)
	.await??;
	let mut buf = [0; 2];
	let n = timeout(TIMEOUT, receiver.recv(&mut buf)).await??;
	assert_eq!(&buf[..n], &[42]);
	assert!(
		tokio::time::timeout(Duration::from_millis(150), receiver.recv(&mut buf))
			.await
			.is_err()
	);
	Ok(())
}
