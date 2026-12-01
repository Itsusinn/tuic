//! SOCKS5 -> TUIC (Quinn or Quiche client) -> Quiche server with mandatory ECH.

use std::time::Duration;

#[path = "../support/ech.rs"]
mod fixture;
use fast_socks5::client::{Config, Socks5Stream};
use fixture::ech_files;
use tokio::{
	io::{AsyncReadExt, AsyncWriteExt},
	net::TcpListener,
	time::timeout,
};
use tokio_util::task::AbortOnDropHandle;
use tuic_tests::{
	Backend, install_crypto_provider, quiche_server_config, restful_request, run_tcp_echo_server, run_udp_echo_server,
	test_tcp_through_socks5, test_udp_through_socks5, tuic_client_config,
};
use uuid::Uuid;

const DEADLINE: Duration = Duration::from_secs(10);

#[tokio::test]
async fn ech_quiche_tcp_and_udp() -> eyre::Result<()> {
	ech_relay(Backend::Quiche, false).await
}

#[tokio::test]
async fn ech_quiche_with_resumption_enabled() -> eyre::Result<()> {
	ech_relay(Backend::Quiche, true).await
}

#[cfg(feature = "aws-lc-rs")]
#[tokio::test]
async fn ech_quiche_server_quinn_client_tcp_and_udp() -> eyre::Result<()> {
	ech_relay(Backend::Quinn, false).await
}

#[cfg(feature = "aws-lc-rs")]
#[tokio::test]
async fn ech_quiche_server_quinn_client_with_resumption_enabled() -> eyre::Result<()> {
	ech_relay(Backend::Quinn, true).await
}

#[tokio::test]
async fn ech_quiche_lazy_config_and_plain_tls() -> eyre::Result<()> {
	ech_lazy_config_and_plain_tls(Backend::Quiche).await
}

#[cfg(feature = "aws-lc-rs")]
#[tokio::test]
async fn ech_quinn_lazy_config_and_plain_tls() -> eyre::Result<()> {
	ech_lazy_config_and_plain_tls(Backend::Quinn).await
}

async fn ech_lazy_config_and_plain_tls(backend: Backend) -> eyre::Result<()> {
	install_crypto_provider();
	let dir = tempfile::tempdir()?;
	let (ech, list) = ech_files(dir.path(), 1)?;
	let (_, stale_list) = ech_files(dir.path(), 2)?;
	let uuid = Uuid::new_v4();
	let password = Uuid::new_v4().to_string();
	let mut server_config = quiche_server_config("127.0.0.1:0".parse()?, dir.path().into(), uuid, &password, false);
	server_config.tls.ech = Some(ech);
	let server = timeout(DEADLINE, tuic_server::run(server_config)).await??;
	let mut config = tuic_client_config(server.local_addr.port(), 0, uuid, &password, false, backend);
	config.relay.disable_sni = false;
	config.relay.sni = Some("private.example".into());
	config.relay.lazy = true;
	config.relay.reconnect = false;

	let plain_client = timeout(DEADLINE, tuic_client::run(config.clone())).await??;
	let mut ech_config = config.clone();
	ech_config.relay.ech_config_list = Some(list);
	let ech_client = timeout(DEADLINE, tuic_client::run(ech_config)).await??;
	let (echo, echo_addr) = run_tcp_echo_server("127.0.0.1:0", "ech-coexistence").await;
	let _echo = AbortOnDropHandle::new(echo);
	let ech_socks = ech_client.socks5_addr.to_string();
	assert!(timeout(DEADLINE, test_tcp_through_socks5(&ech_socks, echo_addr, b"ech", "ech-lazy")).await?);

	// Lazy startup finishes before the handshake. Probe a reachable TCP target
	// to catch any fallback that would forward traffic after ECH rejection.
	config.relay.ech_config_list = Some(stale_list);
	let stale_client = timeout(DEADLINE, tuic_client::run(config)).await??;
	let target = TcpListener::bind("127.0.0.1:0").await?;
	let target_addr = target.local_addr()?;
	let stale_socks = stale_client.socks5_addr;
	let request = async {
		let mut stream = Socks5Stream::connect(
			stale_socks,
			target_addr.ip().to_string(),
			target_addr.port(),
			Config::default(),
		)
		.await?;
		stream.write_all(b"stale").await?;
		stream.read_exact(&mut [0]).await?;
		Ok::<_, eyre::Report>(())
	};
	timeout(DEADLINE, async {
		tokio::select! {
			biased;
			attempt = target.accept() => {
				attempt?;
				eyre::bail!("stale ECH configuration reached the TCP target");
			}
			result = async {
				let result = request.await;
				stale_client.shutdown().await;
				result
			} => {
				eyre::ensure!(result.is_err(), "stale ECH configuration must fail the SOCKS5 request");
				Ok(())
			}
		}
	})
	.await??;

	let (plain_echo, plain_echo_addr) = run_tcp_echo_server("127.0.0.1:0", "plain-tls").await;
	let _plain_echo = AbortOnDropHandle::new(plain_echo);
	let plain_socks = plain_client.socks5_addr.to_string();
	assert!(
		timeout(
			DEADLINE,
			test_tcp_through_socks5(&plain_socks, plain_echo_addr, b"plain", "plain-tls")
		)
		.await?
	);
	timeout(DEADLINE, async {
		plain_client.shutdown().await;
		ech_client.shutdown().await;
		server.shutdown().await;
	})
	.await?;
	Ok(())
}

async fn ech_relay(backend: Backend, zero_rtt: bool) -> eyre::Result<()> {
	install_crypto_provider();
	let dir = tempfile::tempdir()?;
	let (ech, list) = ech_files(dir.path(), 1)?;
	let uuid = Uuid::new_v4();
	let mut scfg = quiche_server_config("127.0.0.1:0".parse()?, dir.path().into(), uuid, "test", zero_rtt);
	scfg.tls.ech = Some(ech);
	// Quinn exercises certificate and inner-name verification, not just ECH
	// interoperability with verification disabled.
	let cert_path = dir.path().join("server.pem");
	if backend == Backend::Quinn {
		let cert = rcgen::generate_simple_self_signed(vec!["private.example".into()])?;
		let key_path = dir.path().join("server.key");
		std::fs::write(&cert_path, cert.cert.pem())?;
		std::fs::write(&key_path, cert.signing_key.serialize_pem())?;
		scfg.tls.self_sign = false;
		scfg.tls.certificate = cert_path.clone();
		scfg.tls.private_key = key_path;
	}
	scfg.restful.enabled = true;
	scfg.restful.addr = "127.0.0.1:0".parse()?;
	scfg.restful.secret = String::new();
	let server = timeout(DEADLINE, tuic_server::run(scfg)).await??;
	let mut ccfg = tuic_client_config(server.local_addr.port(), 0, uuid, "test", zero_rtt, backend);
	ccfg.relay.disable_sni = false;
	if backend == Backend::Quinn {
		ccfg.relay.skip_cert_verify = false;
		ccfg.relay.certificates = vec![cert_path];
	}
	ccfg.relay.sni = Some("private.example".into());
	ccfg.relay.ech_config_list = Some(list);
	ccfg.relay.lazy = false;
	ccfg.relay.reconnect_initial_backoff = Duration::from_millis(50);
	ccfg.relay.reconnect_max_backoff = Duration::from_millis(100);
	let client = timeout(DEADLINE, tuic_client::run(ccfg)).await??;
	let socks = client.socks5_addr.to_string();
	let (tcp, tcp_addr) = run_tcp_echo_server("127.0.0.1:0", "ech-tcp").await;
	let _tcp = AbortOnDropHandle::new(tcp);
	assert!(timeout(DEADLINE, test_tcp_through_socks5(&socks, tcp_addr, b"ech-tcp", "ech")).await?);
	let (udp, udp_addr, _socket) = run_udp_echo_server("127.0.0.1:0", "ech-udp").await;
	let _udp = AbortOnDropHandle::new(udp);
	assert!(
		timeout(
			DEADLINE,
			test_udp_through_socks5(&socks, udp_addr, b"ech-udp", "ech", "127.0.0.1:0".parse()?)
		)
		.await?
	);
	let restful = server.restful_addr.ok_or_else(|| eyre::eyre!("REST listener missing"))?;
	let response = timeout(
		DEADLINE,
		restful_request(restful, "POST", "/kick", Some(&format!("[\"{uuid}\"]"))),
	)
	.await?;
	let response: serde_json::Value = serde_json::from_str(&response)?;
	assert!(response["kicked"].as_u64().unwrap_or(0) > 0);
	timeout(DEADLINE, async {
		loop {
			let (task, addr) = run_tcp_echo_server("127.0.0.1:0", "ech-reconnect").await;
			let _task = AbortOnDropHandle::new(task);
			if test_tcp_through_socks5(&socks, addr, b"ech-reconnect", "ech-reconnect").await {
				break;
			}
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
	})
	.await?;
	client.shutdown().await;
	server.shutdown().await;
	Ok(())
}
