use std::{
	sync::{Arc, OnceLock},
	time::Duration,
};

use eyre::{OptionExt, Result};
use rustls::{NamedGroup, server::ResolvesServerCert, sign::CertifiedKey};
use tuic_tests::{Backend, install_crypto_provider, tuic_client_config};
use uuid::Uuid;

use super::tls_fixture_support::signed_server_cert;

#[derive(Debug)]
struct GroupRecorder {
	leaf: Arc<CertifiedKey>,
	groups: OnceLock<Vec<NamedGroup>>,
}

impl ResolvesServerCert for GroupRecorder {
	fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
		self.groups.get_or_init(|| hello.named_groups().unwrap_or_default().to_vec());
		Some(self.leaf.clone())
	}
}

/// A successful handshake proves negotiation of the server's only enabled group.
async fn check_preference(backend: Backend, server_group: NamedGroup) -> Result<()> {
	install_crypto_provider();
	let recorder = Arc::new(GroupRecorder {
		leaf: Arc::new(signed_server_cert("localhost").leaf),
		groups: OnceLock::new(),
	});
	let mut provider = rustls::crypto::CryptoProvider::get_default()
		.ok_or_eyre("no crypto provider")?
		.as_ref()
		.clone();
	provider.kx_groups.retain(|group| group.name() == server_group);
	let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
		.with_protocol_versions(&[&rustls::version::TLS13])?
		.with_no_client_auth()
		.with_cert_resolver(recorder.clone());
	tls.alpn_protocols = vec![b"h3".to_vec()];
	let server = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls)?));
	let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse()?)?;
	let mut config = tuic_client_config(endpoint.local_addr()?.port(), 0, Uuid::new_v4(), "test", false, backend);
	config.relay.sni = Some("localhost".into());
	config.relay.prefer_post_quantum = true;
	config.relay.lazy = false;
	// The test endpoint speaks TLS, not TUIC. Only the server-side handshake must finish.
	let client = tuic_client::run(config);
	let handshake = async {
		endpoint
			.accept()
			.await
			.ok_or_eyre("endpoint closed")?
			.await
			.map_err(eyre::Report::from)
	};
	tokio::time::timeout(Duration::from_secs(10), async {
		tokio::pin!(handshake);
		let _connection = tokio::select! {
			result = &mut handshake => result?,
			guard = client => { let _guard = guard?; handshake.await? }
		};
		Ok::<_, eyre::Report>(())
	})
	.await??;
	let groups = recorder.groups.get().ok_or_eyre("no ClientHello")?;
	// BoringSSL can insert GREASE identifiers before the real groups.
	let first = groups.iter().find(|group| !matches!(group, NamedGroup::Unknown(_)));
	assert_eq!(first, Some(&NamedGroup::X25519MLKEM768), "offered groups: {groups:?}");
	Ok(())
}

#[cfg(feature = "aws-lc-rs")]
#[tokio::test]
async fn quinn_prefers_post_quantum_with_classical_fallback() -> Result<()> {
	check_preference(Backend::Quinn, NamedGroup::X25519MLKEM768).await?;
	check_preference(Backend::Quinn, NamedGroup::X25519).await
}

#[cfg(not(target_arch = "loongarch64"))]
#[tokio::test]
async fn quiche_prefers_post_quantum_with_classical_fallback() -> Result<()> {
	#[cfg(feature = "aws-lc-rs")]
	check_preference(Backend::Quiche, NamedGroup::X25519MLKEM768).await?;
	check_preference(Backend::Quiche, NamedGroup::X25519).await
}

#[cfg(feature = "aws-lc-rs")]
async fn check_server_groups(backend: Backend, preferred_by_server: NamedGroup) -> Result<()> {
	use rustls::{
		client::{ClientSessionMemoryCache, ClientSessionStore, Resumption},
		crypto::aws_lc_rs::{default_provider, kx_group},
	};
	use tokio::time::timeout;
	use tuic_tests::{quiche_server_config, quinn_server_config};

	let deadline = Duration::from_secs(10);
	install_crypto_provider();
	let dir = tempfile::tempdir()?;
	let make_config = match backend {
		Backend::Quinn => quinn_server_config,
		Backend::Quiche => quiche_server_config,
	};
	let mut cfg = make_config("127.0.0.1:0".parse()?, dir.path().into(), Uuid::new_v4(), "test", false);
	let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
	cfg.tls.self_sign = false;
	cfg.tls.certificate = dir.path().join("server.pem");
	cfg.tls.private_key = dir.path().join("server.key");
	std::fs::write(&cfg.tls.certificate, cert.cert.pem())?;
	std::fs::write(&cfg.tls.private_key, cert.signing_key.serialize_pem())?;
	cfg.tls.prefer_post_quantum = true;
	let mut roots = rustls::RootCertStore::empty();
	roots.add(cert.cert.der().clone())?;
	let server = timeout(deadline, tuic_server::run(cfg)).await??;
	let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
	for (groups, expected) in [
		(vec![kx_group::X25519, kx_group::X25519MLKEM768], preferred_by_server),
		(vec![kx_group::X25519MLKEM768], NamedGroup::X25519MLKEM768),
		(vec![kx_group::X25519], NamedGroup::X25519),
	] {
		let mut provider = default_provider();
		provider.kx_groups = groups;
		let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
			.with_protocol_versions(&[&rustls::version::TLS13])?
			.with_root_certificates(roots.clone())
			.with_no_client_auth();
		tls.alpn_protocols = vec![b"h3".to_vec()];
		// rustls records the negotiated group after verifying the server Finished.
		let sessions = Arc::new(ClientSessionMemoryCache::new(8));
		tls.resumption = Resumption::store(sessions.clone());
		let config = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
		let conn = timeout(deadline, endpoint.connect_with(config, server.local_addr, "localhost")?).await??;
		assert_eq!(sessions.kx_hint(&"localhost".try_into()?), Some(expected));
		conn.close(0u32.into(), b"done");
	}
	timeout(deadline, server.shutdown()).await?;
	Ok(())
}

#[cfg(feature = "aws-lc-rs")]
#[tokio::test]
async fn quinn_server_accepts_hybrid_and_classical_in_client_order() -> Result<()> {
	check_server_groups(Backend::Quinn, NamedGroup::X25519).await
}

#[cfg(all(feature = "aws-lc-rs", not(target_arch = "loongarch64")))]
#[tokio::test]
async fn quiche_server_prefers_hybrid_and_accepts_classical() -> Result<()> {
	check_server_groups(Backend::Quiche, NamedGroup::X25519MLKEM768).await
}
