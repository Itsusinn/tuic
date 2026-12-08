use std::{sync::Arc, time::Duration};

use eyre::Result;
use fast_socks5::client::{Config, Socks5Stream};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::{
	io::{AsyncReadExt, AsyncWriteExt},
	net::TcpListener,
	time::timeout,
};
use tuic_tests::{Backend, install_crypto_provider, quinn_server_config, tuic_client_config};
use uuid::Uuid;
use wind_core::rule::Rule;

#[tokio::test]
async fn socks_to_tuic_routes_real_client_hello_by_sni() -> Result<()> {
	install_crypto_provider();
	let origin = TcpListener::bind("127.0.0.1:0").await?;
	let port = origin.local_addr()?.port();
	let dir = tempfile::tempdir()?;
	let user = Uuid::new_v4();
	let password = Uuid::new_v4().to_string();
	let mut cfg = quinn_server_config("127.0.0.1:0".parse()?, dir.path().into(), user, &password, false);
	cfg.sniffer = serde_json::from_value(serde_json::json!({"enabled":true,"ports":[port]}))?;
	cfg.rules = vec![Rule::parse("DOMAIN,origin.example,default")?, Rule::parse("MATCH,REJECT")?];
	let server = tuic_server::run(cfg).await?;
	let client = tuic_client::run(tuic_client_config(
		server.local_addr.port(),
		0,
		user,
		&password,
		false,
		Backend::Quinn,
	))
	.await?;

	let tls = ClientConfig::builder()
		.with_root_certificates(RootCertStore::empty())
		.with_no_client_auth();
	let mut handshake = ClientConnection::new(Arc::new(tls), "origin.example".try_into()?)?;
	let mut hello = Vec::new();
	handshake.write_tls(&mut hello)?;
	let exchange = timeout(Duration::from_secs(10), async {
		let peer = async {
			let (mut conn, _) = origin.accept().await?;
			let mut bytes = vec![0; hello.len()];
			conn.read_exact(&mut bytes).await?;
			assert_eq!(bytes, hello);
			conn.write_all(b"ok").await?;
			Ok::<_, eyre::Report>(())
		};
		let proxied = async {
			let mut conn = Socks5Stream::connect(client.socks5_addr, "127.0.0.1".into(), port, Config::default()).await?;
			conn.write_all(&hello[..3]).await?;
			conn.write_all(&hello[3..]).await?;
			let mut ack = [0; 2];
			conn.read_exact(&mut ack).await?;
			assert_eq!(&ack, b"ok");
			Ok::<_, eyre::Report>(())
		};
		tokio::try_join!(peer, proxied)
	})
	.await;
	client.shutdown().await;
	server.shutdown().await;
	exchange??;
	Ok(())
}
