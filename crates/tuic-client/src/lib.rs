//! Library interface for tuic-client.
//!
//! The client is assembled via [`TuicClientPlugin`], which implements
//! [`wind_core::Plugin`] and can be used with [`wind_core::App`].

use std::net::SocketAddr;

use tokio_util::sync::CancellationToken;
use wind_core::App;

#[path = "../../runtime.rs"]
mod runtime;

use runtime::Runtime;

pub mod config;
pub mod plugin;
pub mod tls;
pub mod tunnel;
mod upstream_proxy;
pub mod utils;

pub use config::Config;
pub use plugin::TuicClientPlugin;

/// Handle to a running TUIC client: the OS-assigned SOCKS5 bound address
/// (useful when `local.server` binds to port `0`) plus the cancellation token
/// for graceful shutdown.
pub struct ClientGuard {
	pub socks5_addr: SocketAddr,
	pub cancel: CancellationToken,
	runtime: Runtime,
}

impl ClientGuard {
	/// Cancel the client and wait (bounded) for it to drain.
	pub async fn shutdown(mut self) {
		self.cancel.cancel();
		self.runtime.shutdown().await;
	}
}

impl Drop for ClientGuard {
	fn drop(&mut self) {
		self.cancel.cancel();
		// The runtime owns the internal token and its tasks.
	}
}

/// Run the TUIC client with the given configuration.
///
/// Constructs a wind [`App`], registers the [`TuicClientPlugin`], and returns
/// a [`ClientGuard`] once the SOCKS5 inbound has bound its listen socket.
pub async fn run(cfg: Config) -> eyre::Result<ClientGuard> {
	run_with_cancel(cfg, CancellationToken::new()).await
}

/// Run the TUIC client with a caller-owned cancel token (for tests).
///
/// Returns once the SOCKS5 inbound has reported its actually-bound address, so
/// a caller can bind to `127.0.0.1:0` and read the OS-assigned port without a
/// bind/unbind race.
pub async fn run_with_cancel(cfg: Config, cancel: CancellationToken) -> eyre::Result<ClientGuard> {
	let (addr_tx, mut addr_rx) = tokio::sync::watch::channel(None::<SocketAddr>);
	// The app deadline includes eager setup. Leave room for the full
	// configured handshake timeout in addition to Wind's listener startup.
	let mut app = App::new();
	if !cfg.relay.lazy {
		app = app.set_startup_timeout(std::time::Duration::from_secs(30).saturating_add(cfg.relay.timeout));
	}
	let plugin = TuicClientPlugin::new(cfg).with_bound_addr(addr_tx);
	let mut runtime = Runtime::launch(app, plugin, cancel.clone(), "client").await?;
	let startup = runtime.bound_address(&mut addr_rx, "client SOCKS5 inbound").await;

	match startup {
		Ok(socks5_addr) => Ok(ClientGuard {
			socks5_addr,
			cancel,
			runtime,
		}),
		Err(error) => {
			runtime.shutdown().await;
			Err(error)
		}
	}
}
