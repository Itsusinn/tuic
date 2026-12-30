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
	/// Wait for the client to exit without requesting shutdown. Safe to use in
	/// `tokio::select!`. The result can be observed once, after which another wait fails.
	pub async fn wait(&mut self) -> eyre::Result<()> {
		self.runtime.wait().await
	}

	/// Cancel the client and return its run result, or success if already observed.
	/// Cancelling this future leaves the drain running. Resume with either method
	/// within the original ten-second shutdown budget.
	pub async fn shutdown_result(&mut self) -> eyre::Result<()> {
		self.cancel.cancel();
		self.runtime.shutdown().await
	}

	/// Cancel the client and log any drain error. Use [`Self::shutdown_result`] to handle it.
	pub async fn shutdown(mut self) {
		if let Err(error) = self.shutdown_result().await {
			tracing::error!("TUIC client shutdown failed: {error:#}");
		}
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
/// Constructs a wind [`App`], registers the client listeners, and returns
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
	start(cfg.into_runtime()?, cancel).await
}

impl config::RuntimeConfig {
	pub async fn run(self) -> eyre::Result<ClientGuard> {
		start(self, CancellationToken::new()).await
	}
}

async fn start(cfg: config::RuntimeConfig, cancel: CancellationToken) -> eyre::Result<ClientGuard> {
	let (addr_tx, mut addr_rx) = tokio::sync::watch::channel(None::<SocketAddr>);
	let relay = cfg.relay.settings();
	let single_attempt = relay.lazy && !relay.reconnect;
	let eager_timeout = (!relay.lazy).then_some(relay.timeout);
	let plugin = TuicClientPlugin::from_runtime(Ok(cfg)).with_bound_addr(addr_tx);
	let mut runtime = if single_attempt {
		// Wind's one-shot factory preserves an interrupted dial and caches failure.
		Runtime::launch(App::default(), plugin, cancel.clone(), "client").await?
	} else {
		// Budget for eager setup in addition to Wind's listener startup.
		let mut app = App::default();
		if let Some(timeout) = eager_timeout {
			app = app.set_startup_timeout(std::time::Duration::from_secs(30).saturating_add(timeout));
		}
		Runtime::launch(app, plugin::StandaloneClient(plugin), cancel.clone(), "client").await?
	};
	let startup = runtime.bound_address(&mut addr_rx, "client SOCKS5 inbound").await;

	match startup {
		Ok(socks5_addr) => Ok(ClientGuard {
			socks5_addr,
			cancel,
			runtime,
		}),
		Err(error) => Err(runtime.rollback(error).await),
	}
}
