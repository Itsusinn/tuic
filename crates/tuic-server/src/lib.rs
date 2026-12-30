//! TUIC server — wind framework plugin.
//!
//! The server is assembled via [`TuicServerPlugin`], which implements
//! [`wind_core::Plugin`] and can be used with [`wind_core::App`].

#[cfg(not(target_arch = "loongarch64"))]
mod cert_renewal;
pub mod config;
mod connection_limit;
mod destination_guard;
pub mod legacy;
pub mod log;
pub mod plugin;
#[cfg(not(target_arch = "loongarch64"))]
mod quiche_tls;
pub mod restful;
pub mod utils;
pub mod wind_adapter;

use std::net::SocketAddr;

pub use config::{Cli, Config, Control};
pub use plugin::TuicServerPlugin;
use tokio_util::sync::CancellationToken;
use wind_core::App;

#[path = "../../runtime.rs"]
mod runtime;

use runtime::Runtime;

/// Handle to a running TUIC server: the OS-assigned bound address (useful when
/// `config.server` binds to port `0`) plus the cancellation token for graceful
/// shutdown.
pub struct ServerGuard {
	pub local_addr: SocketAddr,
	pub restful_addr: Option<SocketAddr>,
	pub cancel: CancellationToken,
	runtime: Runtime,
}

impl ServerGuard {
	/// Wait for the server to exit without requesting shutdown. Safe to use in
	/// `tokio::select!`. The result can be observed once, after which another wait fails.
	pub async fn wait(&mut self) -> eyre::Result<()> {
		self.runtime.wait().await
	}

	/// Cancel the server and return its run result, or success if already observed.
	/// Cancelling this future leaves the drain running. Resume with either method
	/// within the original ten-second shutdown budget.
	pub async fn shutdown_result(&mut self) -> eyre::Result<()> {
		self.cancel.cancel();
		self.runtime.shutdown().await
	}

	/// Cancel the server and log any drain error. Use [`Self::shutdown_result`] to handle it.
	pub async fn shutdown(mut self) {
		if let Err(error) = self.shutdown_result().await {
			tracing::error!("TUIC server shutdown failed: {error:#}");
		}
	}
}

impl Drop for ServerGuard {
	fn drop(&mut self) {
		self.cancel.cancel();
		// The runtime owns the internal token and its tasks.
	}
}

/// Run the TUIC server with the given configuration.
///
/// Constructs a wind [`App`], registers the [`TuicServerPlugin`], and returns
/// a [`ServerGuard`] once the inbound has bound its listen socket — driving the
/// server in the background until the guard's token is cancelled.
pub async fn run(cfg: Config) -> eyre::Result<ServerGuard> {
	run_with_cancel(cfg, CancellationToken::new()).await
}

/// Run the TUIC server with a caller-owned cancel token (for tests).
///
/// Returns once the inbound has reported its actually-bound address, so a
/// caller can bind to `0.0.0.0:0` and read the OS-assigned port without a
/// bind/unbind race.
pub async fn run_with_cancel(cfg: Config, cancel: CancellationToken) -> eyre::Result<ServerGuard> {
	start(config::StartupConfig::from_public(cfg), cancel).await
}

/// Startup path shared with the binary. Keep parsed routing rules owned by
/// the loader until they reach the router.
#[doc(hidden)]
pub async fn run_from_cli(cli: Cli, env: config::EnvState) -> eyre::Result<(ServerGuard, log::LogGuards)> {
	let file = config::load_config(cli, env).await?;
	let guards = log::init(file.config())?;
	let server = start(file, CancellationToken::new()).await?;
	Ok((server, guards))
}

async fn start(cfg: config::StartupConfig, cancel: CancellationToken) -> eyre::Result<ServerGuard> {
	let (addr_tx, mut addr_rx) = tokio::sync::watch::channel(None::<SocketAddr>);
	let restful_channel = cfg.config().restful.enabled.then(restful::restful_addr_channel);
	let plugin = TuicServerPlugin::from_startup(cfg).with_bound_addr(addr_tx);
	let (plugin, restful_receiver) = match restful_channel {
		Some((tx, rx)) => (plugin.with_restful_bound_addr(tx), Some(rx)),
		None => (plugin, None),
	};
	let mut runtime = Runtime::launch(App::default(), plugin, cancel.clone(), "server").await?;
	let startup = async {
		let local_addr = runtime.bound_address(&mut addr_rx, "server TUIC inbound").await?;

		// An enabled management API must publish its socket or bind failure
		// before startup succeeds. Cancellation also ends this handshake.
		let restful_addr = if let Some(mut rx) = restful_receiver {
			Some(
				runtime
					.bound_address(&mut rx, "server RESTful API")
					.await?
					.map_err(|reason| eyre::eyre!("{reason}"))?,
			)
		} else {
			None
		};
		Ok((local_addr, restful_addr))
	}
	.await;

	match startup {
		Ok((local_addr, restful_addr)) => Ok(ServerGuard {
			local_addr,
			restful_addr,
			cancel,
			runtime,
		}),
		Err(error) => Err(runtime.rollback(error).await),
	}
}
