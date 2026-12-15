use std::process;

use clap::Parser;
#[cfg(feature = "jemallocator")]
use tikv_jemallocator::Jemalloc;
use tuic_server::config::{Cli, Control, EnvState};

#[cfg(feature = "jemallocator")]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[tokio::main]
async fn main() -> eyre::Result<()> {
	_ = rustls::crypto::aws_lc_rs::default_provider().install_default();
	let cli = Cli::parse();
	let env_state = EnvState::from_system();
	let (mut guard, _guards) = match tuic_server::run_from_cli(cli, env_state).await {
		Ok(started) => started,
		Err(err) => {
			if let Some(control) = err.downcast_ref::<Control>() {
				println!("{}", control);
				process::exit(0);
			}
			return Err(err);
		}
	};
	tokio::select! {
		result = guard.wait() => result,
		_ = wind_core::shutdown_signal() => guard.shutdown_result().await,
	}
}
