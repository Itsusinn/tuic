//! Fast availability checks: startup, authentication, one TCP and UDP echo.

#[path = "../support/relay.rs"]
mod relay;

use tuic_tests::Backend;

#[tokio::test]
async fn bbr3_lfn_relay() -> eyre::Result<()> {
	use tokio::time::{Duration, timeout};
	use wind_tuic::quinn::CongestionControl;

	let deadline = Duration::from_secs(20);
	let pair = timeout(
		deadline,
		tuic_tests::TestPair::start_quinn_with_controller(CongestionControl::Bbr3Lfn),
	)
	.await?;
	let result = timeout(deadline, relay::exchange(&pair.socks5_addr())).await;
	pair.shutdown().await;
	result?
}

#[tokio::test]
async fn quinn_server_quinn_client() -> eyre::Result<()> {
	relay::exercise(Backend::Quinn, Backend::Quinn, false).await
}

#[cfg(not(target_arch = "loongarch64"))]
mod quiche {
	use super::*;

	#[tokio::test]
	async fn quiche_server_quinn_client() -> eyre::Result<()> {
		relay::exercise(Backend::Quiche, Backend::Quinn, false).await
	}

	#[tokio::test]
	async fn quinn_server_quiche_client() -> eyre::Result<()> {
		relay::exercise(Backend::Quinn, Backend::Quiche, false).await
	}

	#[tokio::test]
	async fn quiche_server_quiche_client() -> eyre::Result<()> {
		relay::exercise(Backend::Quiche, Backend::Quiche, false).await
	}
}
