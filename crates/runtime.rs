//! Application task ownership, including the fallible startup phase.

use std::{future::Future, time::Duration};

use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use wind_core::{App, AppHandle, Outbound, Plugin, Router};

type RunHandle = AbortOnDropHandle<eyre::Result<()>>;

pub(crate) struct Runtime {
	handle: AppHandle,
	// Present from launch until the result is consumed or shutdown takes ownership.
	run_task: Option<RunHandle>,
}

impl Drop for Runtime {
	fn drop(&mut self) {
		self.handle.cancel();
	}
}

impl Runtime {
	fn start(handle: AppHandle, run: impl Future<Output = eyre::Result<()>> + Send + 'static) -> Self {
		Self {
			handle,
			run_task: Some(AbortOnDropHandle::new(tokio::spawn(run))),
		}
	}

	pub(crate) async fn launch<R: Router, O: Outbound>(
		app: App<R, O>,
		plugin: impl Plugin<R, O>,
		cancel: CancellationToken,
		application: &str,
	) -> eyre::Result<Self> {
		let handle = app.handle();
		let (ready, started) = tokio::sync::oneshot::channel();
		let mut runtime = Self::start(
			handle,
			app.add_plugin(plugin)
				.run_until_with_ready(cancel.cancelled_owned(), move || {
					let _ = ready.send(());
				}),
		);
		// Wind owns setup and rollback. Wait for every listener and preserve
		// the underlying startup error if readiness was never signalled.
		if started.await.is_err() {
			return Err(runtime.exited(application).await);
		}
		Ok(runtime)
	}

	/// Consume a completed handle so cleanup never polls it a second time.
	async fn join_run(&mut self) -> Option<Result<eyre::Result<()>, tokio::task::JoinError>> {
		let result = self.run_task.as_mut()?.await;
		self.run_task.take();
		Some(result)
	}

	async fn exited(&mut self, application: &str) -> eyre::Report {
		match self.join_run().await {
			Some(Ok(Err(error))) => error,
			Some(Err(error)) => eyre::eyre!("{application} task failed: {error}"),
			_ => eyre::eyre!("{application} exited before reporting its bound address"),
		}
	}

	pub(crate) async fn bound_address<T: Clone>(
		&mut self,
		receiver: &mut tokio::sync::watch::Receiver<Option<T>>,
		application: &str,
	) -> eyre::Result<T> {
		let token = self.handle.clone();
		tokio::select! {
			result = receiver.wait_for(|address| address.is_some()) => {
				let address = result.map_err(|_| eyre::eyre!("{application} exited before reporting its bound address"))?;
				address.clone().ok_or_else(|| eyre::eyre!("{application} did not report its bound address"))
			},
			error = self.exited(application) => Err(error),
			_ = token.cancelled() => Err(eyre::eyre!("{application} startup cancelled")),
		}
	}

	pub(crate) async fn shutdown(&mut self) {
		self.handle.cancel();
		if let Some(task) = self.run_task.take() {
			// App::run_until_with_ready drains listener and component tasks.
			let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
		}
	}
}

#[cfg(test)]
mod tests {
	use std::{convert::Infallible, future::pending, net::SocketAddr};

	use tokio::sync::oneshot;
	use wind_core::{RouteDecision, RouteRequest, Startup};

	use super::*;

	struct TestRouter;

	impl Router for TestRouter {
		async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
			Ok(RouteDecision::reject("test router"))
		}
	}

	struct BackgroundPlugin {
		bound: oneshot::Sender<SocketAddr>,
		fail: bool,
	}

	impl Plugin<TestRouter, Infallible> for BackgroundPlugin {
		async fn build(self, app: &mut Startup<TestRouter, Infallible>) -> eyre::Result<()> {
			let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
			let address = socket.local_addr()?;
			let token = app.context().child_token();
			app.context().spawn(async move {
				token.cancelled().await;
				drop(socket);
			});
			let _ = self.bound.send(address);
			if self.fail {
				Err(eyre::eyre!("test plugin failed after spawning a task"))
			} else {
				pending().await
			}
		}
	}

	async fn build(app: App<TestRouter, Infallible>, cancel: CancellationToken, plugin: BackgroundPlugin) -> eyre::Result<()> {
		Runtime::launch(app, plugin, cancel, "test").await.map(|_| ())
	}

	async fn released(address: SocketAddr) -> eyre::Result<()> {
		tokio::time::timeout(Duration::from_secs(5), async {
			loop {
				if std::net::UdpSocket::bind(address).is_ok() {
					break;
				}
				tokio::task::yield_now().await;
			}
		})
		.await?;
		Ok(())
	}

	#[tokio::test]
	async fn plugin_error_drains_build_tasks_without_cancelling_caller() -> eyre::Result<()> {
		let app = App::new();
		let ctx = app.handle();
		let cancel = CancellationToken::new();
		let (bound, address) = oneshot::channel();
		let result = tokio::time::timeout(
			Duration::from_secs(5),
			build(app, cancel.clone(), BackgroundPlugin { bound, fail: true }),
		)
		.await?;
		assert!(result.is_err());
		assert!(ctx.is_cancelled());
		assert!(!cancel.is_cancelled());
		assert_eq!(ctx.task_count(), 0);
		let _rebound = std::net::UdpSocket::bind(address.await?)?;
		Ok(())
	}

	#[tokio::test]
	async fn dropping_pending_plugin_build_releases_its_background_socket() -> eyre::Result<()> {
		let app = App::new();
		let ctx = app.handle();
		let cancel = CancellationToken::new();
		let (bound, address) = oneshot::channel();
		let mut startup = Box::pin(build(app, cancel.clone(), BackgroundPlugin { bound, fail: false }));
		let address = tokio::time::timeout(Duration::from_secs(5), async {
			tokio::select! {
				address = address => address.map_err(eyre::Report::from),
				result = &mut startup => Err(eyre::eyre!("pending startup completed unexpectedly: {result:?}")),
			}
		})
		.await??;
		drop(startup);
		assert!(ctx.is_cancelled());
		assert!(!cancel.is_cancelled());
		released(address).await
	}

	#[tokio::test]
	async fn aborting_pending_plugin_build_releases_its_background_socket() -> eyre::Result<()> {
		let app = App::new();
		let ctx = app.handle();
		let (bound, address) = oneshot::channel();
		let task = tokio::spawn(build(app, CancellationToken::new(), BackgroundPlugin { bound, fail: false }));
		let address = tokio::time::timeout(Duration::from_secs(5), address).await??;
		task.abort();
		let result = tokio::time::timeout(Duration::from_secs(5), task).await?;
		assert!(result.is_err());
		assert!(ctx.is_cancelled());
		released(address).await
	}

	#[tokio::test]
	async fn timing_out_pending_plugin_build_releases_its_background_socket() -> eyre::Result<()> {
		let app = App::new();
		let ctx = app.handle();
		let (bound, address) = oneshot::channel();
		let result = tokio::time::timeout(
			Duration::from_millis(20),
			build(app, CancellationToken::new(), BackgroundPlugin { bound, fail: false }),
		)
		.await;
		assert!(result.is_err());
		assert!(ctx.is_cancelled());
		released(address.await?).await
	}

	#[tokio::test]
	async fn completed_run_handle_is_not_polled_again_during_cleanup() -> eyre::Result<()> {
		let ctx = AppHandle::new();
		let mut runtime = Runtime::start(ctx, async { Err(eyre::eyre!("startup run failed")) });
		let (_sender, mut receiver) = tokio::sync::watch::channel(None::<SocketAddr>);
		let result = runtime.bound_address(&mut receiver, "test").await;
		assert!(result.is_err_and(|error| error.to_string() == "startup run failed"));
		runtime.shutdown().await;
		Ok(())
	}

	#[tokio::test]
	async fn dropping_pending_shutdown_aborts_the_run_task() -> eyre::Result<()> {
		let (started, running) = oneshot::channel();
		let (held, released) = oneshot::channel::<()>();
		let mut runtime = Runtime::start(AppHandle::new(), async move {
			let _held = held;
			let _ = started.send(());
			pending().await
		});
		tokio::time::timeout(Duration::from_secs(5), running).await??;
		let mut shutdown = Box::pin(runtime.shutdown());
		tokio::select! {
			biased;
			_ = &mut shutdown => return Err(eyre::eyre!("shutdown completed while the run task was pending")),
			_ = std::future::ready(()) => {}
		}
		drop(shutdown);
		assert!(tokio::time::timeout(Duration::from_secs(5), released).await?.is_err());
		Ok(())
	}

	#[tokio::test]
	async fn cancellation_ends_an_open_address_handshake() -> eyre::Result<()> {
		let ctx = AppHandle::new();
		let cancel = ctx.clone();
		let token = ctx.clone();
		let mut runtime = Runtime::start(ctx, async move {
			token.cancelled().await;
			Ok(())
		});
		let (_sender, mut receiver) = tokio::sync::watch::channel(None::<SocketAddr>);
		cancel.cancel();
		let result = tokio::time::timeout(Duration::from_secs(5), runtime.bound_address(&mut receiver, "test")).await?;
		assert!(result.is_err());
		runtime.shutdown().await;
		Ok(())
	}
}
