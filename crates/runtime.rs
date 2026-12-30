//! Application task ownership, including the fallible startup phase.

use std::{future::Future, time::Duration};

use eyre::WrapErr;
use tokio::time::{Instant, timeout_at};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use wind_core::{App, AppHandle, Outbound, Plugin, Router, TcpSniffer};

type RunHandle = AbortOnDropHandle<eyre::Result<()>>;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Runtime {
	handle: AppHandle,
	// Borrow the task across awaits so losing a select never interrupts Wind's drain.
	run_task: Option<RunHandle>,
	shutdown_deadline: Option<Instant>,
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
			shutdown_deadline: None,
		}
	}

	pub(crate) async fn launch<R: Router, O: Outbound, Sn: TcpSniffer>(
		app: App<R, O, Sn>,
		plugin: impl Plugin<R, O, Sn>,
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

	/// Only completion or expiry consumes the handle. Wind cancels its own
	/// token before draining, so cancellation alone is not a run result.
	pub(crate) async fn wait(&mut self) -> eyre::Result<()> {
		let task = self
			.run_task
			.as_mut()
			.ok_or_else(|| eyre::eyre!("application result already consumed"))?;
		let result = match self.shutdown_deadline {
			Some(deadline) => timeout_at(deadline, task)
				.await
				.wrap_err_with(|| format!("application shutdown timed out after {SHUTDOWN_TIMEOUT:?}")),
			None => Ok(task.await),
		};
		// On timeout the abort-on-drop handle also stops the outstanding task.
		self.run_task.take();
		result?.wrap_err("application task failed")?
	}

	async fn exited(&mut self, application: &str) -> eyre::Report {
		match self.wait().await {
			Err(error) => error,
			Ok(()) => eyre::eyre!("{application} exited before reporting its bound address"),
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

	pub(crate) async fn shutdown(&mut self) -> eyre::Result<()> {
		self.handle.cancel();
		if self.run_task.is_none() {
			return Ok(());
		}
		self.shutdown_deadline
			.get_or_insert_with(|| Instant::now() + SHUTDOWN_TIMEOUT);
		self.wait().await
	}

	pub(crate) async fn rollback(mut self, startup: eyre::Report) -> eyre::Report {
		match self.shutdown().await {
			Ok(()) => startup,
			Err(error) => error.wrap_err(format!("{startup:#}")),
		}
	}
}

#[cfg(test)]
mod tests {
	use std::{convert::Infallible, future::pending, net::SocketAddr};

	use tokio::sync::oneshot;
	use wind_core::{AbstractInbound, InboundStart, RouteDecision, RouteRequest, SessionDispatch, Startup};

	use super::*;

	struct TestRouter;

	impl Router for TestRouter {
		async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
			Ok(RouteDecision::reject("test router"))
		}
	}

	struct FailingInbound(CancellationToken);

	impl AbstractInbound for FailingInbound {
		fn tag(&self) -> &str {
			"test-listener"
		}

		async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
			start.ready();
			self.0.cancelled().await;
			eyre::bail!("listener failed after readiness")
		}
	}

	struct TestPlugin {
		listener: FailingInbound,
		drain: oneshot::Receiver<()>,
	}

	impl Plugin<TestRouter, Infallible> for TestPlugin {
		async fn build(self, app: &mut Startup<TestRouter, Infallible>) -> eyre::Result<()> {
			app.set_router(TestRouter);
			app.add_inbound_with(move |_, _| self.listener);
			app.context().spawn(async move {
				let _ = self.drain.await;
			});
			Ok(())
		}
	}

	#[tokio::test]
	async fn ready_listener_failure_survives_cancelled_wait_and_wind_drain() -> eyre::Result<()> {
		let app = App::new();
		let ctx = app.handle();
		let caller = CancellationToken::new();
		let fail = CancellationToken::new();
		let (finish, drain) = oneshot::channel();
		let plugin = TestPlugin {
			listener: FailingInbound(fail.clone()),
			drain,
		};
		let mut runtime = Runtime::launch(app, plugin, caller.clone(), "test").await?;
		fail.cancel();
		tokio::time::timeout(Duration::from_secs(5), ctx.cancelled()).await?;
		tokio::select! {
			biased;
			result = runtime.wait() => return Err(eyre::eyre!("returned before drain: {result:?}")),
			_ = std::future::ready(()) => {}
		}
		let _ = finish.send(());
		let result = tokio::time::timeout(Duration::from_secs(5), runtime.wait()).await?;
		let error = result.err().ok_or_else(|| eyre::eyre!("lost listener error"))?;
		assert!(error.to_string().contains("test-listener"));
		assert_eq!(error.root_cause().to_string(), "listener failed after readiness");
		assert_eq!(ctx.task_count(), 0);
		assert!(!caller.is_cancelled());
		assert!(runtime.wait().await.is_err());
		runtime.shutdown().await
	}

	#[tokio::test]
	async fn shutdown_reports_an_error_even_when_a_signal_wins() -> eyre::Result<()> {
		let ctx = AppHandle::new();
		let mut runtime = Runtime::start(ctx.clone(), async move {
			ctx.cancelled().await;
			eyre::bail!("final flush failed")
		});
		let result = tokio::select! {
			biased;
			result = runtime.wait() => result,
			_ = std::future::ready(()) => runtime.shutdown().await,
		};
		assert!(result.is_err_and(|error| error.to_string() == "final flush failed"));
		Ok(())
	}

	#[tokio::test]
	async fn task_panic_and_abort_preserve_join_errors() -> eyre::Result<()> {
		let mut runtime = Runtime::start(AppHandle::new(), async {
			std::panic::resume_unwind(Box::new("run task panicked"))
		});
		let result = runtime.wait().await;
		assert!(result.is_err_and(|error| error.downcast_ref::<tokio::task::JoinError>().is_some_and(|e| e.is_panic())));
		runtime.shutdown().await?;

		let mut runtime = Runtime::start(AppHandle::new(), pending());
		let task = runtime.run_task.as_ref().ok_or_else(|| eyre::eyre!("no run task"))?;
		task.abort();
		let result = runtime.shutdown().await;
		assert!(result.is_err_and(|error| {
			error
				.downcast_ref::<tokio::task::JoinError>()
				.is_some_and(|e| e.is_cancelled())
		}));
		Ok(())
	}

	#[tokio::test(start_paused = true)]
	async fn interrupted_shutdown_keeps_its_deadline_and_aborts_on_timeout() -> eyre::Result<()> {
		let (held, released) = oneshot::channel::<()>();
		let mut runtime = Runtime::start(AppHandle::new(), async move {
			let _held = held;
			pending().await
		});
		let start = Instant::now();
		assert!(
			tokio::time::timeout(Duration::from_secs(1), runtime.shutdown())
				.await
				.is_err()
		);
		let result = runtime.shutdown().await;
		assert!(result.is_err_and(|error| error.is::<tokio::time::error::Elapsed>()));
		assert_eq!(start.elapsed(), SHUTDOWN_TIMEOUT);
		assert!(tokio::time::timeout(Duration::from_secs(1), released).await?.is_err());
		runtime.shutdown().await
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
		runtime.shutdown().await
	}

	#[tokio::test]
	async fn cancelling_a_borrowed_shutdown_preserves_the_drain() -> eyre::Result<()> {
		let ctx = AppHandle::new();
		let token = ctx.clone();
		let (finish, drain) = oneshot::channel();
		let (done, drained) = oneshot::channel();
		let mut runtime = Runtime::start(ctx.clone(), async move {
			token.cancelled().await;
			drain.await?;
			let _ = done.send(());
			Ok(())
		});
		tokio::select! {
			biased;
			_ = runtime.shutdown() => return Err(eyre::eyre!("shutdown skipped the drain")),
			_ = std::future::ready(()) => {}
		}
		assert!(ctx.is_cancelled());
		let _ = finish.send(());
		tokio::time::timeout(Duration::from_secs(5), drained).await??;
		runtime.wait().await
	}

	#[tokio::test]
	async fn dropping_owned_shutdown_aborts_the_run_task() -> eyre::Result<()> {
		let (started, running) = oneshot::channel();
		let (held, released) = oneshot::channel::<()>();
		let mut runtime = Runtime::start(AppHandle::new(), async move {
			let _held = held;
			let _ = started.send(());
			pending().await
		});
		tokio::time::timeout(Duration::from_secs(5), running).await??;
		let mut shutdown = Box::pin(async move { runtime.shutdown().await });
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
		runtime.shutdown().await
	}
}
