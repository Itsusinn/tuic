//! Application task ownership, including the fallible startup phase.

use std::{future::Future, sync::Arc, time::Duration};

use tokio::task::JoinHandle;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use wind_core::{App, AppContext, Plugin, Router};

type RunHandle = AbortOnDropHandle<eyre::Result<()>>;

struct TaskScope {
	ctx: Arc<AppContext>,
	bridge: JoinHandle<()>,
}

impl TaskScope {
	/// Establish ownership before plugin construction can spawn any tasks.
	fn new(ctx: Arc<AppContext>, cancel: CancellationToken) -> Self {
		if cancel.is_cancelled() {
			ctx.token.cancel();
		}
		let app_token = ctx.token.clone();
		let bridge = tokio::spawn(async move {
			tokio::select! {
				_ = cancel.cancelled() => app_token.cancel(),
				_ = app_token.cancelled() => {},
			}
		});
		Self { ctx, bridge }
	}

	/// Consuming the build scope makes it impossible to launch its run task twice.
	fn start(self, run: impl Future<Output = eyre::Result<()>> + Send + 'static) -> Runtime {
		Runtime {
			scope: self,
			run_task: Some(AbortOnDropHandle::new(tokio::spawn(run))),
		}
	}

	fn cancel(&self) {
		self.ctx.token.cancel();
		self.bridge.abort();
		self.ctx.tasks.close();
	}

	/// Startup rollback and normal shutdown use the same total drain budget.
	async fn drain(&self, run_task: Option<RunHandle>) {
		self.cancel();
		let _ = tokio::time::timeout(Duration::from_secs(10), async {
			if let Some(task) = run_task {
				let _ = task.await;
			}
			self.ctx.tasks.wait().await;
		})
		.await;
	}
}

impl Drop for TaskScope {
	fn drop(&mut self) {
		self.cancel();
	}
}

pub(crate) struct Runtime {
	scope: TaskScope,
	// Present from launch until the result is consumed or shutdown takes ownership.
	run_task: Option<RunHandle>,
}

impl Runtime {
	pub(crate) async fn launch<R: Router>(
		app: App<R>,
		plugin: impl Plugin<R>,
		cancel: CancellationToken,
		application: &str,
	) -> eyre::Result<Self> {
		let scope = TaskScope::new(app.context().clone(), cancel);
		let built = tokio::select! {
			result = app.add_plugin(plugin) => result,
			_ = scope.ctx.token.cancelled() => Err(eyre::eyre!("{application} startup cancelled")),
		};
		match built {
			Ok(app) => Ok(scope.start(app.run())),
			Err(error) => {
				scope.drain(None).await;
				Err(error)
			}
		}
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
		let token = self.scope.ctx.token.clone();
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
		self.scope.drain(self.run_task.take()).await;
	}
}

#[cfg(test)]
mod tests {
	use std::{future::pending, net::SocketAddr};

	use tokio::sync::oneshot;
	use wind_core::RouteAction;

	use super::*;

	struct TestRouter;

	impl Router for TestRouter {
		async fn route(&self, _: &wind_core::FlowContext) -> eyre::Result<RouteAction> {
			Ok(RouteAction::Reject("test router".into()))
		}
	}

	struct BackgroundPlugin {
		bound: oneshot::Sender<SocketAddr>,
		fail: bool,
	}

	impl Plugin<TestRouter> for BackgroundPlugin {
		async fn build(self, app: App<TestRouter>) -> eyre::Result<App<TestRouter>> {
			// Like the REST API and eager outbound, this task is created before
			// App::run exists. Dropping App alone cannot release its socket.
			let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
			let address = socket.local_addr()?;
			let token = app.context().token.clone();
			app.context().tasks.spawn(async move {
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

	async fn build(app: App<TestRouter>, cancel: CancellationToken, plugin: BackgroundPlugin) -> eyre::Result<()> {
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
		let ctx = app.context().clone();
		let cancel = CancellationToken::new();
		let (bound, address) = oneshot::channel();
		let result = tokio::time::timeout(
			Duration::from_secs(5),
			build(app, cancel.clone(), BackgroundPlugin { bound, fail: true }),
		)
		.await?;
		assert!(result.is_err());
		assert!(ctx.token.is_cancelled());
		assert!(!cancel.is_cancelled());
		assert!(ctx.tasks.is_empty());
		let _rebound = std::net::UdpSocket::bind(address.await?)?;
		Ok(())
	}

	#[tokio::test]
	async fn dropping_pending_plugin_build_releases_its_background_socket() -> eyre::Result<()> {
		let app = App::new();
		let ctx = app.context().clone();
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
		assert!(ctx.token.is_cancelled());
		assert!(!cancel.is_cancelled());
		released(address).await
	}

	#[tokio::test]
	async fn aborting_pending_plugin_build_releases_its_background_socket() -> eyre::Result<()> {
		let app = App::new();
		let ctx = app.context().clone();
		let (bound, address) = oneshot::channel();
		let task = tokio::spawn(build(app, CancellationToken::new(), BackgroundPlugin { bound, fail: false }));
		let address = tokio::time::timeout(Duration::from_secs(5), address).await??;
		task.abort();
		let result = tokio::time::timeout(Duration::from_secs(5), task).await?;
		assert!(result.is_err());
		assert!(ctx.token.is_cancelled());
		released(address).await
	}

	#[tokio::test]
	async fn timing_out_pending_plugin_build_releases_its_background_socket() -> eyre::Result<()> {
		let app = App::new();
		let ctx = app.context().clone();
		let (bound, address) = oneshot::channel();
		let result = tokio::time::timeout(
			Duration::from_millis(20),
			build(app, CancellationToken::new(), BackgroundPlugin { bound, fail: false }),
		)
		.await;
		assert!(result.is_err());
		assert!(ctx.token.is_cancelled());
		released(address.await?).await
	}

	#[tokio::test]
	async fn completed_run_handle_is_not_polled_again_during_cleanup() -> eyre::Result<()> {
		let ctx = Arc::new(AppContext::default());
		let mut runtime = TaskScope::new(ctx, CancellationToken::new()).start(async { Err(eyre::eyre!("startup run failed")) });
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
		let scope = TaskScope::new(Arc::new(AppContext::default()), CancellationToken::new());
		let mut runtime = scope.start(async move {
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
		let ctx = Arc::new(AppContext::default());
		let cancel = CancellationToken::new();
		let token = ctx.token.clone();
		let mut runtime = TaskScope::new(ctx, cancel.clone()).start(async move {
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
