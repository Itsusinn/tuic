//! Wind framework [`Plugin`] for the TUIC client.
//!
//! Creates a TUIC outbound connection, SOCKS5 inbound (via wind-socks),
//! tunnel inbounds, and wires them together through App/Plugin builder.

use std::{
	future::Future,
	net::SocketAddr,
	sync::{Arc, OnceLock},
	time::Duration,
};

use eyre::WrapErr;
use tokio::{
	sync::{Mutex, watch},
	time::Instant,
};
use wind_base::{LazyOutbound, tunnel::TunnelTcpInbound};
use wind_core::{
	AppContext, InboundHooks, Outbound, Plugin, Resolver, RoutedFlow, Startup, SystemResolver,
	tcp::AbstractTcpStream,
	udp::{DatagramReceiver, UdpStream},
};
use wind_socks::inbound::{SocksInbound, SocksInboundOpt};
use wind_tuic::{
	client::PeerResolver,
	quinn::outbound::{QuinnTransportOptions, ReconnectConfig, TuicOutbound, TuicOutboundOpts, UdpSocketFactory},
};

use crate::{
	config::{Relay, RelayEntry, RuntimeConfig, TcpForward, UdpForward, ValidatedRelay},
	tls::{TlsConfigError, build_client_config},
	tunnel::TunnelUdpInbound,
	upstream_proxy::ProxyChain,
};

const RELAY_TAG: &str = "default";

/// Wind requires a router even for fixed inbounds. Additional inbounds
/// registered by an embedding application can still use this default.
pub struct ClientRouter;

impl wind_core::Router for ClientRouter {
	async fn route(&self, _: wind_core::RouteRequest<'_>) -> eyre::Result<wind_core::RouteDecision<'_>> {
		Ok(wind_core::RouteDecision::forward(RELAY_TAG))
	}
}

/// Resolve the server address on a direct route.
///
/// An explicit IP short-circuits DNS for both backends.
async fn resolve_peer(relay: &Relay) -> eyre::Result<SocketAddr> {
	let server_addr = if let Some(ip) = relay.ip {
		SocketAddr::new(ip, relay.server.1)
	} else {
		let host = relay.server.0.trim_start_matches('[').trim_end_matches(']');
		let ip = SystemResolver::new(relay.ipstack_prefer).resolve(host).await?;
		SocketAddr::new(ip, relay.server.1)
	};

	Ok(server_addr)
}

fn peer_resolver(relay: &Relay) -> Option<PeerResolver> {
	let host = relay.server.0.trim_start_matches('[').trim_end_matches(']');
	if relay.proxy.is_some() || relay.ip.is_some() || host.parse::<std::net::IpAddr>().is_ok() {
		return None;
	}
	let host = host.to_owned();
	let port = relay.server.1;
	let prefer = relay.ipstack_prefer;
	let timeout = relay.timeout;
	Some(Arc::new(move || {
		let host = host.clone();
		Box::pin(async move {
			let resolver = SystemResolver::new(prefer);
			let ip = tokio::time::timeout(timeout, resolver.resolve(&host))
				.await
				.map_err(|_| "TUIC relay DNS resolution timed out".to_owned())?
				.map_err(|error| error.to_string())?;
			Ok(SocketAddr::new(ip, port))
		})
	}))
}

fn server_name(relay: &Relay) -> String {
	match relay.sni.clone() {
		Some(s) => s,
		None => {
			let host = relay.server.0.trim_start_matches('[').trim_end_matches(']');
			if host.parse::<std::net::IpAddr>().is_ok() {
				tracing::warn!(
					"relay server `{}` is an IP literal but no `sni` was configured; TLS verification will likely fail. Set \
					 `sni = \"<hostname>\"` in the relay config to fix.",
					relay.server.0,
				);
				"invalid.sni.placeholder".to_string()
			} else {
				relay.server.0.clone()
			}
		}
	}
}

/// A prepared route owns the resources needed throughout the handshake.
enum RelayPath {
	Direct { ctx: Arc<AppContext>, peer: SocketAddr },
	Proxied(ProxyChain),
}

impl RelayPath {
	async fn prepare(ctx: Arc<AppContext>, relay: &Relay) -> eyre::Result<Self> {
		match &relay.proxy {
			Some(proxy) => Ok(Self::Proxied(ProxyChain::new(&ctx, relay, proxy)?)),
			None => Ok(Self::Direct {
				ctx,
				peer: resolve_peer(relay).await?,
			}),
		}
	}

	fn peer(&self) -> SocketAddr {
		match self {
			Self::Direct { peer, .. } => *peer,
			Self::Proxied(chain) => chain.peer_addr,
		}
	}

	async fn connect<F: Future<Output = eyre::Result<ConnectedRelay>>>(
		self,
		timeout: Duration,
		disable_heartbeat: bool,
		dial: impl FnOnce(Arc<AppContext>, Option<UdpSocketFactory>) -> F,
	) -> eyre::Result<EstablishedRelay> {
		let connected = match &self {
			Self::Direct { ctx, .. } => dial(ctx.clone(), None).await?,
			Self::Proxied(chain) => tokio::select! {
				_ = chain.ctx.cancelled() => return Err(eyre::eyre!("proxied TUIC setup cancelled")),
				result = tokio::time::timeout(timeout, dial(chain.ctx.clone(), Some(chain.socket_factory.clone()))) => {
					result.wrap_err("proxied TUIC handshake timed out")??
				}
			},
		};
		connected.start_poll(disable_heartbeat.then_some(timeout)).await?;
		Ok(EstablishedRelay {
			relay: connected,
			_chain: match self {
				Self::Direct { .. } => None,
				Self::Proxied(chain) => Some(chain),
			},
		})
	}
}

#[cfg(not(target_arch = "loongarch64"))]
use wind_tuic::quiche::TuicheOutbound;

/// Handshaking alone does not start the relay's heartbeat and stream supervisor.
enum ConnectedRelay {
	Quinn(Box<TuicOutbound>),
	#[cfg(not(target_arch = "loongarch64"))]
	Quiche(Box<TuicheOutbound>),
}

impl ConnectedRelay {
	async fn start_poll(&self, on_demand: Option<Duration>) -> eyre::Result<()> {
		match (self, on_demand) {
			(Self::Quinn(outbound), Some(timeout)) => outbound.start_on_demand(timeout),
			(Self::Quinn(outbound), None) => outbound.start_poll().await,
			#[cfg(not(target_arch = "loongarch64"))]
			(Self::Quiche(outbound), Some(timeout)) => outbound.start_on_demand(timeout),
			#[cfg(not(target_arch = "loongarch64"))]
			(Self::Quiche(outbound), None) => outbound.start_poll().await,
		}
	}
}

/// Keep the upstream tunnel alive as long as the QUIC relay.
struct EstablishedRelay {
	relay: ConnectedRelay,
	_chain: Option<ProxyChain>,
}

struct FirstDial {
	ctx: Arc<AppContext>,
	relay: ValidatedRelay,
	failure: Option<DialFailure>,
}

struct DialFailure {
	at: Instant,
	retry_after: Option<Duration>,
	reason: String,
}

impl FirstDial {
	async fn attempt(&mut self, requested: Instant) -> eyre::Result<EstablishedRelay> {
		let settings = self.relay.settings();
		let delay = if let Some(failure) = &self.failure {
			// Waiters that joined the failed attempt share its result. Only fresh
			// traffic can initiate a retry, even if the relay has been idle.
			let Some(previous) = failure.retry_after.filter(|_| requested >= failure.at) else {
				eyre::bail!("{}", failure.reason);
			};
			let remaining = previous.saturating_sub(failure.at.elapsed());
			if !remaining.is_zero() {
				tokio::select! {
					_ = self.ctx.cancelled() => eyre::bail!("TUIC setup cancelled"),
					_ = tokio::time::sleep(remaining) => {}
				}
			}
			previous.saturating_mul(2).min(settings.reconnect_max_backoff)
		} else {
			settings.reconnect_initial_backoff
		};

		dial(self.ctx.clone(), self.relay.clone()).await.inspect_err(|error| {
			// A local TLS configuration error cannot be fixed by redialing.
			let retry = !error.is::<TlsConfigError>() && !delay.is_zero() && !settings.reconnect_max_backoff.is_zero();
			self.failure = Some(DialFailure {
				at: Instant::now(),
				retry_after: retry.then_some(delay),
				reason: format!("{error:#}"),
			});
		})
	}
}

/// One owner for all listeners. After the first successful dial, traffic
/// reaches the backend without locking the setup state.
pub struct RelayOutbound {
	ready: OnceLock<EstablishedRelay>,
	pending: Mutex<Option<Box<FirstDial>>>,
}

impl RelayOutbound {
	fn established(connection: EstablishedRelay) -> Arc<Self> {
		Arc::new(Self {
			ready: OnceLock::from(connection),
			pending: Mutex::new(None),
		})
	}

	fn deferred(ctx: Arc<AppContext>, relay: ValidatedRelay) -> Arc<Self> {
		Arc::new(Self {
			ready: OnceLock::new(),
			pending: Mutex::new(Some(Box::new(FirstDial {
				ctx,
				relay,
				failure: None,
			}))),
		})
	}

	async fn connection(&self) -> eyre::Result<&ConnectedRelay> {
		if let Some(ready) = self.ready.get() {
			return Ok(&ready.relay);
		}
		let requested = Instant::now();
		let mut pending = self.pending.lock().await;
		if let Some(setup) = pending.as_mut() {
			// Cancellation drops the attempt and any proxy chain. Keep the
			// original configuration until a supervisor is running.
			let connection = setup.attempt(requested).await?;
			let ready = self.ready.get_or_init(|| connection);
			*pending = None;
			return Ok(&ready.relay);
		}
		Ok(&self
			.ready
			.get()
			.ok_or_else(|| eyre::eyre!("missing established relay"))?
			.relay)
	}
}

impl Outbound for RelayOutbound {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, stream: S) -> eyre::Result<()> {
		match self.connection().await? {
			ConnectedRelay::Quinn(out) => out.handle_tcp(ctx, stream).await,
			#[cfg(not(target_arch = "loongarch64"))]
			ConnectedRelay::Quiche(out) => out.handle_tcp(ctx, stream).await,
		}
	}

	async fn handle_udp<R: DatagramReceiver>(&self, ctx: RoutedFlow, stream: UdpStream<R>) -> eyre::Result<()> {
		match self.connection().await? {
			ConnectedRelay::Quinn(out) => out.handle_udp(ctx, stream).await,
			#[cfg(not(target_arch = "loongarch64"))]
			ConnectedRelay::Quiche(out) => out.handle_udp(ctx, stream).await,
		}
	}
}

pub enum ClientOutbound {
	Eager(Arc<RelayOutbound>),
	Lazy(LazyOutbound<RelayOutbound>),
}

impl Outbound for ClientOutbound {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, stream: S) -> eyre::Result<()> {
		match self {
			Self::Eager(out) => out.handle_tcp(ctx, stream).await,
			Self::Lazy(out) => out.handle_tcp(ctx, stream).await,
		}
	}

	async fn handle_udp<R: DatagramReceiver>(&self, ctx: RoutedFlow, stream: UdpStream<R>) -> eyre::Result<()> {
		match self {
			Self::Eager(out) => out.handle_udp(ctx, stream).await,
			Self::Lazy(out) => out.handle_udp(ctx, stream).await,
		}
	}
}

/// Build the outbound selected by `backend.mode`.
async fn build_outbound(ctx: Arc<AppContext>, relay: ValidatedRelay) -> eyre::Result<Arc<RelayOutbound>> {
	dial(ctx, relay).await.map(RelayOutbound::established)
}

async fn dial(ctx: Arc<AppContext>, relay: ValidatedRelay) -> eyre::Result<EstablishedRelay> {
	let timeout = relay.settings().timeout;
	let setup = async {
		match relay {
			ValidatedRelay::Quinn(relay) => dial_quinn(ctx.clone(), relay).await,
			#[cfg(not(target_arch = "loongarch64"))]
			ValidatedRelay::Quiche(relay) => dial_quiche(ctx.clone(), relay).await,
		}
	};
	tokio::select! {
		_ = ctx.cancelled() => Err(eyre::eyre!("TUIC setup cancelled")),
		result = tokio::time::timeout(timeout, setup) => result.wrap_err("TUIC setup timed out")?,
	}
}

/// Install the process-wide rustls crypto provider exactly once. Mirrors
/// `wind-tuic`'s own installation so library users (integration tests, other
/// binaries) get a working provider even when `main` never ran.
fn install_crypto_provider() {
	static PROVIDER_INSTALLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
	PROVIDER_INSTALLED.get_or_init(|| {
		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
	});
}

/// Build a [`TuicOutbound`] (quinn backend) from the relay configuration.
///
/// Public so integration tests can exercise the real configuration path
/// (including `crate::tls` and the rustls client configuration it builds)
/// without duplicating it.
pub async fn build_quinn_outbound(ctx: Arc<AppContext>, relay: Relay) -> eyre::Result<Arc<RelayOutbound>> {
	relay.validate(RelayEntry::QuinnOutbound)?;
	build_outbound(ctx, ValidatedRelay::Quinn(relay)).await
}

async fn dial_quinn(ctx: Arc<AppContext>, relay: Relay) -> eyre::Result<EstablishedRelay> {
	install_crypto_provider();
	let path = RelayPath::prepare(ctx, &relay).await?;
	let sni = server_name(&relay);

	let password: Arc<[u8]> = relay.password.clone();

	let reconnect = ReconnectConfig {
		enabled: relay.reconnect,
		initial_backoff: relay.reconnect_initial_backoff,
		max_backoff: relay.reconnect_max_backoff,
	};

	// The whole rustls configuration is built here, because `[tls]
	// disable_sni`, `disable_native_certs`, and `certificates` have no
	// counterpart in wind's built-in configuration. `TuicOutboundOpts` uses a
	// supplied `client_config` verbatim, so the ALPN list, the 0-RTT flag, and
	// the skip-verify branch are reproduced by `crate::tls` (see its module
	// docs and tests).
	let client_config = build_client_config(&relay).map_err(|source| match source {
		err @ (TlsConfigError::CertificateIo { .. }
		| TlsConfigError::NoCertificate { .. }
		| TlsConfigError::NoUsableCertificate { .. }) => {
			eyre::Report::new(err).wrap_err("invalid `[tls] certificates` configuration")
		}
		err => eyre::Report::new(err),
	})?;

	let transport = QuinnTransportOptions {
		idle_padding_threshold: relay.idle_padding.then_some(relay.idle_padding_threshold),
		handshake_buffer: relay.handshake_buffer,
		fast_handshake_recovery: relay.fast_handshake_recovery,
		initial_mtu: Some(relay.initial_mtu),
		min_mtu: Some(relay.min_mtu),
		gso: Some(relay.gso),
		pmtu: Some(relay.pmtu),
	};
	let peer_addr = path.peer();
	path.connect(relay.timeout, relay.disable_heartbeat, |ctx, socket_factory| async move {
		let opts = TuicOutboundOpts {
			peer_addr,
			peer_resolver: peer_resolver(&relay),
			sni,
			auth: (relay.uuid, password),
			zero_rtt_handshake: relay.zero_rtt_handshake,
			heartbeat: relay.heartbeat,
			gc_interval: relay.gc_interval,
			gc_lifetime: relay.gc_lifetime,
			skip_cert_verify: relay.skip_cert_verify,
			alpn: relay
				.alpn
				.into_iter()
				.map(|v| String::from_utf8_lossy(&v).to_string())
				.collect(),
			reconnect,
			client_config: Some(Arc::new(client_config)),
			congestion_control: relay.congestion_control,
			max_concurrent_bi_streams: None,
			max_concurrent_uni_streams: None,
			send_window: Some(relay.send_window),
			stream_receive_window: Some(u64::from(relay.receive_window)),
			max_idle_time: Some(relay.max_idle_time),
			udp_relay_mode: relay.udp_relay_mode,
			socket_factory,
			socket_wrapper: None,
			crypto_wrapper: None,
		};
		let outbound = match crate::config::default_connection_window(relay.receive_window.into()) {
			Some(window) => {
				TuicOutbound::new_with_connection_window(ctx, opts, transport, relay.early_auth, window.into()).await?
			}
			None => TuicOutbound::new_with_transport_and_auth(ctx, opts, transport, relay.early_auth).await?,
		};
		Ok(ConnectedRelay::Quinn(Box::new(outbound)))
	})
	.await
}

/// Build a `wind-tuic` quiche-backend outbound.
///
/// The quiche client consumes the `backend.quiche` transport tuning plus the
/// shared `[tls]`/relay fields. `[tls] disable_sni`, `[tls]
/// disable_native_certs`, and the `[tls] certificates` list have no counterpart
/// in the quiche TLS settings, so configuration validation rejects them.
#[cfg(not(target_arch = "loongarch64"))]
async fn dial_quiche(ctx: Arc<AppContext>, relay: Relay) -> eyre::Result<EstablishedRelay> {
	let path = RelayPath::prepare(ctx, &relay).await?;
	connect_quiche(path, relay).await
}

#[cfg(not(target_arch = "loongarch64"))]
async fn connect_quiche(path: RelayPath, relay: Relay) -> eyre::Result<EstablishedRelay> {
	use wind_tuic::quiche::{
		ConnectionOpts, ReconnectConfig as QuicheReconnect, TuicheOutboundOpts, UdpRelayMode as QuicheUdpRelayMode,
	};

	use crate::utils::UdpRelayMode;

	let sni = server_name(&relay);

	let connection = ConnectionOpts {
		udp_relay_mode: match relay.udp_relay_mode {
			UdpRelayMode::Native => QuicheUdpRelayMode::Datagram,
			UdpRelayMode::Quic => QuicheUdpRelayMode::Stream,
		},
		enable_0rtt: relay.zero_rtt_handshake || relay.quiche.zero_rtt,
		..relay.quiche.connection_opts()
	};

	let opts = TuicheOutboundOpts {
		ech_config_list: relay
			.ech_config_list
			.as_ref()
			.map(std::fs::read)
			.transpose()
			.wrap_err("read ECHConfigList")?,
		peer_addr: path.peer(),
		sni,
		auth: (relay.uuid, relay.password.clone()),
		verify_certificate: !relay.skip_cert_verify,
		alpn: relay.alpn.clone(),
		heartbeat: relay.heartbeat,
		gc_interval: relay.gc_interval,
		gc_lifetime: relay.gc_lifetime,
		reconnect: QuicheReconnect {
			enabled: relay.reconnect,
			initial_backoff: relay.reconnect_initial_backoff,
			max_backoff: relay.reconnect_max_backoff,
		},
		connection,
	};

	path.connect(relay.timeout, relay.disable_heartbeat, |ctx, socket_factory| async move {
		let outbound =
			TuicheOutbound::new_with_peer_resolver(ctx, opts, socket_factory, relay.prefer_post_quantum, peer_resolver(&relay))
				.await?;
		Ok(ConnectedRelay::Quiche(Box::new(outbound)))
	})
	.await
}

/// Holds every forwarding socket across relay setup. A failed bind or a
/// cancelled setup drops the sockets together; registration transfers ownership.
struct BoundForwarders {
	tcp: Vec<TunnelTcpInbound>,
	udp: Vec<TunnelUdpInbound>,
}

impl BoundForwarders {
	fn bind(tcp: Vec<TcpForward>, udp: Vec<UdpForward>, ctx: &AppContext) -> eyre::Result<Self> {
		let mut tcp_inbounds = Vec::new();
		for entry in tcp {
			let listen = entry.listen;
			let inbound = TunnelTcpInbound::bind(listen, entry.remote, ctx.child_token())
				.wrap_err_with(|| format!("failed to bind the TCP forward listener {listen}"))?;
			tcp_inbounds.push(inbound);
		}
		let mut udp_inbounds = Vec::new();
		for entry in udp {
			let listen = entry.listen;
			let inbound = TunnelUdpInbound::new(listen, entry.remote, entry.timeout, ctx.child_token())
				.wrap_err_with(|| format!("failed to bind the UDP forward listener {listen}"))?;
			udp_inbounds.push(inbound);
		}
		Ok(Self {
			tcp: tcp_inbounds,
			udp: udp_inbounds,
		})
	}

	fn register(self, app: &mut Startup<ClientRouter, impl Outbound, impl wind_core::TcpSniffer>) {
		for inbound in self.tcp {
			app.add_inbound_with_outbound(RELAY_TAG, move |_, _| inbound);
		}

		for inbound in self.udp {
			app.add_inbound_with_outbound(RELAY_TAG, move |_, _| inbound);
		}
	}
}

/// Wind framework plugin that wires a TUIC client's full runtime.
pub struct TuicClientPlugin {
	cfg: eyre::Result<RuntimeConfig>,
	bound_addr: Option<watch::Sender<Option<SocketAddr>>>,
}

impl TuicClientPlugin {
	pub fn new(cfg: crate::Config) -> Self {
		Self::from_runtime(cfg.into_runtime())
	}

	pub(crate) fn from_runtime(cfg: eyre::Result<RuntimeConfig>) -> Self {
		Self { cfg, bound_addr: None }
	}

	/// Report the actually-bound SOCKS5 address (OS-assigned when
	/// `local.server` binds to port 0) through this watch channel.
	pub fn with_bound_addr(mut self, tx: watch::Sender<Option<SocketAddr>>) -> Self {
		self.bound_addr = Some(tx);
		self
	}

	async fn register<O: Outbound, F: Future<Output = eyre::Result<Arc<O>>>>(
		self,
		app: &mut Startup<ClientRouter, O, wind_sniff::TlsSniffer>,
		build: impl FnOnce(Arc<AppContext>, ValidatedRelay) -> F,
	) -> eyre::Result<()> {
		let RuntimeConfig {
			sniffer,
			local,
			credentials,
			relay,
			..
		} = self.cfg?;
		let authenticator = credentials.map(|(username, password)| {
			Arc::new(wind_socks::StaticUserPass::new(username, password)) as Arc<dyn wind_socks::UserPassAuthenticator>
		});
		let ctx = app.context();
		let sniffer = sniffer.build()?;
		let forwarders = BoundForwarders::bind(local.tcp_forward, local.udp_forward, &ctx)?;
		let handler = build(ctx, relay).await?;

		app.add_outbound(RELAY_TAG, handler)?;
		app.set_router(ClientRouter);
		app.set_sniffer(sniffer);

		let listen_addr = local.server;
		let bound_addr = self.bound_addr;

		app.add_inbound_with_outbound(RELAY_TAG, move |hooks: InboundHooks, ctx: Arc<AppContext>| {
			let opts = SocksInboundOpt {
				listen_addr,
				public_addr: None,
				authenticator,
				skip_auth: false,
				allow_udp: true,
				inbound_tag: "socks-local".into(),
				hooks,
				bound_addr,
			};
			SocksInbound::new(opts, ctx.child_token()).with_socket_options(local.dual_stack, local.max_packet_size)
		});

		forwarders.register(app);
		Ok(())
	}
}

async fn setup_relay(ctx: Arc<AppContext>, relay: ValidatedRelay) -> eyre::Result<Arc<RelayOutbound>> {
	let settings = relay.settings();
	if settings.lazy {
		// Only new traffic can retry a failed dial. With retries disabled,
		// the caller polls this setup inside Wind's one-shot factory.
		return if settings.reconnect {
			Ok(RelayOutbound::deferred(ctx, relay))
		} else {
			build_outbound(ctx, relay).await
		};
	}
	let server = format!("{}:{}", settings.server.0, settings.server.1);
	build_outbound(ctx, relay)
		.await
		.wrap_err_with(|| format!("TUIC outbound setup failed in eager mode (`relay.lazy = false`, server {server})"))
}

/// The standalone app can register the relay itself, without the public
/// enum or a second initialization lock around a retryable first dial.
pub(crate) struct StandaloneClient(pub TuicClientPlugin);

impl Plugin<ClientRouter, RelayOutbound, wind_sniff::TlsSniffer> for StandaloneClient {
	async fn build(self, app: &mut Startup<ClientRouter, RelayOutbound, wind_sniff::TlsSniffer>) -> eyre::Result<()> {
		self.0.register(app, setup_relay).await
	}
}

impl Plugin<ClientRouter, ClientOutbound, wind_sniff::TlsSniffer> for TuicClientPlugin {
	async fn build(self, app: &mut Startup<ClientRouter, ClientOutbound, wind_sniff::TlsSniffer>) -> eyre::Result<()> {
		// Other plugins can inspect the configured variant via Startup::outbound.
		self.register(app, |ctx, relay| async move {
			Ok(Arc::new(if relay.settings().lazy {
				ClientOutbound::Lazy(LazyOutbound::new(Box::pin(setup_relay(ctx, relay))))
			} else {
				ClientOutbound::Eager(setup_relay(ctx, relay).await?)
			}))
		})
		.await
	}
}

#[cfg(test)]
mod tests {
	use std::time::Duration;

	use wind_core::{App, AppHandle};

	use super::*;
	use crate::config::{BackendMode, UdpForward};

	#[tokio::test]
	async fn embedded_plugin_exports_the_lazy_default_to_other_plugins() -> eyre::Result<()> {
		struct Consumer;
		impl<Sn: wind_core::TcpSniffer> Plugin<ClientRouter, ClientOutbound, Sn> for Consumer {
			async fn build(self, app: &mut Startup<ClientRouter, ClientOutbound, Sn>) -> eyre::Result<()> {
				eyre::ensure!(matches!(
					app.outbound("default").map(Arc::as_ref),
					Some(ClientOutbound::Lazy(_))
				));
				Ok(())
			}
		}

		let mut cfg = crate::Config::default();
		cfg.local.server = "127.0.0.1:0".parse()?;
		let app = App::default().add_plugin(TuicClientPlugin::new(cfg)).add_plugin(Consumer);
		let cancel = tokio_util::sync::CancellationToken::new();
		tokio::time::timeout(
			Duration::from_secs(5),
			app.run_until_with_ready(cancel.cancelled(), || cancel.cancel()),
		)
		.await?
	}

	#[tokio::test]
	async fn concurrent_first_requests_share_failure_and_shutdown_interrupts_backoff() -> eyre::Result<()> {
		let silent = std::net::UdpSocket::bind("127.0.0.1:0")?;
		let owner = AppHandle::new();
		let relay = Relay {
			server: ("127.0.0.1".into(), silent.local_addr()?.port()),
			timeout: Duration::from_millis(100),
			reconnect_initial_backoff: Duration::from_secs(30),
			skip_cert_verify: true,
			..Default::default()
		};
		let cfg = crate::Config {
			relay,
			..Default::default()
		}
		.into_runtime()?;
		let outbound = RelayOutbound::deferred(owner.context(), cfg.relay);
		tokio::time::timeout(Duration::from_secs(5), async {
			let (first, second) = tokio::join!(outbound.connection(), outbound.connection());
			for result in [first, second] {
				let error = result.err().ok_or_else(|| eyre::eyre!("silent relay connected"))?;
				assert!(error.to_string().contains("timed out"), "{error:#}");
			}
			let mut retry = Box::pin(outbound.connection());
			tokio::select! {
				biased;
				_ = &mut retry => eyre::bail!("retry did not wait for backoff"),
				_ = tokio::task::yield_now() => owner.cancel(),
			}
			let error = retry.await.err().ok_or_else(|| eyre::eyre!("cancelled retry succeeded"))?;
			assert!(error.to_string().contains("cancelled"), "{error:#}");
			Ok(())
		})
		.await?
	}

	#[tokio::test]
	async fn local_tls_configuration_failure_does_not_schedule_redial() -> eyre::Result<()> {
		let owner = AppHandle::new();
		let mut setup = FirstDial {
			ctx: owner.context(),
			relay: eager_config_that_cannot_be_set_up().into_runtime()?.relay,
			failure: None,
		};
		let error = setup
			.attempt(Instant::now())
			.await
			.err()
			.ok_or_else(|| eyre::eyre!("invalid CA accepted"))?;
		assert!(error.is::<TlsConfigError>());
		assert!(matches!(setup.failure, Some(DialFailure { retry_after: None, .. })));
		owner.cancel();
		Ok(())
	}

	#[tokio::test]
	async fn explicit_quinn_builder_preserves_validation_diagnostics() -> eyre::Result<()> {
		let owner = AppHandle::new();
		for (relay, expected) in [
			(
				Relay {
					early_auth: true,
					..Default::default()
				},
				"early_auth requires zero_rtt_handshake = true",
			),
			(
				Relay {
					idle_padding: true,
					idle_padding_threshold: Duration::ZERO,
					..Default::default()
				},
				"idle_padding requires a positive idle_padding_threshold",
			),
		] {
			let error = build_quinn_outbound(owner.context(), relay)
				.await
				.err()
				.ok_or_else(|| eyre::eyre!("accepted invalid Quinn options"))?;
			assert_eq!(error.to_string(), expected);
		}
		Ok(())
	}

	#[tokio::test]
	async fn invalid_socket_and_transport_options_reach_the_backend() -> eyre::Result<()> {
		let mut cfg = crate::Config::default();
		cfg.local.server = "127.0.0.1:0".parse()?;
		cfg.local.max_packet_size = 0;
		assert!(crate::run(cfg).await.is_err());
		let relay = Relay {
			server: ("127.0.0.1".into(), 4433),
			skip_cert_verify: true,
			min_mtu: 1,
			..Default::default()
		};
		let owner = AppHandle::new();
		let ctx = owner.context();
		let error = build_quinn_outbound(ctx.clone(), relay)
			.await
			.err()
			.ok_or_else(|| eyre::eyre!("accepted invalid MTU"))?;
		owner.cancel();
		assert!(error.to_string().contains("MTU"), "{error:#}");
		Ok(())
	}

	#[tokio::test]
	async fn dns_preference_and_reconnect_resolver_are_wired() -> eyre::Result<()> {
		let mut relay = Relay {
			server: ("localhost".into(), 4433),
			..Default::default()
		};
		for (prefer, ipv4) in [
			(crate::utils::StackPrefer::V4only, true),
			(crate::utils::StackPrefer::V6only, false),
		] {
			relay.ipstack_prefer = prefer;
			let address = resolve_peer(&relay).await?;
			assert_eq!(address.is_ipv4(), ipv4);
			let resolver = peer_resolver(&relay).ok_or_else(|| eyre::eyre!("missing reconnect resolver"))?;
			for _ in 0..2 {
				let resolved = resolver().await.map_err(eyre::Report::msg)?;
				assert_eq!(resolved.is_ipv4(), ipv4);
				assert_eq!(resolved.port(), 4433);
			}
		}
		relay.ip = Some("127.0.0.2".parse()?);
		assert_eq!(
			resolve_peer(&relay).await?.ip(),
			relay.ip.ok_or_else(|| eyre::eyre!("missing ip"))?
		);
		assert!(peer_resolver(&relay).is_none());
		relay.ip = None;
		relay.proxy = Some(Default::default());
		assert!(peer_resolver(&relay).is_none());
		relay.proxy = None;
		relay.sni = Some("localhost".into());
		for literal in ["127.0.0.1", "::1", "[::1]"] {
			relay.server.0 = literal.into();
			assert!(peer_resolver(&relay).is_none());
		}
		Ok(())
	}

	#[cfg(not(target_arch = "loongarch64"))]
	#[tokio::test]
	async fn quiche_reconnect_resolves_the_relay_after_the_prepared_first_dial() -> eyre::Result<()> {
		async fn accept(server: &quinn::Endpoint) -> eyre::Result<quinn::Connection> {
			let conn = server.accept().await.ok_or_else(|| eyre::eyre!("listener closed"))?.await?;
			let auth = conn.accept_uni().await?.read_to_end(50).await?;
			eyre::ensure!(auth.len() == 50 && auth.starts_with(&[5, 0]), "expected Authenticate");
			Ok(conn)
		}

		install_crypto_provider();
		let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
		let mut tls = rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(
			vec![cert.cert.der().clone()],
			rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
		)?;
		tls.alpn_protocols = vec![b"h3".to_vec()];
		let config = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls)?));
		let first = quinn::Endpoint::server(config.clone(), "127.0.0.1:0".parse()?)?;
		let second = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
		let owner = AppHandle::new();
		// Supply a distinct initial peer so a missing resolver cannot pass by redialing the same socket.
		let path = RelayPath::Direct {
			ctx: owner.context(),
			peer: first.local_addr()?,
		};
		let relay = Relay {
			backend_mode: BackendMode::Quiche,
			server: ("localhost".into(), second.local_addr()?.port()),
			ipstack_prefer: crate::utils::StackPrefer::V4only,
			sni: Some("tls.invalid".into()),
			skip_cert_verify: true,
			..Default::default()
		};
		let result = tokio::time::timeout(Duration::from_secs(10), async {
			let (_client, original) = tokio::try_join!(connect_quiche(path, relay), accept(&first))?;
			original.close(0u32.into(), b"rotate");
			tokio::select! {
				_ = first.accept() => eyre::bail!("redial reused the initial peer"),
				result = accept(&second) => { result?; }
			}
			eyre::Ok(())
		})
		.await;
		owner.cancel();
		tokio::time::timeout(Duration::from_secs(5), owner.wait()).await?;
		result?
	}

	#[tokio::test]
	async fn dropping_proxied_handshake_releases_the_chain_without_cancelling_the_parent() -> eyre::Result<()> {
		let owner = AppHandle::new();
		let ctx = owner.context();
		let relay = Relay {
			proxy: Some(Default::default()),
			..Default::default()
		};
		let path = RelayPath::prepare(ctx.clone(), &relay).await?;
		let (started, observed) = tokio::sync::oneshot::channel();
		let limit = Duration::from_secs(5);
		let mut handshake = Box::pin(path.connect(limit, false, |ctx, factory| async move {
			assert!(factory.is_some());
			let _ = started.send(ctx.child_token());
			std::future::pending().await
		}));
		let child = tokio::time::timeout(limit, async {
			tokio::select! {
				result = observed => Ok(result?),
				_ = &mut handshake => Err(eyre::eyre!("handshake ended before cancellation")),
			}
		})
		.await??;
		drop(handshake);
		tokio::time::timeout(limit, child.cancelled()).await?;

		tokio::time::timeout(limit, owner.wait()).await?;
		assert!(!ctx.is_cancelled());
		Ok(())
	}

	#[tokio::test]
	async fn partial_local_credentials_fail_before_binding() -> eyre::Result<()> {
		for username_only in [true, false] {
			let mut cfg = crate::Config::default();
			cfg.local.server = "127.0.0.1:0".parse()?;
			if username_only {
				cfg.local.username = Some(b"test".to_vec());
			} else {
				cfg.local.password = Some(b"test".to_vec());
			}
			let error = crate::run(cfg)
				.await
				.err()
				.ok_or_else(|| eyre::eyre!("accepted partial credentials"))?;
			assert!(error.to_string().contains("configured together"));
		}
		Ok(())
	}

	#[tokio::test]
	async fn direct_handshake_respects_timeout() -> eyre::Result<()> {
		let backends = [
			BackendMode::Quinn,
			#[cfg(not(target_arch = "loongarch64"))]
			BackendMode::Quiche,
		];
		for backend in backends {
			let blackhole = std::net::UdpSocket::bind("127.0.0.1:0")?;
			let address = blackhole.local_addr()?;
			let relay = Relay {
				server: (address.ip().to_string(), address.port()),
				skip_cert_verify: true,
				backend_mode: backend,
				timeout: Duration::from_millis(30),
				..Default::default()
			};
			let owner = AppHandle::new();
			let ctx = owner.context();
			let cfg = crate::Config {
				relay,
				..Default::default()
			}
			.into_runtime()?;
			let result = tokio::time::timeout(Duration::from_secs(2), build_outbound(ctx.clone(), cfg.relay)).await?;
			owner.cancel();
			let error = result.err().ok_or_else(|| eyre::eyre!("blackhole connected"))?;
			assert!(error.to_string().contains("timed out"), "{error:#}");
		}
		Ok(())
	}

	/// Occupy a loopback UDP port and keep the socket open, so the address
	/// stays taken for the duration of the test.
	fn occupied_udp_addr() -> (std::net::UdpSocket, SocketAddr) {
		let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a loopback UDP socket");
		let addr = socket.local_addr().expect("read the bound address");
		(socket, addr)
	}

	/// A config that needs no relay: the QUIC connection stays lazy, so only
	/// the local inbounds are exercised.
	fn config_with_udp_forward(listen: SocketAddr) -> crate::Config {
		let mut cfg = crate::Config::default();
		cfg.local.server = "127.0.0.1:0".parse().expect("parse the SOCKS5 listen address");
		cfg.local.udp_forward.push(UdpForward {
			listen,
			remote: ("127.0.0.1".to_string(), 9),
			timeout: Duration::from_secs(60),
		});
		cfg
	}

	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn udp_forward_port_conflict_fails_the_plugin_build() {
		let (_occupied, listen) = occupied_udp_addr();

		let result = App::default()
			.add_plugin(TuicClientPlugin::new(config_with_udp_forward(listen)))
			.run()
			.await;

		let err = result.expect_err("building the plugin must fail when the UDP forward port is taken");
		let message = err.to_string();
		assert!(
			message.contains("UDP forward listener"),
			"the failure must name the UDP forward listener, got: {message}"
		);
		assert!(
			message.contains(&listen.to_string()),
			"the failure must name the conflicting address {listen}, got: {message}"
		);
	}

	/// A config in eager mode (`relay.lazy = false`) whose relay setup cannot
	/// succeed, so the outbound build has to fail.
	fn eager_config_that_cannot_be_set_up() -> crate::Config {
		let mut cfg = crate::Config::default();
		cfg.relay.lazy = false;
		cfg.relay.server = ("127.0.0.1".to_string(), 4433);
		// A `[tls] certificates` entry that does not exist: the failure happens
		// while the QUIC endpoint is being prepared, i.e. inside the eager
		// outbound build, and it is immediate rather than dependent on network
		// timing. The relay address above is only named in the error context —
		// it is never dialed, because the certificate is read first.
		cfg.relay.certificates = vec![std::path::PathBuf::from("no-such-ca-certificate.pem")];
		cfg.local.server = "127.0.0.1:0".parse().expect("parse the SOCKS5 listen address");
		cfg
	}

	/// Eager mode must surface a failed outbound build as a startup error
	/// carrying the reason. It used to `expect(...)` inside the plugin build,
	/// which unwound the build instead of telling the caller why the relay
	/// could not be set up.
	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn eager_relay_setup_failure_is_reported_as_a_startup_error() {
		let result = tokio::time::timeout(
			Duration::from_secs(30),
			App::default()
				.add_plugin(TuicClientPlugin::new(eager_config_that_cannot_be_set_up()))
				.run(),
		)
		.await
		.expect("building the plugin must not hang while the eager relay setup fails");

		let err = result.expect_err("building the plugin must fail when the eager relay connection cannot be established");
		// `Report`'s `Display` only renders the outermost context, so the
		// assertions below walk the whole chain: the context must be added
		// *without* swallowing the underlying reason.
		let message = std::iter::once(err.to_string())
			.chain(err.chain().skip(1).map(ToString::to_string))
			.collect::<Vec<_>>()
			.join(": ");
		assert!(
			message.contains("eager mode"),
			"the failure must say that the eager connection could not be set up, got: {message}"
		);
		assert!(
			message.contains("127.0.0.1:4433"),
			"the failure must name the relay address, got: {message}"
		);
		assert!(
			message.contains("no-such-ca-certificate.pem"),
			"the failure must keep the underlying reason, got: {message}"
		);
	}
}
