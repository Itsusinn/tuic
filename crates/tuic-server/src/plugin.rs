//! Wind framework [`Plugin`] for the TUIC server.
//!
//! Assembles DNS resolver, geo-database, router, outbound handlers, auth,
//! connection tracking, traffic stats, and the TUIC inbound into a single
//! composable [`App`] via [`wind_core::App`].

use std::{net::SocketAddr, sync::Arc};

use eyre::Context;
use tokio::sync::watch;
use wind_acme;
use wind_core::{ActiveConnections, App, AppContext, InboundHooks, Plugin, StaticTuicAuth, StatsCollector, utils::StackPrefer};
use wind_tuic::quinn::inbound::{TlsProvider, TuicInbound, TuicInboundOpts};

use crate::{
	Config,
	config::{CertificateSource, GeoDataConfig},
	connection_limit::PerUserConnectionLimit,
	restful::{self, ConnectionTracker},
	wind_adapter::{self, ServerInbound, TuicRouter, load_cert_from_files},
};

/// Wind framework plugin that wires a TUIC server's full runtime.
pub struct TuicServerPlugin {
	cfg: Config,
	bound_addr: Option<watch::Sender<Option<SocketAddr>>>,
	restful_bound_addr: Option<restful::RestfulAddrTx>,
}

impl TuicServerPlugin {
	pub fn new(cfg: Config) -> Self {
		Self {
			cfg,
			bound_addr: None,
			restful_bound_addr: None,
		}
	}

	/// Report the actually-bound inbound address (OS-assigned when `cfg.server`
	/// binds to port 0) through this watch channel.
	pub fn with_bound_addr(mut self, tx: watch::Sender<Option<SocketAddr>>) -> Self {
		self.bound_addr = Some(tx);
		self
	}

	/// Report the actually-bound RESTful API address (OS-assigned when
	/// `restful.addr` binds to port 0) through this watch channel, or the bind
	/// failure that keeps the management API from coming up at all.
	pub fn with_restful_bound_addr(mut self, tx: restful::RestfulAddrTx) -> Self {
		self.restful_bound_addr = Some(tx);
		self
	}
}

#[cfg(not(target_arch = "loongarch64"))]
pub(crate) fn quiche_connection_opts(cfg: &Config) -> wind_tuic::quiche::ConnectionOpts {
	let quiche = &cfg.backend.quiche;
	wind_tuic::quiche::ConnectionOpts {
		max_idle_timeout: quiche.max_idle_time,
		max_concurrent_bi_streams: quiche.max_concurrent_bi_streams,
		max_concurrent_uni_streams: quiche.max_concurrent_uni_streams,
		send_window: quiche.send_window,
		receive_window: quiche.receive_window,
		congestion_control: quiche.congestion_control.controller.into(),
		cc: wind_tuic::CongestionTuning {
			initial_cwnd_bytes: quiche.congestion_control.initial_window,
			max_outstanding_sent_packets: quiche.max_outstanding_sent_packets,
			..Default::default()
		},
		enable_0rtt: quiche.zero_rtt || cfg.zero_rtt_handshake,
		alpn: if cfg.tls.alpn.is_empty() {
			vec![b"h3".to_vec()]
		} else {
			cfg.tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
		},
		..Default::default()
	}
}

impl Plugin<TuicRouter> for TuicServerPlugin {
	async fn build(self, app: App<TuicRouter>) -> eyre::Result<App<TuicRouter>> {
		let mut cfg = self.cfg;
		if cfg.tls.ech.is_some() && cfg.backend.mode != crate::config::BackendMode::Quiche {
			eyre::bail!("tls.ech currently requires the quiche backend; rustls has no server ECH support");
		}
		cfg.validate_early_auth()?;
		eyre::ensure!(
			cfg!(wind_quinn_early_auth)
				|| (!cfg.experimental.early_auth
					&& cfg.experimental.handshake_buffer != Some(true)
					&& cfg.experimental.fast_handshake_recovery != Some(true)),
			"early_auth and handshake optimizations require a patched Wind build"
		);
		cfg.validate_outbound_rules()?;

		// DNS resolver
		let default_ip_mode = cfg.outbound.default.ip_mode.unwrap_or(StackPrefer::V4first);
		let resolver: Arc<dyn wind_core::Resolver> = match wind_dns::build(&cfg.dns)? {
			Some(hickory) => {
				tracing::info!("[dns] using {:?} resolver", cfg.dns.mode);
				Arc::new(hickory)
			}
			None => {
				tracing::info!("[dns] using system resolver");
				Arc::new(wind_core::SystemResolver::new(default_ip_mode))
			}
		};

		// Geo data (blocking io: decode + mmap), off the runtime worker threads
		// so a large database cannot stall every other task sharing them.
		let geodata = load_geodata_blocking(cfg.geodata.clone(), cfg.data_dir.clone()).await?;

		// Router
		let router = wind_adapter::TuicRouter::new(&cfg, resolver.clone(), geodata.clone())?;
		let sniffer = std::mem::take(&mut cfg.sniffer).build_with_geodata(geodata.clone())?;
		let app = app.set_router(router).set_tls_sniffer(sniffer);

		// Outbound handlers
		let stream_timeout = cfg.stream_timeout;
		let app = app.add_outbound(
			"default",
			wind_adapter::make_guarded_outbound_action(&cfg.outbound.default, resolver.clone(), stream_timeout, &cfg.security),
		);
		let mut app = app;
		for (name, rule) in std::mem::take(&mut cfg.outbound.named) {
			let handler = wind_adapter::make_guarded_outbound_action(&rule, resolver.clone(), stream_timeout, &cfg.security);
			app = app.add_outbound(name, handler);
		}

		// TUIC auth
		let app = app.set_tuic_authenticator(Arc::new(StaticTuicAuth::from_passwords(&cfg.users)));

		// Hooks: stats + connection tracking + active registry
		let stats = Arc::new(StatsCollector::new());
		let mut app = app.set_stats_collector(stats.clone());
		let maximum = cfg.restful.maximum_clients_per_user;
		if maximum > 0 {
			app = app.add_connection_hooks(Arc::new(PerUserConnectionLimit::new(maximum)));
		}

		// The management handlers read the same resources that the inbound updates.
		// The admission hook runs before the online tracker sees an authenticated user.
		let (active_for_inbound, management) = if cfg.restful.enabled {
			let active = ActiveConnections::new();
			let tracker = Arc::new(ConnectionTracker::new());
			app = app.add_connection_hooks(tracker.clone());
			let state = restful::RestfulState {
				active: Arc::new(active.clone()),
				stats: Some(stats),
				tracker: Some(tracker),
				secret: cfg.restful.secret.clone(),
				users: cfg.users.clone(),
			};
			(Some(active), Some((cfg.restful.addr, Arc::new(state))))
		} else {
			((maximum > 0).then(ActiveConnections::new), None)
		};
		let server = cfg.server;
		let auth_timeout = cfg.auth_timeout;
		let zero_rtt = cfg.zero_rtt_handshake;
		let prefer_post_quantum = cfg.security.prefer_post_quantum;
		let bound_addr = self.bound_addr;

		// Inbound factory
		match cfg.backend.mode {
			crate::config::BackendMode::Quinn => {
				let quinn = cfg.backend.quinn.clone();
				let hostname = cfg.tls.hostname.clone();
				let cert_path = cfg.tls.certificate.clone();
				let key_path = cfg.tls.private_key.clone();
				let alpn = cfg.tls.alpn.clone();
				let acme_staging = cfg.tls.acme_staging;
				let acme_email = cfg.tls.acme_email.clone();
				let masquerade_enabled = cfg.masquerade.enabled;
				let masquerade_upstream = cfg.masquerade.upstream.clone();


				let tls_provider = match cfg.tls.certificate_source() {
					CertificateSource::Acme => {
						let (resolver, _cert_rx) = wind_acme::start_acme_with_cert(
							app.context().token.child_token(),
							&hostname,
							&acme_email,
							&cfg.data_dir,
							!acme_staging,
						)
						.await
						.inspect_err(|e| {
							tracing::error!("[acme] failed to start ACME for {hostname}: {e:#}");
						})?;
						tracing::info!("[acme] certificate resolver ready for {hostname}");
						TlsProvider::Resolver(resolver)
					}
					CertificateSource::SelfSigned => {
						let (certificate, private_key) =
							generate_self_signed(&hostname).context("self-signed cert generation")?;
						TlsProvider::Files {
							certificate,
							private_key,
						}
					}
					CertificateSource::Files => {
						let (certificate, private_key) = load_cert_from_files(&cert_path, &key_path).with_context(|| {
							format!("loading TLS cert/key from {} / {}", cert_path.display(), key_path.display())
						})?;
						TlsProvider::Files {
							certificate,
							private_key,
						}
					}
				};

				app = app.add_inbound_with(move |hooks: InboundHooks, ctx: Arc<AppContext>| {
					let opts = TuicInboundOpts {
						hooks,
						active: active_for_inbound,
						listen_addr: server,
						tls: tls_provider.clone(),
						alpn,
						users: Default::default(),
						auth_timeout,
						max_idle_time: quinn.max_idle_time,
						max_concurrent_bi_streams: 512,
						max_concurrent_uni_streams: 512,
						send_window: quinn.send_window,
						receive_window: quinn.receive_window,
						zero_rtt,
						#[cfg(wind_quinn_early_auth)]
						early_auth: cfg.experimental.early_auth,
						#[cfg(wind_quinn_early_auth)]
						handshake_buffer: cfg.experimental.handshake_buffer,
						#[cfg(wind_quinn_early_auth)]
						fast_handshake_recovery: cfg.experimental.fast_handshake_recovery,
						#[cfg(wind_quinn_early_auth)]
						handshake_copy: cfg.experimental.handshake_copy,
						#[cfg(wind_quinn_early_auth)]
						handshake_copy_delay: cfg.experimental.handshake_copy_delay,
						initial_mtu: quinn.initial_mtu,
						min_mtu: quinn.min_mtu,
						gso: quinn.gso,
						congestion_control: quinn.congestion_control.controller,
						initial_window: quinn.congestion_control.initial_window,
						masquerade: masquerade_enabled.then_some(wind_tuic::server::MasqueradeConfig {
							upstream: masquerade_upstream,
						}),
						bound_addr: bound_addr.clone(),
						..Default::default()
					};
					ServerInbound::Tuic(
						TuicInbound::new(ctx, opts)
							.with_prefer_post_quantum(prefer_post_quantum)
							.with_pmtu(quinn.pmtu)
							.with_runtime_options(cfg.dual_stack, cfg.gc_interval, cfg.gc_lifetime),
					)
				});
			}
			#[cfg(target_arch = "loongarch64")]
			crate::config::BackendMode::Quiche => eyre::bail!("Quiche is unavailable on LoongArch64; set backend.mode to \"quinn\""),
			#[cfg(not(target_arch = "loongarch64"))]
			crate::config::BackendMode::Quiche => {
				use wind_tuic::quiche::TuicheInbound;

				use crate::quiche_tls::StagedQuicheTls;

				let opts = quiche_connection_opts(&cfg);
				let masquerade_enabled = cfg.masquerade.enabled;
				let masquerade_upstream = cfg.masquerade.upstream.clone();
				let users = cfg.users.clone();
				let staged = StagedQuicheTls::prepare(&cfg.tls).await?;
				let (quiche_cert_path_s, quiche_key_path_s, cert_store) = staged.activate(app.context());

				app = app.add_inbound_with(move |hooks: InboundHooks, ctx: Arc<AppContext>| {
					let cancel = ctx.token.child_token();
					ServerInbound::Tuiche(
						TuicheInbound::new(
							server,
							users,
							opts,
							quiche_cert_path_s,
							quiche_key_path_s,
							cert_store,
							cancel,
							masquerade_enabled.then_some(wind_tuic::server::MasqueradeConfig {
								upstream: masquerade_upstream,
							}),
							hooks,
							active_for_inbound,
							"tuic".into(),
							bound_addr.clone(),
						)
						.with_prefer_post_quantum(prefer_post_quantum)
						.with_auth_timeout(auth_timeout)
						.with_runtime_options(cfg.dual_stack, cfg.gc_interval, cfg.gc_lifetime),
					)
				});
			}
		}

		// RESTful API (spawned as a background task)
		if let Some((rf_addr, rf_state)) = management {
			let rf_cancel = app.context().token.child_token();
			let restful_bound_addr = self.restful_bound_addr;
			app.context().tasks.spawn(async move {
				if let Err(e) = restful::serve(rf_state, rf_addr, rf_cancel, restful_bound_addr).await {
					tracing::warn!("RESTful API server stopped: {e}");
				}
			});
		}

		Ok(app)
	}
}

// Geo-data loading (blocking)

/// Decode the configured GeoIP/GeoSite databases and open the resulting cache.
///
/// Decoding and re-serialising a full `geosite.dat`/`geoip.dat` pair is
/// CPU-bound and takes hundreds of milliseconds, so the work runs on the
/// blocking pool instead of the async runtime: `Plugin::build` is awaited from
/// a runtime worker thread, and occupying it would stall every other task
/// scheduled on that thread (including the sockets of an already-running
/// server during a config reload).
///
/// Configured databases must load successfully before any listener starts.
async fn load_geodata_blocking(
	cfg: GeoDataConfig,
	data_dir: std::path::PathBuf,
) -> eyre::Result<Option<Arc<wind_geodata::GeoData>>> {
	let (geosite_path, geoip_path) = match (cfg.geosite, cfg.geoip) {
		(None, None) => return Ok(None),
		(Some(site), Some(ip)) => (site, ip),
		_ => eyre::bail!("geodata requires both geosite and geoip paths"),
	};
	tokio::task::spawn_blocking(move || {
		let geosite_bytes =
			std::fs::read(&geosite_path).with_context(|| format!("read geosite database {}", geosite_path.display()))?;
		let geoip_bytes =
			std::fs::read(&geoip_path).with_context(|| format!("read geoip database {}", geoip_path.display()))?;
		let cache_path = data_dir.join("geodata.cache");
		let geo =
			wind_geodata::GeoData::build_and_open(&geosite_bytes, &geoip_bytes, &cache_path).context("build geodata cache")?;
		tracing::info!(
			"[geodata] loaded geosite ({}) + geoip ({})",
			geosite_path.display(),
			geoip_path.display()
		);
		Ok(Some(Arc::new(geo)))
	})
	.await
	.context("geodata loading task failed")?
}

// Self-signed cert generation

fn generate_self_signed(
	hostname: &str,
) -> eyre::Result<(
	Vec<rustls::pki_types::CertificateDer<'static>>,
	rustls::pki_types::PrivateKeyDer<'static>,
)> {
	let generated = rcgen::generate_simple_self_signed(vec![hostname.to_string()])?;
	let cert_der = rustls::pki_types::CertificateDer::from(generated.cert);
	let priv_key = rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());
	Ok((vec![cert_der], rustls::pki_types::PrivateKeyDer::Pkcs8(priv_key)))
}

/// Regression guard for the geodata load: it must not occupy the async runtime
/// worker thread the build future is polled on.
///
/// `Plugin::build` is awaited from a runtime worker thread, so decoding a large
/// GeoIP/GeoSite pair inline would stall every other task scheduled on that
/// thread. The test proves the work really ran somewhere else by capturing the
/// thread that emits the loader's success event: it must not be the thread that
/// called `load_geodata_blocking`.
#[cfg(test)]
mod geodata_load_tests {
	use std::sync::OnceLock;

	use geosite_rs::{Cidr, GeoIp, GeoIpList, GeoSiteList, encode_geoip, encode_geosite};
	use tokio::runtime::{Builder, Runtime};

	use super::*;
	use crate::config::GeoDataConfig;

	const EVENT_TARGET: &str = "tuic_server::plugin";

	/// The thread that emitted the loader's "loaded geosite" event, recorded by
	/// the process-wide capture subscriber below.
	static LOADED_ON_THREAD: OnceLock<std::thread::ThreadId> = OnceLock::new();
	static CAPTURE: OnceLock<()> = OnceLock::new();

	/// Records the thread of the geodata event without pulling in a
	/// `tracing-subscriber` dev-dependency (the capture must be global: the
	/// event is emitted from a blocking-pool thread, where a thread-local
	/// subscriber would not be visible).
	struct LoadThreadCapture;

	impl tracing::Subscriber for LoadThreadCapture {
		fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
			metadata.target() == EVENT_TARGET && metadata.fields().field("message").is_some()
		}

		fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::Id {
			tracing::Id::from_u64(1)
		}

		fn record(&self, _span: &tracing::Id, _values: &tracing::span::Record<'_>) {}

		fn record_follows_from(&self, _span: &tracing::Id, _follows: &tracing::Id) {}

		fn event(&self, event: &tracing::Event<'_>) {
			if event.metadata().level() == &tracing::Level::INFO {
				let _ = LOADED_ON_THREAD.set(std::thread::current().id());
			}
		}

		fn enter(&self, _span: &tracing::Id) {}

		fn exit(&self, _span: &tracing::Id) {}

		fn register_callsite(&self, _metadata: &'static tracing::Metadata<'static>) -> tracing::subscriber::Interest {
			tracing::subscriber::Interest::always()
		}

		fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
			Some(tracing::level_filters::LevelFilter::INFO)
		}
	}

	/// Install the capture subscriber once for the whole test binary.
	fn capture_geodata_events() {
		CAPTURE.get_or_init(|| {
			tracing::subscriber::set_global_default(LoadThreadCapture).expect("no other subscriber is installed");
		});
	}

	/// Write a synthetic GeoIP/GeoSite pair large enough that an inline decode
	/// is measurable, and return the configuration pointing at it.
	fn write_fixture(dir: &std::path::Path) -> GeoDataConfig {
		let mut entries = 40_000;
		loop {
			let geoip = GeoIpList {
				entry: vec![GeoIp {
					country_code: "CN".to_string(),
					cidr: (0..entries)
						.map(|i| Cidr {
							ip: vec![10, ((i >> 16) & 0xff) as u8, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8],
							prefix: 32,
						})
						.collect(),
					..Default::default()
				}],
			};
			let geosite = GeoSiteList { entry: vec![] };
			let geosite_path = dir.join(format!("geosite-{entries}.dat"));
			let geoip_path = dir.join(format!("geoip-{entries}.dat"));
			std::fs::write(&geosite_path, encode_geosite(geosite)).unwrap();
			std::fs::write(&geoip_path, encode_geoip(geoip)).unwrap();

			let cfg = GeoDataConfig {
				geosite: Some(geosite_path),
				geoip: Some(geoip_path),
			};
			let decode = std::time::Instant::now();
			let loaded = load_geodata_inline(&cfg, dir);
			if decode.elapsed() >= std::time::Duration::from_millis(300) || entries >= 640_000 {
				assert!(loaded, "the synthetic database must load at all");
				return cfg;
			}
			entries *= 2;
		}
	}

	/// One inline decode, used only to size the fixture. It never runs on a
	/// runtime.
	fn load_geodata_inline(cfg: &GeoDataConfig, cache_dir: &std::path::Path) -> bool {
		let geosite = std::fs::read(cfg.geosite.as_ref().unwrap()).unwrap();
		let geoip = std::fs::read(cfg.geoip.as_ref().unwrap()).unwrap();
		wind_geodata::GeoData::build_and_open(&geosite, &geoip, &cache_dir.join("sizing.cache")).is_ok()
	}

	fn current_thread_runtime() -> Runtime {
		Builder::new_current_thread().enable_all().build().unwrap()
	}

	#[tokio::test]
	async fn configured_geodata_failures_are_fatal() -> eyre::Result<()> {
		let dir = tempfile::tempdir()?;
		let missing = dir.path().join("missing.dat");
		assert!(
			load_geodata_blocking(GeoDataConfig::default(), dir.path().into())
				.await?
				.is_none()
		);
		for cfg in [
			GeoDataConfig {
				geosite: Some(missing.clone()),
				geoip: None,
			},
			GeoDataConfig {
				geosite: Some(missing.clone()),
				geoip: Some(missing.clone()),
			},
		] {
			assert!(load_geodata_blocking(cfg, dir.path().into()).await.is_err());
		}
		std::fs::write(&missing, [255, 255])?;
		assert!(
			load_geodata_blocking(
				GeoDataConfig {
					geosite: Some(missing.clone()),
					geoip: Some(missing)
				},
				dir.path().into()
			)
			.await
			.is_err()
		);
		Ok(())
	}

	#[test]
	fn geodata_is_decoded_off_the_runtime_thread() {
		capture_geodata_events();
		let dir = tempfile::tempdir().unwrap();
		let cache_dir = dir.path().to_path_buf();
		let cfg = write_fixture(&cache_dir);

		// A current-thread runtime is the strictest case: the build future and
		// every other task share exactly one thread, and an inline decode would
		// hold it for the whole size of the database.
		let (geodata, caller_thread) = current_thread_runtime().block_on(async move {
			let caller_thread = std::thread::current().id();
			let loaded = tokio::time::timeout(std::time::Duration::from_secs(60), load_geodata_blocking(cfg, cache_dir))
				.await
				.expect("loading the geodata must not run forever");
			(loaded, caller_thread)
		});

		let geodata = geodata
			.expect("the loader must succeed")
			.expect("the fixture geodata must load through the async loader");
		assert!(geodata.geoip_lookup()("CN", "10.0.0.1".parse().unwrap()));
		assert!(
			dir.path().join("geodata.cache").is_file(),
			"the loader must publish its cache in the configured data dir"
		);

		let decode_thread = LOADED_ON_THREAD
			.get()
			.expect("the loader must report the databases it loaded");
		assert_ne!(
			*decode_thread, caller_thread,
			"the geodata must be decoded on a blocking thread, not on the runtime thread that awaits the build future"
		);
	}
}
