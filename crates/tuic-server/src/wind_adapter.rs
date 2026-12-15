//! Wind framework adapter for tuic-server
//!
//! This module provides:
//!
//! * [`TuicRouter`] – implements `wind_core::Router`.
//! * [`ServerInbound`] – QUIC listener wrapper (quinn / quiche).
//! * [`load_cert_from_files`] – TLS certificate loading.
//! * [`make_outbound_action`] – factory for named outbound handlers.

use std::{
	net::{Ipv4Addr, Ipv6Addr},
	sync::Arc,
	time::Duration,
};

use eyre::WrapErr;
use wind_acl::AclEngine;
use wind_base::{
	direct::{DirectOutbound, DirectOutboundOpts},
	load_balance::{LoadBalanceOpts, LoadBalanceOutbound, LoadBalanceStrategy, Node},
	resolve::resolve_target,
};
use wind_core::{
	AbstractInbound, InboundStart, Outbound, Resolver, RouteDecision, RouteRequest, RoutedFlow, Router, SessionDispatch,
	rule::Rule,
	tcp::AbstractTcpStream,
	udp::{DatagramReceiver, UdpStream},
};
use wind_geodata::GeoData;
use wind_socks::action::{SocksOutbound, SocksOutboundOpts};

use crate::{
	config::{OutboundRule, SecurityConfig},
	destination_guard::{GuardedOutbound, check_destination},
	legacy::acl_to_rules,
};

/// Inbound QUIC listener selected by `backend.mode`.
///
/// One instance is built per inbound during plugin setup and then owned by the
/// runtime for the process lifetime, so the enum is never held in bulk. The
/// stack-size difference between the two backends does not justify the
/// indirection `clippy::large_enum_variant` proposes, and boxing a variant
/// would change this public enum's variant types without an ownership benefit.
#[allow(clippy::large_enum_variant)]
pub enum ServerInbound {
	Tuic(wind_tuic::quinn::inbound::TuicInbound),
	#[cfg(not(target_arch = "loongarch64"))]
	Tuiche(wind_tuic::quiche::TuicheInbound),
}

impl AbstractInbound for ServerInbound {
	async fn listen<D: SessionDispatch>(&self, cb: InboundStart<D>) -> eyre::Result<()> {
		match self {
			ServerInbound::Tuic(inbound) => inbound.listen(cb).await,
			#[cfg(not(target_arch = "loongarch64"))]
			ServerInbound::Tuiche(inbound) => inbound.listen(cb).await,
		}
	}
}

/// Build an [`Outbound`] for a single configured outbound rule.
///
/// Server registration uses [`make_guarded_outbound_action`] to also apply the
/// configured destination restrictions.
///
/// When `bind_ipv4` + `bind_ipv6` together contain **more than one** address
/// (and `kind == "direct"`), the addresses are wrapped in a
/// [`LoadBalanceOutbound`] with round-robin strategy so connections are
/// distributed across the available source IPs.
pub fn make_outbound_action<R: Resolver>(
	rule: &OutboundRule,
	resolver: Arc<R>,
	stream_timeout: Duration,
) -> Arc<ServerOutbound<R>> {
	match rule.kind.as_str() {
		"socks5" => Arc::new(ServerOutbound::Socks(SocksOutbound::new(SocksOutboundOpts {
			addr: rule.addr.clone().unwrap_or_default(),
			username: rule.username.clone(),
			password: rule.password.clone(),
			allow_udp: rule.allow_udp,
			stream_timeout,
			tcp_keepalive: Some(wind_core::tcp::TcpKeepalive::default()),
		}))),
		"direct" => build_direct_or_lb(rule, resolver, stream_timeout),
		other => Arc::new(ServerOutbound::Invalid(other.to_owned())),
	}
}

pub enum ServerOutbound<R> {
	Direct(Node<DirectOutbound<R>>),
	Socks(SocksOutbound),
	// Fail closed even for callers bypassing config validation.
	Invalid(String),
}

impl<R: Resolver> Outbound for ServerOutbound<R> {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, stream: S) -> eyre::Result<()> {
		match self {
			Self::Direct(out) => out.handle_tcp(ctx, stream).await,
			Self::Socks(out) => out.handle_tcp(ctx, stream).await,
			Self::Invalid(kind) => eyre::bail!("unknown outbound type {kind:?}"),
		}
	}

	async fn handle_udp<D: DatagramReceiver>(&self, ctx: RoutedFlow, stream: UdpStream<D>) -> eyre::Result<()> {
		match self {
			Self::Direct(out) => out.handle_udp(ctx, stream).await,
			Self::Socks(out) => out.handle_udp(ctx, stream).await,
			Self::Invalid(kind) => eyre::bail!("unknown outbound type {kind:?}"),
		}
	}
}

/// Build an outbound that enforces server restrictions on the address actually
/// used for TCP and on every UDP packet, including later session destinations.
/// Routing still sees the original domain name before this boundary.
pub fn make_guarded_outbound_action<R: Resolver>(
	rule: &OutboundRule,
	resolver: Arc<R>,
	stream_timeout: Duration,
	restrictions: &SecurityConfig,
) -> Arc<GuardedOutbound<R, ServerOutbound<R>>> {
	let inner = make_outbound_action(rule, resolver.clone(), stream_timeout);

	Arc::new(GuardedOutbound {
		inner,
		resolver,
		// SOCKS5 has no local IP preference; enable local DNS only when the
		// destination restrictions require a checked address for the proxy.
		ip_mode: if rule.kind == "socks5" { None } else { rule.ip_mode },
		restrictions: restrictions.clone(),
	})
}

/// Build either a single [`DirectOutbound`] or a [`LoadBalanceOutbound`]
/// wrapping the cartesian product of `bind_ipv4 × bind_ipv6`.
///
/// When both families have entries, each pair `(v4, v6)` becomes one
/// `DirectOutbound` so that every outbound can bind correctly regardless of
/// the target's address family.  When only one family has entries (or none),
/// the behaviour degrades to a flat list.
fn build_direct_or_lb<R: Resolver>(rule: &OutboundRule, resolver: Arc<R>, stream_timeout: Duration) -> Arc<ServerOutbound<R>> {
	// Build the domain for each address family.  An empty family
	// contributes a single [None] so the cartesian product still includes
	// the other family's addresses.
	let v4_opts: Vec<Option<Ipv4Addr>> = if rule.bind_ipv4.is_empty() {
		vec![None]
	} else {
		rule.bind_ipv4.iter().copied().map(Some).collect()
	};
	let v6_opts: Vec<Option<Ipv6Addr>> = if rule.bind_ipv6.is_empty() {
		vec![None]
	} else {
		rule.bind_ipv6.iter().copied().map(Some).collect()
	};

	let total = v4_opts.len() * v6_opts.len();

	if total <= 1 {
		// Zero or one combination — single DirectOutbound (existing behaviour).
		return Arc::new(ServerOutbound::Direct(Node::Leaf(Arc::new(DirectOutbound::new(
			make_direct_opts(
				rule,
				stream_timeout,
				v4_opts.first().copied().flatten(),
				v6_opts.first().copied().flatten(),
			),
			resolver,
		)))));
	}

	// Cartesian product: each (v4, v6) pair → one DirectOutbound.
	let proxies: Vec<_> = v4_opts
		.iter()
		.flat_map(|v4| v6_opts.iter().map(move |v6| (*v4, *v6)))
		.map(|(v4, v6)| {
			Node::Leaf(Arc::new(DirectOutbound::new(
				make_direct_opts(rule, stream_timeout, v4, v6),
				resolver.clone(),
			)))
		})
		.collect();

	let lb_opts = LoadBalanceOpts {
		strategy: LoadBalanceStrategy::RoundRobin,
		url: "https://cp.cloudflare.com/".into(),
		interval: Duration::from_secs(30),
		lazy: true,
	};

	tracing::info!(
		proxy_count = proxies.len(),
		"creating load-balance outbound for multiple bind addresses"
	);

	Arc::new(ServerOutbound::Direct(Node::Group(Arc::new(LoadBalanceOutbound::new(
		lb_opts, proxies,
	)))))
}

/// Construct [`DirectOutboundOpts`] from the shared rule fields + resolved
/// bind addresses.
fn make_direct_opts(
	rule: &OutboundRule,
	stream_timeout: Duration,
	bind_ipv4: Option<Ipv4Addr>,
	bind_ipv6: Option<Ipv6Addr>,
) -> DirectOutboundOpts {
	DirectOutboundOpts {
		bind_ipv4,
		bind_ipv6,
		bind_device: rule.bind_device.clone(),
		stream_timeout,
		tcp_keepalive: Some(wind_core::tcp::TcpKeepalive::default()),
		ip_mode: rule.ip_mode,
		routing_mark: rule.routing_mark,
		tfo: rule.tfo.unwrap_or(false),
		mptcp: false,
	}
}

pub struct TuicRouter<R = ServerResolver> {
	security: SecurityConfig,
	resolver: Arc<R>,
	acl_engine: Option<AclEngine<R>>,
}

impl<R: Resolver> TuicRouter<R> {
	pub fn new(cfg: &crate::Config, resolver: Arc<R>, geodata: Option<Arc<GeoData>>) -> eyre::Result<Self> {
		let converted = acl_to_rules(&cfg.acl)?;
		// The configuration layer already parses every entry into a `Rule`,
		// but render it back to text and re-parse so this router accepts
		// exactly the strings the rule grammar defines. `Display` and the
		// parser share one positional grammar, so the round trip is lossless
		// for every rule `Rule::parse` accepted (see
		// `explicit_rules_survive_the_display_parse_round_trip`). A failure
		// here means the rule grammar and its renderer disagree, which must
		// stop startup with a diagnostic instead of panicking on a runtime
		// thread.
		let explicit: Vec<Rule> = cfg
			.rules
			.iter()
			.map(|r| {
				let line = r.to_string();
				Rule::parse(&line).wrap_err_with(|| format!("configured routing rule {line:?} cannot be re-parsed"))
			})
			.collect::<eyre::Result<_>>()?;
		let all_rules: Vec<Rule> = converted.into_iter().chain(explicit).collect();

		let acl_engine = if all_rules.is_empty() {
			None
		} else {
			if !cfg.acl.is_empty() {
				tracing::info!("[router] converted {} legacy ACL rule(s) to Metacubex format", cfg.acl.len());
			}
			// IP rules may need DNS even when destination restrictions are disabled.
			let mut builder = AclEngine::builder("default").resolver(resolver.clone()).rules(all_rules);
			if let Some(gd) = geodata {
				builder = builder.geodata(gd);
			}
			Some(builder.build()?)
		};

		Ok(Self {
			security: cfg.security.clone(),
			resolver,
			acl_engine,
		})
	}
}

pub enum ServerResolver {
	System(wind_core::SystemResolver),
	Hickory(Box<wind_dns::HickoryResolver>),
}

impl Resolver for ServerResolver {
	async fn resolve(&self, host: &str) -> eyre::Result<std::net::IpAddr> {
		match self {
			Self::System(r) => r.resolve(host).await,
			Self::Hickory(r) => r.resolve(host).await,
		}
	}

	async fn resolve_all(&self, host: &str) -> eyre::Result<Vec<std::net::IpAddr>> {
		match self {
			Self::System(r) => r.resolve_all(host).await,
			Self::Hickory(r) => r.resolve_all(host).await,
		}
	}
}

impl<R: Resolver> Router for TuicRouter<R> {
	#[tracing::instrument(name = "route", skip_all, fields(target = %request.context().target, proto = if request.context().is_tcp() { "tcp" } else { "udp" }))]
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		let ctx = request.context();
		let need_resolve = self.security.drop_loopback || self.security.drop_private;

		if need_resolve {
			let resolved = resolve_target(&ctx.target, self.resolver.as_ref()).await?;
			if let Err(error) = check_destination(resolved, &self.security) {
				tracing::debug!(resolved = %resolved, %error, "dropping connection");
				return Ok(RouteDecision::reject(error.to_string()));
			}
		}

		if let Some(acl_engine) = &self.acl_engine {
			return acl_engine.route(request).await;
		}

		Ok(RouteDecision::forward("default"))
	}
}

/// Load TLS certificate and private key from PEM files.
///
/// Both files must actually contain PEM material. `rustls_pemfile` skips bytes
/// it does not recognize, so a DER-only or mistyped certificate file would
/// otherwise yield an empty chain that only fails later — inside the TLS
/// builder, with an error that no longer names the file.
pub fn load_cert_from_files(
	cert_path: &std::path::Path,
	key_path: &std::path::Path,
) -> eyre::Result<(
	Vec<rustls::pki_types::CertificateDer<'static>>,
	rustls::pki_types::PrivateKeyDer<'static>,
)> {
	let cert_data = std::fs::read(cert_path)?;
	let key_data = std::fs::read(key_path)?;
	let certs = rustls_pemfile::certs(&mut cert_data.as_slice())
		.collect::<Result<Vec<_>, _>>()
		.wrap_err_with(|| format!("parse PEM certificates from {}", cert_path.display()))?;
	if certs.is_empty() {
		eyre::bail!(
			"no PEM certificate found in {}; `tls.certificate` must be a PEM file holding the certificate chain",
			cert_path.display()
		);
	}
	let key = rustls_pemfile::private_key(&mut key_data.as_slice())
		.wrap_err_with(|| format!("parse the PEM private key from {}", key_path.display()))?
		.ok_or_else(|| eyre::eyre!("no PEM private key found in {}", key_path.display()))?;
	Ok((certs, key))
}

#[cfg(test)]
mod tests {
	use std::net::IpAddr;

	use tempfile::tempdir;
	use wind_core::utils::StackPrefer;

	use super::*;

	struct FakeResolver;
	impl Resolver for FakeResolver {
		async fn resolve(&self, _: &str) -> eyre::Result<IpAddr> {
			Ok("127.0.0.1".parse()?)
		}

		async fn resolve_all(&self, host: &str) -> eyre::Result<Vec<IpAddr>> {
			Ok(vec![self.resolve(host).await?])
		}
	}
	fn default_resolver() -> Arc<FakeResolver> {
		Arc::new(FakeResolver)
	}

	#[test]
	fn test_make_outbound_action_socks5_does_not_panic() {
		let rule = OutboundRule {
			kind: "socks5".to_string(),
			ip_mode: None,
			addr: Some("127.0.0.1:1080".to_string()),
			username: Some("user".to_string()),
			password: Some("pass".to_string()),
			allow_udp: Some(true),
			bind_ipv4: Vec::new(),
			bind_ipv6: Vec::new(),
			bind_device: None,
			routing_mark: None,
			tfo: None,
		};
		let _action = make_outbound_action(&rule, default_resolver(), Duration::from_secs(30));
	}

	#[test]
	fn test_make_outbound_action_direct_does_not_panic() {
		let rule = OutboundRule {
			kind: "direct".to_string(),
			ip_mode: None,
			addr: None,
			username: None,
			password: None,
			allow_udp: None,
			bind_ipv4: Vec::new(),
			bind_ipv6: Vec::new(),
			bind_device: None,
			routing_mark: None,
			tfo: None,
		};
		let _action = make_outbound_action(&rule, default_resolver(), Duration::from_secs(30));
	}

	#[test]
	fn test_make_outbound_action_unknown_builds_rejecting_handler() {
		let rule = OutboundRule {
			kind: "bogus".to_string(),
			ip_mode: None,
			addr: None,
			username: None,
			password: None,
			allow_udp: None,
			bind_ipv4: Vec::new(),
			bind_ipv6: Vec::new(),
			bind_device: None,
			routing_mark: None,
			tfo: None,
		};
		let _action = make_outbound_action(&rule, default_resolver(), Duration::from_secs(30));
	}

	#[test]
	fn test_make_outbound_action_socks5_with_all_options() {
		let rule = OutboundRule {
			kind: "socks5".to_string(),
			ip_mode: Some(StackPrefer::V4first),
			addr: Some("192.168.0.1:8888".to_string()),
			username: Some("admin".to_string()),
			password: Some("secret".to_string()),
			allow_udp: Some(false),
			bind_ipv4: Vec::new(),
			bind_ipv6: Vec::new(),
			bind_device: None,
			routing_mark: None,
			tfo: None,
		};
		let _action = make_outbound_action(&rule, default_resolver(), Duration::from_secs(0));
	}

	#[test]
	fn test_make_outbound_action_direct_single_ip_no_lb() {
		// Single bind address → still a DirectOutbound (no LoadBalance
		// wrapping).
		let rule = OutboundRule {
			kind: "direct".to_string(),
			ip_mode: None,
			addr: None,
			username: None,
			password: None,
			allow_udp: None,
			bind_ipv4: vec!["10.0.0.1".parse().unwrap()],
			bind_ipv6: Vec::new(),
			bind_device: None,
			routing_mark: None,
			tfo: None,
		};
		let _action = make_outbound_action(&rule, default_resolver(), Duration::from_secs(30));
	}

	#[test]
	fn test_make_outbound_action_direct_multi_ipv4_creates_lb() {
		// Multiple IPv4 addresses → LoadBalanceOutbound with 3 children.
		let rule = OutboundRule {
			kind: "direct".to_string(),
			ip_mode: None,
			addr: None,
			username: None,
			password: None,
			allow_udp: None,
			bind_ipv4: vec![
				"10.0.0.1".parse().unwrap(),
				"10.0.0.2".parse().unwrap(),
				"10.0.0.3".parse().unwrap(),
			],
			bind_ipv6: Vec::new(),
			bind_device: None,
			routing_mark: None,
			tfo: None,
		};
		let _action = make_outbound_action(&rule, default_resolver(), Duration::from_secs(30));
	}

	#[test]
	fn test_make_outbound_action_direct_mixed_ipv4_ipv6_creates_lb() {
		// Mixed IPv4 + IPv6 (2×1 cartesian product) → 2 children.
		let rule = OutboundRule {
			kind: "direct".to_string(),
			ip_mode: None,
			addr: None,
			username: None,
			password: None,
			allow_udp: None,
			bind_ipv4: vec!["10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()],
			bind_ipv6: vec!["fd00::1".parse().unwrap()],
			bind_device: None,
			routing_mark: None,
			tfo: None,
		};
		let _action = make_outbound_action(&rule, default_resolver(), Duration::from_secs(30));
	}

	#[test]
	fn test_make_outbound_action_direct_mixed_2x2_creates_lb() {
		// Mixed IPv4 + IPv6 (2×2 cartesian product) → 4 children,
		// each with both bind_ipv4 and bind_ipv6 set.
		let rule = OutboundRule {
			kind: "direct".to_string(),
			ip_mode: None,
			addr: None,
			username: None,
			password: None,
			allow_udp: None,
			bind_ipv4: vec!["10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()],
			bind_ipv6: vec!["fd00::1".parse().unwrap(), "fd00::2".parse().unwrap()],
			bind_device: None,
			routing_mark: None,
			tfo: None,
		};
		let _action = make_outbound_action(&rule, default_resolver(), Duration::from_secs(30));
	}

	#[test]
	fn test_make_outbound_action_direct_multi_ipv6_creates_lb() {
		// Multiple IPv6 addresses → LoadBalanceOutbound with 2 children.
		let rule = OutboundRule {
			kind: "direct".to_string(),
			ip_mode: None,
			addr: None,
			username: None,
			password: None,
			allow_udp: None,
			bind_ipv4: Vec::new(),
			bind_ipv6: vec!["fd00::1".parse().unwrap(), "fd00::2".parse().unwrap()],
			bind_device: None,
			routing_mark: None,
			tfo: None,
		};
		let _action = make_outbound_action(&rule, default_resolver(), Duration::from_secs(30));
	}

	#[tokio::test]
	async fn test_load_cert_from_files_success() {
		let dir = tempdir().unwrap();
		let cert_path = dir.path().join("cert.pem");
		let key_path = dir.path().join("key.pem");

		let (cert_pem, key_pem) = {
			let mut params = rcgen::CertificateParams::default();
			params.distinguished_name.push(rcgen::DnType::CommonName, "localhost");
			params.subject_alt_names = vec![rcgen::SanType::DnsName(
				rcgen::string::Ia5String::try_from("localhost".to_string()).unwrap(),
			)];
			let key_pair = rcgen::KeyPair::generate().unwrap();
			let cert = params.self_signed(&key_pair).unwrap();
			(cert.pem(), key_pair.serialize_pem())
		};

		std::fs::write(&cert_path, &cert_pem).unwrap();
		std::fs::write(&key_path, &key_pem).unwrap();

		let (certs, _key) = load_cert_from_files(&cert_path, &key_path).unwrap();
		assert!(!certs.is_empty());
	}

	#[test]
	fn test_load_cert_from_files_missing_cert() {
		let dir = tempdir().unwrap();
		let cert_path = dir.path().join("noexist.pem");
		let key_path = dir.path().join("noexist.key");

		let result = load_cert_from_files(&cert_path, &key_path);
		assert!(result.is_err());
	}

	#[test]
	fn test_load_cert_from_files_invalid_pem() {
		let dir = tempdir().unwrap();
		let cert_path = dir.path().join("bad.pem");
		let key_path = dir.path().join("bad.key");
		std::fs::write(&cert_path, b"not a certificate").unwrap();
		std::fs::write(&key_path, b"not a key").unwrap();

		let result = load_cert_from_files(&cert_path, &key_path);
		assert!(result.is_err());
	}

	/// A certificate file that holds no PEM certificate must be rejected by the
	/// loader itself: the PEM reader silently skips bytes it does not
	/// recognize, so without an explicit check the caller receives an empty
	/// chain and only fails much later, with an error that never names the
	/// file the operator pointed at.
	#[test]
	fn certificate_file_without_pem_certificates_is_rejected_with_the_path() {
		let dir = tempdir().unwrap();
		let cert_path = dir.path().join("cert.pem");
		let key_path = dir.path().join("key.pem");

		let key_pem = rcgen::KeyPair::generate().unwrap().serialize_pem();
		// A valid key next to unusable certificate bytes: the key must not mask
		// the missing certificate.
		std::fs::write(&cert_path, b"not a certificate").unwrap();
		std::fs::write(&key_path, &key_pem).unwrap();

		let message = match load_cert_from_files(&cert_path, &key_path) {
			Ok((certs, _key)) => format!("the loader accepted a {} certificate chain", certs.len()),
			Err(err) => err.to_string(),
		};
		assert!(
			message.contains("cert.pem"),
			"a certificate file without PEM certificates must be rejected with an error naming the file, got: {message}"
		);
	}

	/// A truncated or unknown PEM block is a parse error, not a silent miss; it
	/// must also name the file so a mistyped path is distinguishable from
	/// corrupt content.
	#[test]
	fn malformed_pem_certificate_error_names_the_file() {
		let dir = tempdir().unwrap();
		let cert_path = dir.path().join("cert.pem");
		let key_path = dir.path().join("key.pem");

		let key_pem = rcgen::KeyPair::generate().unwrap().serialize_pem();
		std::fs::write(&cert_path, b"-----BEGIN GARBAGE-----\nnot a certificate\n").unwrap();
		std::fs::write(&key_path, &key_pem).unwrap();

		let message = match load_cert_from_files(&cert_path, &key_path) {
			Ok((certs, _key)) => format!("the loader accepted a {} certificate chain", certs.len()),
			Err(err) => err.to_string(),
		};
		assert!(
			message.contains("cert.pem"),
			"a malformed PEM certificate must be reported with the file it came from, got: {message}"
		);
	}

	/// The explicit rule list is fed to the router through
	/// `to_string()` → `Rule::parse`, so that round trip is the invariant the
	/// router depends on. Exercise one representative rule per grammar shape,
	/// including the shapes whose `Display` output looks suspicious — nested
	/// compounds and the target-less sub-rules that `parse_compound`
	/// produces — and require the render/re-parse pair to be lossless.
	#[test]
	fn explicit_rules_survive_the_display_parse_round_trip() {
		let inputs = [
			"DOMAIN,example.com,reject",
			"DOMAIN-SUFFIX,example.com,proxy",
			"DOMAIN-WILDCARD,*.example.com,proxy",
			"IP-CIDR,10.0.0.0/8,direct",
			"IP-CIDR6,fc00::/7,direct",
			"DST-PORT,443,proxy",
			"SRC-PORT,1000-2000,proxy",
			"NETWORK,udp,direct",
			"IP-CIDR,10.0.0.0/8,direct,no-resolve",
			"MATCH,proxy",
			"AND,((NETWORK,tcp),(DST-PORT,443)),proxy",
			"OR,((NETWORK,tcp),(DST-PORT,53)),proxy",
			"NOT,((NETWORK,udp)),proxy",
			"SUB-RULE,((NETWORK,tcp)),proxy",
			// A nested compound: the inner rule carries an empty target
			// because `parse_compound` strips the placeholder target it
			// appends to make the sub-rule parsable.
			"AND,((AND,((NETWORK,tcp),(DST-PORT,443)))),proxy",
		];

		let mut rules = Vec::new();
		for line in inputs {
			let rule = Rule::parse(line).unwrap_or_else(|e| panic!("{line:?} must parse: {e}"));
			let rendered = rule.to_string();
			let reparsed = Rule::parse(&rendered).unwrap_or_else(|e| {
				panic!("Display output of {line:?} ({rendered:?}) must re-parse, otherwise the router cannot accept it: {e}")
			});
			assert_eq!(
				reparsed.to_string(),
				rendered,
				"the round trip through Display must be lossless for {line:?}"
			);
			rules.push(rule);
		}

		// The whole list must build a router instead of aborting the server.
		let cfg = crate::Config {
			rules,
			..Default::default()
		};
		let router = TuicRouter::new(&cfg, default_resolver(), None).expect("router must build from valid rules");
		assert!(router.acl_engine.is_some(), "the explicit rules must reach the ACL engine");
	}
}
