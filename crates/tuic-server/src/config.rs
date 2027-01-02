use std::{
	collections::HashMap,
	net::{Ipv4Addr, Ipv6Addr, SocketAddr},
	path::PathBuf,
	time::Duration,
};

use clap::Parser;
use educe::Educe;
use eyre::WrapErr;
use figment::{
	Figment,
	providers::{Format, Toml, Yaml},
};
use rand::{RngExt, distr::Alphanumeric, rng};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tracing::{level_filters::LevelFilter, warn};
use uuid::Uuid;
use wind_core::rule::Rule;

#[cfg(test)]
use crate::legacy::{AclAddress, AclPorts};
use crate::{
	legacy::AclRule,
	utils::{CongestionController, StackPrefer},
};

#[path = "../../json5_format.rs"]
mod json5_format;
use json5_format::Json5;

/// Environment state for configuration parsing
#[derive(Debug, Clone, Default)]
pub struct EnvState {
	pub tuic_config_format: Option<String>,
}

impl EnvState {
	/// Create EnvState from system environment variables
	pub fn from_system() -> Self {
		Self {
			tuic_config_format: std::env::var("TUIC_CONFIG_FORMAT").ok().map(|v| v.to_lowercase()),
		}
	}
}

/// Control flow results for CLI parsing
#[derive(Debug)]
pub struct Control(&'static str);

impl std::fmt::Display for Control {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}", self.0)
	}
}

impl std::error::Error for Control {}

/// Command-line arguments for tuic-server.
#[derive(Parser, Debug)]
#[command(name = "tuic-server")]
#[command(author, version, about, long_about = None)]
pub struct Cli {
	/// Path to the config file
	#[arg(short, long, value_name = "PATH")]
	pub config: Option<PathBuf>,

	/// Directory to search for config file (uses first recognizable config file
	/// found)
	#[arg(short, long, value_name = "DIR")]
	pub dir: Option<PathBuf>,

	/// Generate an example configuration file (config.toml)
	#[arg(short, long)]
	pub init: bool,
}

/// GeoIP / GeoSite database configuration.
#[derive(Deserialize, Serialize, Educe, Clone, Debug)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct GeoDataConfig {
	/// Path to a v2ray `geosite.dat` file (domain category database).
	pub geosite: Option<PathBuf>,
	/// Path to a v2ray `geoip.dat` file (IP country database).
	pub geoip: Option<PathBuf>,
}

impl GeoDataConfig {
	/// Whether both database files are configured (both are required to build).
	pub fn is_enabled(&self) -> bool {
		self.geosite.is_some() && self.geoip.is_some()
	}
}

/// HTTP management API configuration.
#[derive(Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct RestfulConfig {
	/// Whether to start the RESTful API server.
	pub enabled: bool,

	/// Address to listen on, e.g. `"127.0.0.1:13471"`.
	#[serde(default = "default_restful_addr")]
	pub addr: SocketAddr,

	/// Bearer token secret for endpoint authentication. Empty string means no
	/// auth required (not recommended if the API is exposed publicly); if the
	/// API actually binds a non-loopback address while this is empty, the
	/// server reports that exposure at startup.
	pub secret: String,

	/// Maximum concurrent connections per user (0 = unlimited).
	pub maximum_clients_per_user: usize,
}

impl Default for RestfulConfig {
	fn default() -> Self {
		Self {
			enabled: false,
			addr: default_restful_addr(),
			secret: String::new(),
			maximum_clients_per_user: 0,
		}
	}
}

fn default_restful_addr() -> SocketAddr {
	SocketAddr::from((Ipv4Addr::LOCALHOST, 13471))
}

#[derive(Deserialize, Serialize, Educe)]
#[educe(Default)]
#[serde(remote = "Self", default, deny_unknown_fields)]
pub struct Config {
	pub sniffer: wind_sniff::TlsSnifferConfig,
	pub log_level: LogLevel,
	#[serde(default)]
	pub log: LogConfig,
	#[educe(Default(expression = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 8443))))]
	pub server: SocketAddr,
	pub users: HashMap<Uuid, String>,
	pub tls: TlsConfig,

	/// HTTP/3 masquerade: reverse-proxy non-TUIC (HTTP/3 probe) connections to
	/// a real upstream site so the server is indistinguishable from a web
	/// server.
	#[serde(default)]
	pub masquerade: MasqueradeConfig,

	#[educe(Default = "")]
	pub data_dir: PathBuf,

	/// QUIC backend selection plus per-backend tuning.
	///
	/// `backend.mode` chooses between the quinn-based (`wind-tuic`) and the
	/// tokio-quiche-based (`wind-tuiche`) implementations; `backend.quinn` and
	/// `backend.quiche` hold the transport tuning for each.
	#[serde(default)]
	pub backend: BackendConfig,

	#[educe(Default = true)]
	pub udp_relay_ipv6: bool,

	#[educe(Default = false)]
	pub zero_rtt_handshake: bool,

	#[educe(Default = true)]
	pub dual_stack: bool,

	#[serde(with = "humantime_serde")]
	#[educe(Default(expression = Duration::from_secs(3)))]
	pub auth_timeout: Duration,

	#[serde(with = "humantime_serde")]
	#[educe(Default(expression = Duration::from_secs(3)))]
	pub task_negotiation_timeout: Duration,

	#[serde(with = "humantime_serde")]
	#[educe(Default(expression = Duration::from_secs(10)))]
	pub gc_interval: Duration,

	#[serde(with = "humantime_serde")]
	#[educe(Default(expression = Duration::from_secs(30)))]
	pub gc_lifetime: Duration,

	#[educe(Default = 1500)]
	pub max_external_packet_size: usize,

	#[serde(with = "humantime_serde")]
	#[educe(Default(expression = Duration::from_secs(60)))]
	pub stream_timeout: Duration,

	/// Reclaim UDP associations idle in both directions. Zero disables expiry.
	#[serde(with = "humantime_serde")]
	#[educe(Default(expression = Duration::from_secs(60)))]
	pub udp_idle_timeout: Duration,

	#[serde(default)]
	pub outbound: OutboundConfig,

	/// Access Control List rules (legacy format)
	#[serde(default, deserialize_with = "crate::legacy::deserialize_acl")]
	#[educe(Default(expression = Vec::new()))]
	pub acl: Vec<AclRule>,

	/// Metacubex-style routing rules (evaluated after ACL rules).
	///
	/// Each entry is a string such as `"DOMAIN-SUFFIX,google.com,proxy"`.
	/// See [`wind_core::rule::Rule`] for the full list of supported types.
	#[serde(default, deserialize_with = "deserialize_rules", serialize_with = "serialize_rules")]
	#[educe(Default(expression = Vec::new()))]
	pub rules: Vec<wind_core::rule::Rule>,

	pub security: SecurityConfig,
	pub experimental: ExperimentalConfig,

	#[serde(default)]
	pub dns: wind_dns::DnsConfig,

	/// GeoIP / GeoSite database for `GEOIP` / `GEOSITE` routing rules. Without
	/// it, those rules never match (and a warning is logged at startup).
	#[serde(default)]
	pub geodata: GeoDataConfig,

	/// RESTful API configuration for server management.
	#[serde(default)]
	pub restful: RestfulConfig,

	/// Old configuration fields
	#[serde(default, rename = "self_sign")]
	#[deprecated]
	pub __self_sign: Option<bool>,
	#[serde(default, rename = "certificate")]
	#[deprecated]
	pub __certificate: Option<PathBuf>,
	#[serde(default, rename = "private_key")]
	#[deprecated]
	pub __private_key: Option<PathBuf>,
	#[serde(default, rename = "auto_ssl")]
	#[deprecated]
	pub __auto_ssl: Option<bool>,
	#[serde(default, rename = "hostname")]
	#[deprecated]
	pub __hostname: Option<String>,
	#[serde(default, rename = "acme_email")]
	#[deprecated]
	pub __acme_email: Option<String>,
	#[serde(default, rename = "congestion_control")]
	#[deprecated]
	pub __congestion_control: Option<CongestionController>,
	#[serde(default, rename = "alpn")]
	#[deprecated]
	pub __alpn: Option<Vec<String>>,
	#[serde(default, rename = "max_idle_time", with = "humantime_serde")]
	#[deprecated]
	pub __max_idle_time: Option<Duration>,
	#[serde(default, rename = "initial_window")]
	#[deprecated]
	pub __initial_window: Option<u64>,
	// NOTE: historical config had swapped send/receive window renames; migration corrects them.
	#[serde(default, rename = "send_window")]
	#[deprecated]
	pub __send_window: Option<u64>,
	#[serde(default, rename = "receive_window")]
	#[deprecated]
	pub __receive_window: Option<u32>,
	#[serde(default, rename = "initial_mtu")]
	#[deprecated]
	pub __initial_mtu: Option<u16>,
	#[serde(default, rename = "min_mtu")]
	#[deprecated]
	pub __min_mtu: Option<u16>,
	#[serde(default, rename = "gso")]
	#[deprecated]
	pub __gso: Option<bool>,
	#[serde(default, rename = "pmtu")]
	#[deprecated]
	pub __pmtu: Option<bool>,
	/// Deprecated top-level `[quic]` section — migrated into `backend.quinn`.
	#[serde(default, rename = "quic")]
	#[deprecated]
	pub __quic: Option<QuinnConfig>,
	/// Deprecated top-level `[camouflage]` section (v1.8.11) — migrated into
	/// `masquerade` on parse.
	#[serde(default, rename = "camouflage")]
	#[deprecated]
	pub __camouflage: Option<LegacyCamouflageConfig>,
	/// Deprecated top-level `restful_server` scalar (pre-1.8.11) — migrated
	/// into `restful.addr` (and enables the RESTful API) on parse.
	#[serde(default, rename = "restful_server")]
	#[deprecated]
	pub __restful_server: Option<SocketAddr>,
}

#[path = "../../backend.rs"]
mod backend;
pub(crate) use backend::default_connection_window;
pub use backend::{BackendConfig, BackendMode};

const PREFER_POST_QUANTUM_DEFAULT: bool = true;

#[derive(Deserialize, Serialize, Educe)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
	/// Optional ECH key pair for the quiche backend.
	pub ech: Option<EchConfig>,
	pub self_sign: bool,
	#[educe(Default(expression = ""))]
	pub certificate: PathBuf,
	#[educe(Default(expression = ""))]
	pub private_key: PathBuf,
	#[educe(Default(expression = Vec::new()))]
	pub alpn: Vec<String>,
	#[educe(Default(expression = "localhost"))]
	pub hostname: String,
	#[educe(Default(expression = false))]
	pub auto_ssl: bool,
	#[educe(Default(expression = ""))]
	pub acme_email: String,
	#[educe(Default(expression = false))]
	pub acme_staging: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertificateSource {
	Files,
	SelfSigned,
	Acme,
}

impl TlsConfig {
	pub(crate) fn certificate_source(&self) -> CertificateSource {
		match (self.self_sign, self.auto_ssl) {
			(true, _) => CertificateSource::SelfSigned,
			(false, true) => CertificateSource::Acme,
			(false, false) => CertificateSource::Files,
		}
	}
}

/// Binary ECHConfig and raw X25519 key, separate from the TLS certificate key.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EchConfig {
	pub config: PathBuf,
	pub private_key: PathBuf,
}

/// HTTP/3 masquerade configuration.
///
/// When `enabled`, a connection that isn't TUIC (its first stream byte isn't
/// the TUIC version `0x05` — i.e. an active prober speaking real HTTP/3) is
/// served as a reverse proxy to `upstream`, so the server is indistinguishable
/// from a normal HTTP/3 website instead of resetting the connection.
#[derive(Deserialize, Serialize, Educe)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct MasqueradeConfig {
	#[educe(Default(expression = false))]
	pub enabled: bool,
	/// Upstream site to reverse-proxy to, e.g. `https://example.com`.
	#[educe(Default(expression = "https://example.com"))]
	pub upstream: String,
}

/// The `[camouflage]` section shape as shipped in v1.8.11, kept only for
/// backward-compatible parsing. It is consumed by [`Config::migrate`] and
/// folded into [`MasqueradeConfig`]; fields without a modern counterpart
/// (`reverse_proxy_hostname` / `request_timeout` / `skip_backend_tls_verify`)
/// are accepted and then discarded.
#[derive(Deserialize, Serialize, Educe, Clone, Debug)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct LegacyCamouflageConfig {
	#[educe(Default = false)]
	pub enabled: bool,
	#[educe(Default(expression = "".to_string()))]
	pub reverse_proxy_url: String,
	#[educe(Default = None)]
	pub reverse_proxy_hostname: Option<String>,
	#[serde(with = "humantime_serde")]
	#[educe(Default(expression = Duration::from_secs(10)))]
	pub request_timeout: Duration,
	#[educe(Default = false)]
	pub skip_backend_tls_verify: bool,
}

/// Transport tuning for the quinn backend (`wind-tuic`).
#[derive(Debug, Deserialize, Serialize, Educe, Clone)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct QuinnConfig {
	pub congestion_control: CongestionControlConfig,

	#[educe(Default = 1200)]
	pub initial_mtu: u16,

	#[educe(Default = 1200)]
	pub min_mtu: u16,

	#[educe(Default = true)]
	pub gso: bool,

	#[educe(Default = true)]
	pub pmtu: bool,

	#[educe(Default(expression = backend::DEFAULT_SEND_WINDOW))]
	pub send_window: u64,

	#[educe(Default(expression = backend::DEFAULT_RECEIVE_WINDOW))]
	pub receive_window: u32,

	#[serde(with = "humantime_serde")]
	#[educe(Default(expression = Duration::from_secs(30)))]
	pub max_idle_time: Duration,
}

/// Transport tuning for the tokio-quiche backend (`wind-tuiche`).
#[derive(Debug, Deserialize, Serialize, Educe, Clone)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct QuicheConfig {
	pub congestion_control: QuicheCongestionControlConfig,

	/// Maximum tracked sent packets per connection. Omit to use quiche's default.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub max_outstanding_sent_packets: Option<std::num::NonZeroUsize>,

	#[serde(with = "humantime_serde")]
	#[educe(Default(expression = Duration::from_secs(30)))]
	pub max_idle_time: Duration,

	#[educe(Default = 100)]
	pub max_concurrent_bi_streams: u64,

	#[educe(Default = 100)]
	pub max_concurrent_uni_streams: u64,

	#[educe(Default(expression = backend::DEFAULT_SEND_WINDOW))]
	pub send_window: u64,

	#[educe(Default(expression = u64::from(backend::DEFAULT_RECEIVE_WINDOW)))]
	pub receive_window: u64,

	/// Enable 0-RTT early data (replayable; see the quinn backend's warning).
	#[educe(Default = false)]
	pub zero_rtt: bool,
}

/// The `default` rule is mandatory when named rules are present; other named
/// rules are optional.
#[derive(Deserialize, Serialize, Educe, Clone, Debug)]
#[educe(Default)]
pub struct OutboundConfig {
	/// The default outbound rule (used when no name is specified).
	#[serde(default)]
	pub default: OutboundRule,

	/// Additional named outbound rules (e.g., `prefer_v4`, `through_socks5`).
	#[serde(flatten)]
	pub named: std::collections::HashMap<String, OutboundRule>,
}

/// Represents a single outbound rule (e.g., direct, socks5).
#[derive(Deserialize, Serialize, Educe, Clone, Debug)]
#[educe(Default)]
#[serde(deny_unknown_fields)]
pub struct OutboundRule {
	/// The type of outbound: "direct" or "socks5".
	#[educe(Default = "direct".to_string())]
	#[serde(rename = "type")]
	pub kind: String,

	/// Mode for direct connections: "v4first" (prefer IPv4), "v6first" (prefer
	/// IPv6), "v4only" (IPv4 only), "v6only" (IPv6 only).
	#[educe(Default(expression = Some(StackPrefer::V4first)))]
	pub ip_mode: Option<StackPrefer>,

	/// Optional IPv4 address(es) to bind to for direct connections (only used
	/// when kind == "direct"). Accepts a single address or an array of
	/// addresses (v1.8.11 compatibility). When multiple addresses are
	/// specified, a round-robin load-balance outbound is created to distribute
	/// connections across them.
	#[serde(default, deserialize_with = "deserialize_single_or_vec")]
	pub bind_ipv4: Vec<Ipv4Addr>,

	/// Optional IPv6 address(es) to bind to for direct connections (only used
	/// when kind == "direct"). Accepts a single address or an array of
	/// addresses (v1.8.11 compatibility). When multiple addresses are
	/// specified, a round-robin load-balance outbound is created to distribute
	/// connections across them.
	#[serde(default, deserialize_with = "deserialize_single_or_vec")]
	pub bind_ipv6: Vec<Ipv6Addr>,

	/// Optional device/interface name to bind to (only used when kind ==
	/// "direct").
	#[serde(default)]
	pub bind_device: Option<String>,

	/// Enable TCP Fast Open (only used when kind == "direct").
	/// TFO reduces one RTT for repeated connections by allowing data in
	/// the SYN packet (requires kernel support).
	#[serde(default)]
	pub tfo: Option<bool>,

	/// Linux `SO_MARK` for policy routing (only used when kind == "direct").
	/// Sets the fwmark on every socket so the kernel can steer traffic
	/// through a specific routing table.
	#[serde(default)]
	pub routing_mark: Option<u32>,

	/// SOCKS5 address (only used when kind == "socks5").
	#[serde(default)]
	pub addr: Option<String>,

	/// Optional SOCKS5 username (only used when kind == "socks5").
	#[serde(default)]
	pub username: Option<String>,

	/// Optional SOCKS5 password (only used when kind == "socks5").
	#[serde(default)]
	pub password: Option<String>,

	/// Whether to allow UDP traffic when this outbound is selected.
	/// Only effective for kind == "socks5". Default behavior is to block UDP
	/// (i.e., drop UDP packets) to avoid leaking QUIC/HTTP3 over direct path.
	/// Set to true to allow UDP (still sent directly; UDP over SOCKS5 is not
	/// implemented).
	#[serde(default)]
	pub allow_udp: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize, Educe, Clone)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct CongestionControlConfig {
	/// Use `bbr3-lfn` to select Bbr3Lfn on the Quinn backend.
	pub controller: CongestionController,
	#[educe(Default = 1048576)]
	pub initial_window: u64,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct QuicheCongestionControlConfig {
	pub controller: CongestionController,
	/// Bytes, rounded down to whole send packets (1 to 20,000). Omit for the backend default.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub initial_window: Option<u64>,
}

#[derive(Deserialize, Serialize, Educe, Clone)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct ExperimentalConfig {
	/// Admit replayable TCP/UDP traffic before Finished on a valid Quinn early token.
	#[educe(Default = false)]
	pub early_auth: bool,

	/// Override the Quinn's bounded queue for packets arriving before their keys.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub handshake_buffer: Option<bool>,
	/// Override early CRYPTO recovery and cross-space PTO probing during resumption.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub fast_handshake_recovery: Option<bool>,

	/// Repeat the server handshake flight once. None retains the environment fallback.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub handshake_copy: Option<bool>,
	/// Zero means an immediate copy. Ignored unless handshake_copy is enabled.
	#[serde(with = "humantime_serde")]
	#[educe(Default(expression = Duration::from_millis(10)))]
	pub handshake_copy_delay: Duration,
}

#[derive(Deserialize, Serialize, Educe, Clone)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
	/// Prefer hybrid key exchange while allowing classical clients.
	#[educe(Default = PREFER_POST_QUANTUM_DEFAULT)]
	#[serde(rename = "prefer-post-quantum", alias = "prefer_post_quantum")]
	pub prefer_post_quantum: bool,
	#[educe(Default = true)]
	pub drop_loopback: bool,
	#[educe(Default = true)]
	pub drop_private: bool,
}

// Use the derived wire format after moving legacy keys, before applying
// defaults. An explicit security setting always wins, even when true.
fn migrate_sections(values: &mut figment::value::Dict) -> eyre::Result<()> {
	use figment::value::{Dict, Value};

	if let Some(section) = values.remove("experiment") {
		eyre::ensure!(
			!values.contains_key("experimental"),
			"use only one of experimental and experiment"
		);
		values.insert("experimental".into(), section);
	}
	let mut take_table = |key: &str| -> eyre::Result<Dict> {
		match values.remove(key) {
			None => Ok(Dict::new()),
			Some(Value::Dict(_, table)) => Ok(table),
			Some(_) => eyre::bail!("{key} must be a table"),
		}
	};
	let mut experimental = take_table("experimental")?;
	let mut security = take_table("security")?;
	if let Some(Value::Dict(_, tls)) = values.get_mut("tls") {
		eyre::ensure!(
			!(tls.contains_key("prefer-post-quantum") && tls.contains_key("prefer_post_quantum")),
			"duplicate tls.prefer-post-quantum"
		);
		for key in ["prefer-post-quantum", "prefer_post_quantum"] {
			if let Some(value) = tls.remove(key)
				&& !security.contains_key("prefer-post-quantum")
				&& !security.contains_key("prefer_post_quantum")
			{
				security.insert(key.into(), value);
			}
		}
	}
	if let Some(value) = experimental.remove("zero_rtt_handshake") {
		values.insert("zero_rtt_handshake".into(), value);
	}

	for key in ["drop_loopback", "drop_private"] {
		if let Some(value) = experimental.remove(key) {
			security.entry(key.to_owned()).or_insert(value);
		}
	}
	if let Some(value) = values.remove("early_auth") {
		experimental.entry("early_auth".to_owned()).or_insert(value);
	}
	values.insert("security".into(), Value::from(security));
	values.insert("experimental".into(), Value::from(experimental));
	Ok(())
}

impl<'de> Deserialize<'de> for Config {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		use serde::de::Error;
		let mut values = figment::value::Dict::deserialize(deserializer)?;
		migrate_sections(&mut values).map_err(D::Error::custom)?;
		let values = figment::value::Value::from(values);
		let mut cfg = Self::deserialize(&values).map_err(D::Error::custom)?;
		// Resolve the oldest Quinn aliases while we can still distinguish
		// an explicit shared window from a default of the same size.
		let shared_send = values.find_ref("backend.send_window").map(|_| cfg.backend.quinn.send_window);
		let shared_receive = values
			.find_ref("backend.receive_window")
			.map(|_| cfg.backend.quinn.receive_window);
		cfg.migrate_quinn_windows(shared_send, shared_receive);
		Ok(cfg)
	}
}

impl Serialize for Config {
	fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
		Self::serialize(self, serializer)
	}
}

/// Serialize `Vec<Rule>` as an array of strings.
fn serialize_rules<S>(rules: &[Rule], serializer: S) -> Result<S::Ok, S::Error>
where
	S: Serializer,
{
	use serde::ser::SerializeSeq;
	let mut seq = serializer.serialize_seq(Some(rules.len()))?;
	for rule in rules {
		seq.serialize_element(&rule.to_string())?;
	}
	seq.end()
}

/// Deserialize the `rules` field which may be either:
///   * an array of strings (each a Metacubex-style rule line)
///   * a single multiline string with one rule per line
fn deserialize_rules<'de, D>(deserializer: D) -> Result<Vec<Rule>, D::Error>
where
	D: Deserializer<'de>,
{
	use serde::de::{self, Visitor};

	struct RulesVisitor;

	impl<'de> Visitor<'de> for RulesVisitor {
		type Value = Vec<Rule>;

		fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
			f.write_str("an array of rule strings or a multiline string")
		}

		fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
		where
			A: de::SeqAccess<'de>,
		{
			let mut rules = Vec::new();
			while let Some(line) = seq.next_element::<String>()? {
				match Rule::parse(&line) {
					Ok(rule) => rules.push(rule),
					Err(wind_core::rule::RuleParseError::EmptyOrComment) => {}
					Err(e) => return Err(de::Error::custom(format!("invalid rule '{}': {}", line, e))),
				}
			}
			Ok(rules)
		}

		fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
		where
			E: de::Error,
		{
			let mut rules = Vec::new();
			for line in v.lines() {
				let line = line.trim();
				if line.is_empty() || line.starts_with('#') {
					continue;
				}
				match Rule::parse(line) {
					Ok(rule) => rules.push(rule),
					Err(e) => return Err(de::Error::custom(format!("invalid rule '{}': {}", line, e))),
				}
			}
			Ok(rules)
		}

		fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
		where
			E: de::Error,
		{
			self.visit_str(&v)
		}
	}

	deserializer.deserialize_any(RulesVisitor)
}

/// Accepts either a single value or an array of values, returning a `Vec`
/// (v1.8.11 compatibility for `bind_ipv4` / `bind_ipv6`).
fn deserialize_single_or_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
	D: Deserializer<'de>,
	T: Deserialize<'de>,
{
	#[derive(Deserialize)]
	#[serde(untagged)]
	enum SingleOrVec<T> {
		Single(T),
		Vec(Vec<T>),
	}

	match SingleOrVec::deserialize(deserializer)? {
		SingleOrVec::Single(value) => Ok(vec![value]),
		SingleOrVec::Vec(values) => Ok(values),
	}
}

fn generate_random_alphanumeric_string(min: usize, max: usize) -> String {
	let mut rng = rng();
	let len = rng.random_range(min..=max);

	rng.sample_iter(&Alphanumeric).take(len).map(char::from).collect()
}

impl Config {
	#[allow(deprecated)]
	fn migrate_quinn_windows(&mut self, shared_send: Option<u64>, shared_receive: Option<u32>) {
		if let Some(quic) = self.__quic.take() {
			self.backend.quinn = quic;
		}
		if let Some(send) = shared_send.or(self.__send_window.take()) {
			self.backend.quinn.send_window = send;
		}
		if let Some(receive) = shared_receive.or(self.__receive_window.take()) {
			self.backend.quinn.receive_window = receive;
		}
	}

	fn validate(&self) -> eyre::Result<()> {
		eyre::ensure!(
			!(self.experimental.early_auth
				|| self.experimental.handshake_buffer == Some(true)
				|| self.experimental.fast_handshake_recovery == Some(true))
				|| (self.zero_rtt_handshake && self.backend.mode == BackendMode::Quinn),
			"early_auth and handshake optimizations require the quinn backend and zero_rtt_handshake = true"
		);
		eyre::ensure!(
			self.experimental.handshake_copy != Some(true) || self.experimental.early_auth,
			"handshake_copy requires early_auth = true"
		);
		self.validate_outbound_rules()
	}

	/// Consume each legacy value once so a subsequent startup preserves edits
	/// to the migrated configuration.
	pub fn migrate(&mut self) {
		#[allow(deprecated)]
		{
			if let Some(self_sign) = self.__self_sign.take() {
				self.tls.self_sign = self_sign;
			}
			if let Some(certificate) = self.__certificate.take() {
				self.tls.certificate = certificate;
			}
			if let Some(private_key) = self.__private_key.take() {
				self.tls.private_key = private_key;
			}
			if let Some(auto_ssl) = self.__auto_ssl.take() {
				self.tls.auto_ssl = auto_ssl;
			}
			if let Some(hostname) = self.__hostname.take() {
				self.tls.hostname = hostname;
			}
			if let Some(acme_email) = self.__acme_email.take() {
				self.tls.acme_email = acme_email;
			}
			if let Some(alpn) = self.__alpn.take() {
				self.tls.alpn = alpn;
			}
		}

		// Migrate QUIC-related fields into the quinn backend tuning.
		//
		// A deprecated top-level `[quic]` section is applied first (as a
		// whole), then the even-older flat scalar keys override individual
		// fields, so the historical precedence (flat keys win) is preserved.
		self.migrate_quinn_windows(None, None);
		#[allow(deprecated)]
		{
			if let Some(congestion_control) = self.__congestion_control.take() {
				self.backend.quinn.congestion_control.controller = congestion_control;
			}
			if let Some(max_idle_time) = self.__max_idle_time.take() {
				self.backend.quinn.max_idle_time = max_idle_time;
			}
			if let Some(initial_window) = self.__initial_window.take() {
				self.backend.quinn.congestion_control.initial_window = initial_window;
			}
			if let Some(initial_mtu) = self.__initial_mtu.take() {
				self.backend.quinn.initial_mtu = initial_mtu;
			}
			if let Some(min_mtu) = self.__min_mtu.take() {
				self.backend.quinn.min_mtu = min_mtu;
			}
			if let Some(gso) = self.__gso.take() {
				self.backend.quinn.gso = gso;
			}
			if let Some(pmtu) = self.__pmtu.take() {
				self.backend.quinn.pmtu = pmtu;
			}
		}

		// Migrate the v1.8.11 `[camouflage]` section into `[masquerade]`.
		// `reverse_proxy_hostname` / `request_timeout` /
		// `skip_backend_tls_verify` have no modern counterpart and are
		// discarded.
		#[allow(deprecated)]
		{
			if let Some(cam) = self.__camouflage.take() {
				self.masquerade.enabled = cam.enabled;
				if !cam.reverse_proxy_url.is_empty() {
					self.masquerade.upstream = cam.reverse_proxy_url;
				}
			}
		}

		// Migrate the pre-1.8.11 `restful_server` scalar into `[restful]`,
		// restoring the historical "restful configured => API enabled"
		// semantics.
		#[allow(deprecated)]
		{
			if let Some(addr) = self.__restful_server.take() {
				self.restful.enabled = true;
				self.restful.addr = addr;
			}
		}
	}

	pub fn full_example() -> Self {
		Self {
			users: {
				let mut users = HashMap::new();
				for _ in 0..5 {
					users.insert(Uuid::new_v4(), generate_random_alphanumeric_string(30, 50));
				}
				users
			},
			outbound: OutboundConfig {
				default: OutboundRule {
					kind: "direct".into(),
					ip_mode: Some(StackPrefer::V4first),
					..Default::default()
				},
				..Default::default()
			},
			acl: Vec::new(),
			..Default::default()
		}
	}

	/// Reject outbound rules that cannot produce a working handler.
	///
	/// A `socks5` rule without a usable `addr` used to be accepted here and
	/// silently lowered to an empty proxy address (`unwrap_or_default` in the
	/// adapter), so every connection routed through that outbound failed later
	/// with an opaque SOCKS5 error instead of the server refusing to start.
	///
	/// The reported error names the offending entry of `[outbound]`, with
	/// `default` standing for `[outbound.default]`.
	fn validate_outbound_rules(&self) -> eyre::Result<()> {
		// `[outbound.default]` is always present (it has a built-in default),
		// so it is validated together with the named rules.
		let rules = std::iter::once(("default", &self.outbound.default))
			.chain(self.outbound.named.iter().map(|(name, rule)| (name.as_str(), rule)));

		for (name, rule) in rules {
			if !matches!(rule.kind.as_str(), "direct" | "socks5") {
				eyre::bail!(
					"outbound rule {name:?} has unknown type {:?}; expected direct or socks5",
					rule.kind
				);
			}
			if rule.kind != "socks5" {
				continue;
			}
			match rule.addr.as_deref() {
				Some(addr) if !addr.trim().is_empty() => {}
				_ => {
					eyre::bail!(
						"outbound rule {name:?} has type \"socks5\" but no usable `addr`; set `addr = \"host:port\"` of the \
						 SOCKS5 proxy"
					);
				}
			}
		}

		Ok(())
	}
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
#[derive(Educe)]
#[educe(Default)]
pub enum LogLevel {
	Trace = 0,
	Debug = 1,
	#[educe(Default)]
	Info = 2,
	Warn = 3,
	Error = 4,
	Off = 5,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
	#[default]
	Text,
	Json,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogRotation {
	#[default]
	Never,
	Hourly,
	Daily,
}

/// Logging settings.
#[derive(Debug, Clone, Deserialize, Serialize, Educe)]
#[serde(default, deny_unknown_fields)]
#[educe(Default)]
pub struct LogConfig {
	/// Log output format for stdout and log_file.
	pub format: LogFormat,

	/// Use compact log format (single-line, less verbose). Only applies to
	/// `text` format.
	#[educe(Default = true)]
	pub compact: bool,

	/// Optional log file path. When set, logs are also written to this file
	/// with the configured `log_rotation` policy.
	pub log_file: Option<PathBuf>,

	/// Rotation policy for `log_file`.
	pub log_rotation: LogRotation,
}
impl From<LogLevel> for LevelFilter {
	fn from(value: LogLevel) -> Self {
		match value {
			LogLevel::Trace => LevelFilter::TRACE,
			LogLevel::Debug => LevelFilter::DEBUG,
			LogLevel::Info => LevelFilter::INFO,
			LogLevel::Warn => LevelFilter::WARN,
			LogLevel::Error => LevelFilter::ERROR,
			LogLevel::Off => LevelFilter::OFF,
		}
	}
}

#[derive(Debug, PartialEq, Eq)]
enum ConfigFormat {
	Json,
	Toml,
	Yaml,
}

/// Find the first recognizable config file in a directory
async fn find_config_in_dir(dir: &PathBuf) -> eyre::Result<PathBuf> {
	if !dir.exists() {
		return Err(eyre::eyre!("Directory not found: {}", dir.display()));
	}

	if !dir.is_dir() {
		return Err(eyre::eyre!("Path is not a directory: {}", dir.display()));
	}

	let mut entries = tokio::fs::read_dir(dir).await?;
	let mut config_files = Vec::new();

	while let Some(entry) = entries.next_entry().await? {
		let path = entry.path();
		if path.is_file() {
			if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
				match ext.to_lowercase().as_str() {
					"toml" | "json" | "json5" | "yaml" | "yml" => {
						config_files.push(path);
					}
					_ => {}
				}
			}
		}
	}

	if config_files.is_empty() {
		return Err(eyre::eyre!(
			"No recognizable config file found in directory: {}",
			dir.display()
		));
	}

	config_files.sort();

	Ok(config_files[0].clone())
}

/// Serialize the example configuration written by `--init`.
///
/// `toml` rejects a few values a [`Config`] can hold — for example a path that
/// is not valid UTF-8 — so the failure has to be reported instead of panicking
/// inside the init path.
fn serialize_example_config(config: &Config) -> eyre::Result<String> {
	toml::to_string_pretty(config).wrap_err("failed to serialize the example configuration")
}

pub async fn parse_config(cli: Cli, env_state: EnvState) -> eyre::Result<Config> {
	Ok(load_config(cli, env_state).await?.config)
}

// Keep the provenance of rules parsed by deserialize_rules until startup.
// Returning the public Config discards this guarantee: callers can edit it.
pub(crate) struct StartupConfig {
	config: Config,
	source: ConfigSource,
}

enum ConfigSource {
	File,
	Public,
}

pub(crate) async fn load_config(cli: Cli, env_state: EnvState) -> eyre::Result<StartupConfig> {
	if cli.init {
		warn!("Generating an example configuration to config.toml......");

		let example = serialize_example_config(&Config::full_example())?;

		let default_path = std::path::Path::new("config.toml");
		if tokio::fs::try_exists(default_path).await? {
			return Err(eyre::eyre!(
				"config.toml already exists in the current directory, aborting to avoid overwriting."
			));
		}

		tokio::fs::write(default_path, example).await?;
		return Err(Control("Done").into());
	}

	// Determine config path: either from --config or --dir
	let cfg_path = if let Some(config) = cli.config {
		config
	} else if let Some(dir) = cli.dir {
		find_config_in_dir(&dir).await?
	} else {
		return Err(eyre::eyre!(
			"Config file is required. Use -c/--config to specify the path, -d/--dir to specify a directory, or -h for help."
		));
	};

	if !cfg_path.exists() {
		return Err(eyre::eyre!("Config file not found: {}", cfg_path.display()));
	}

	let figmet = Figment::new();

	// Priority: TUIC_CONFIG_FORMAT > file extension
	let format = if let Some(ref env_format) = env_state.tuic_config_format {
		// TUIC_CONFIG_FORMAT has higher priority than file extension
		match env_format.to_lowercase().as_str() {
			"json" | "json5" => ConfigFormat::Json,
			"yaml" | "yml" => ConfigFormat::Yaml,
			"toml" => ConfigFormat::Toml,
			other => {
				return Err(eyre::eyre!(
					"Unsupported TUIC_CONFIG_FORMAT value {other:?}, expected one of: toml, json, json5, yaml, yml"
				));
			}
		}
	} else {
		// Fall back to file extension
		match cfg_path
			.extension()
			.and_then(|v| v.to_str())
			.unwrap_or_default()
			.to_lowercase()
			.as_str()
		{
			"json" | "json5" => ConfigFormat::Json,
			"yaml" | "yml" => ConfigFormat::Yaml,
			"toml" => ConfigFormat::Toml,
			other => {
				return Err(eyre::eyre!(
					"Cannot determine config format from file extension {other:?}, please use a .toml, .json, .json5, .yaml, \
					 or .yml file or set TUIC_CONFIG_FORMAT"
				));
			}
		}
	};
	let figmet = match format {
		ConfigFormat::Json => figmet.merge(Json5::file(&cfg_path)),
		ConfigFormat::Toml => figmet.merge(Toml::file(&cfg_path)),
		ConfigFormat::Yaml => figmet.merge(Yaml::file(&cfg_path)),
	};

	let mut config: Config = figmet.extract()?;

	config.migrate();
	config.validate()?;

	if config.data_dir.to_str() == Some("") {
		config.data_dir = std::env::current_dir()?
	} else if config.data_dir.is_relative() {
		config.data_dir = std::env::current_dir()?.join(config.data_dir);
		tokio::fs::create_dir_all(&config.data_dir).await?;
	} else {
		tokio::fs::create_dir_all(&config.data_dir).await?;
	};

	let base_dir = config.data_dir.clone();
	if let Some(ech) = &mut config.tls.ech {
		if ech.config.is_relative() {
			ech.config = base_dir.join(&ech.config);
		}
		if ech.private_key.is_relative() {
			ech.private_key = base_dir.join(&ech.private_key);
		}
	}
	config.tls.certificate = if config.tls.auto_ssl && config.tls.certificate.to_str() == Some("") {
		config.data_dir.join(format!("{}.cer.pem", config.tls.hostname))
	} else if config.tls.certificate.is_relative() {
		config.data_dir.join(&config.tls.certificate)
	} else {
		config.tls.certificate.clone()
	};

	config.tls.private_key = if config.tls.auto_ssl && config.tls.private_key.to_str() == Some("") {
		config.data_dir.join(format!("{}.key.pem", config.tls.hostname))
	} else if config.tls.private_key.is_relative() {
		base_dir.join(&config.tls.private_key)
	} else {
		config.tls.private_key.clone()
	};

	config.tls.check_files(config.tls.certificate_source()).await?;
	Ok(StartupConfig {
		config,
		source: ConfigSource::File,
	})
}

impl TlsConfig {
	async fn check_files(&self, source: CertificateSource) -> eyre::Result<()> {
		// Validate TLS cert/key files exist when they are required (not self-sign,
		// not ACME — ACME provisions them at runtime).
		if source == CertificateSource::Files {
			if !self.certificate.as_os_str().is_empty() && !tokio::fs::try_exists(&self.certificate).await? {
				eyre::bail!("TLS certificate file not found: {}", self.certificate.display());
			}
			if !self.private_key.as_os_str().is_empty() && !tokio::fs::try_exists(&self.private_key).await? {
				eyre::bail!("TLS private key file not found: {}", self.private_key.display());
			}
		}
		Ok(())
	}
}

pub(crate) enum RuntimeBackend {
	Quinn(CertificateSource),
	#[cfg(not(target_arch = "loongarch64"))]
	Quiche(CertificateSource),
}

pub(crate) struct RuntimeConfig {
	pub cfg: Config,
	pub backend: RuntimeBackend,
	pub rules: Vec<Rule>,
}

impl StartupConfig {
	pub(crate) fn from_public(mut config: Config) -> Self {
		config.migrate();
		Self {
			config,
			source: ConfigSource::Public,
		}
	}

	pub(crate) fn config(&self) -> &Config {
		&self.config
	}

	pub(crate) async fn into_runtime(self) -> eyre::Result<RuntimeConfig> {
		let mut cfg = self.config;
		let source = cfg.tls.certificate_source();
		let backend = match cfg.backend.mode {
			BackendMode::Quinn => {
				eyre::ensure!(
					cfg.tls.ech.is_none(),
					"tls.ech currently requires the quiche backend; rustls has no server ECH support"
				);
				RuntimeBackend::Quinn(source)
			}
			#[cfg(not(target_arch = "loongarch64"))]
			BackendMode::Quiche => RuntimeBackend::Quiche(source),
			#[cfg(target_arch = "loongarch64")]
			BackendMode::Quiche => eyre::bail!("Quiche is unavailable on LoongArch64; set backend.mode to \"quinn\""),
		};
		if matches!(self.source, ConfigSource::Public) {
			cfg.validate()?;
			// Library callers supply their own paths. Only the file loader
			// resolves relative paths against data_dir and creates directories.
			cfg.tls.check_files(source).await?;
		}
		for rule in &mut cfg.rules {
			// Public fields may have changed. Wind also accepts an empty
			// top-level target but omits it in Display. Preserve the old
			// startup diagnostic for that exceptional file input.
			if matches!(self.source, ConfigSource::Public) || rule.target.is_empty() {
				*rule = reparse_rule(rule)?;
			}
		}
		let rules = routing_rules(&cfg.acl, std::mem::take(&mut cfg.rules))?;
		Ok(RuntimeConfig { cfg, backend, rules })
	}
}

// Wind 0.4 has neither Rule::validate nor Clone. Use its grammar for
// untrusted public values and for the borrowed router constructor.
pub(crate) fn reparse_rule(rule: &Rule) -> eyre::Result<Rule> {
	let line = rule.to_string();
	Rule::parse(&line).wrap_err_with(|| format!("configured routing rule {line:?} cannot be re-parsed"))
}

pub(crate) fn routing_rules(acl: &[AclRule], explicit: Vec<Rule>) -> eyre::Result<Vec<Rule>> {
	if acl.is_empty() {
		return Ok(explicit);
	}
	let mut rules = crate::legacy::acl_to_rules(acl)?;
	tracing::info!("[router] converted {} legacy ACL rule(s) to Metacubex format", acl.len());
	rules.extend(explicit);
	Ok(rules)
}

#[cfg(test)]
mod tests {
	use std::{
		env, fs,
		net::{Ipv6Addr, SocketAddr, SocketAddrV6},
	};

	use tempfile::tempdir;

	use super::*;
	use crate::legacy::{AclPortSpec, AclProtocol};


	#[tokio::test]
	async fn file_startup_moves_parsed_rules_after_legacy_acl() -> eyre::Result<()> {
		let dir = tempdir()?;
		for (ext, input) in [
			(
				"toml",
				"self_sign = true\nacl = 'first example.invalid'\nrules = ['DOMAIN,example.invalid,second']",
			),
			(
				"json5",
				"{self_sign:true, acl:'first example.invalid', rules:['DOMAIN,example.invalid,second']}",
			),
			(
				"yaml",
				"self_sign: true\nacl: first example.invalid\nrules: ['DOMAIN,example.invalid,second']",
			),
		] {
			let path = dir.path().join(format!("config.{ext}"));
			fs::write(&path, input)?;
			let cli = Cli {
				config: Some(path),
				dir: None,
				init: false,
			};
			let file = load_config(cli, EnvState::default()).await?;
			let target = file.config().rules[0].target.as_ptr();
			let runtime = file.into_runtime().await?;
			assert!(matches!(
				runtime.backend,
				RuntimeBackend::Quinn(CertificateSource::SelfSigned)
			));
			assert_eq!(runtime.rules.len(), 2);
			assert_eq!(runtime.rules[0].target, "first");
			assert_eq!(runtime.rules[1].target, "second");
			assert_eq!(runtime.rules[1].target.as_ptr(), target);
		}
		// An empty target used to fail during the router's render/parse pass.
		let path = dir.path().join("empty.toml");
		fs::write(&path, "rules = ['MATCH,']")?;
		let cli = Cli {
			config: Some(path),
			dir: None,
			init: false,
		};
		let file = load_config(cli, EnvState::default()).await?;
		let err = file
			.into_runtime()
			.await
			.err()
			.ok_or_else(|| eyre::eyre!("accepted empty target"))?;
		assert!(err.to_string().contains("cannot be re-parsed"), "{err:#}");
		Ok(())
	}

	#[tokio::test]
	async fn startup_checks_public_config_after_file_migration() -> eyre::Result<()> {
		let mut cfg = test_parse_config("self_sign = true\ngso = false", ".toml").await?;
		cfg.backend.quinn.gso = true;
		let runtime = StartupConfig::from_public(cfg).into_runtime().await?;
		assert!(runtime.cfg.backend.quinn.gso, "legacy values are consumed once");

		let mut cfg = runtime.cfg;
		cfg.outbound.default.kind = "socks5".into();
		let err = crate::run(cfg)
			.await
			.err()
			.ok_or_else(|| eyre::eyre!("accepted missing SOCKS address"))?;
		assert!(err.to_string().contains("no usable `addr`"), "{err:#}");

		let mut cfg = Config::default();
		cfg.tls.ech = Some(EchConfig {
			config: "unused".into(),
			private_key: "unused".into(),
		});
		let err = crate::run(cfg)
			.await
			.err()
			.ok_or_else(|| eyre::eyre!("accepted ECH on Quinn"))?;
		assert!(err.to_string().contains("tls.ech currently requires"), "{err:#}");

		let dir = tempdir()?;
		let mut cfg = Config::default();
		cfg.tls.certificate = dir.path().join("missing.pem");
		let err = crate::run(cfg)
			.await
			.err()
			.ok_or_else(|| eyre::eyre!("accepted missing TLS file"))?;
		assert!(err.to_string().contains("TLS certificate file not found"), "{err:#}");
		Ok(())
	}

	#[tokio::test]
	async fn startup_rejects_invalid_legacy_conditions_and_handshake_options() -> eyre::Result<()> {
		let mut cfg = Config::default();
		cfg.experimental.early_auth = true;
		let err = crate::run(cfg)
			.await
			.err()
			.ok_or_else(|| eyre::eyre!("accepted early auth"))?;
		assert!(err.to_string().contains("zero_rtt_handshake"), "{err:#}");

		let mut cfg = Config::default();
		let mut acl = crate::legacy::parse_acl_rule("reject example.invalid 443")?;
		acl.addr = AclAddress::Domain(String::new());
		cfg.acl.push(acl);
		let err = crate::run(cfg)
			.await
			.err()
			.ok_or_else(|| eyre::eyre!("accepted invalid ACL"))?;
		assert!(err.to_string().contains("cannot be lowered"), "{err:#}");
		Ok(())
	}

	#[test]
	fn config_sections_reject_ambiguity() {
		for input in [
			"[experiment]\n[experimental]",
			"[tls]\nprefer-post-quantum = true\nprefer_post_quantum = false",
			"[security]\nprefer-post-quantum = true\nprefer_post_quantum = false",
			"[experimental]\nhandshake_bufffer = false",
		] {
			assert!(toml::from_str::<Config>(input).is_err(), "{input}");
		}
	}

	#[tokio::test]
	async fn security_and_handshake_settings() -> eyre::Result<()> {
		let cfg = test_parse_config(
			r#"
early_auth = false
zero_rtt_handshake = false
[tls]
prefer_post_quantum = true
[experiment]
drop_loopback = true
drop_private = false
zero_rtt_handshake = true
early_auth = true
handshake_buffer = false
fast_handshake_recovery = true
handshake_copy = true
handshake_copy_delay = "0ms"
[security]
drop_loopback = false
prefer-post-quantum = false
"#,
			".toml",
		)
		.await?;
		assert!(cfg.zero_rtt_handshake && cfg.experimental.early_auth);
		assert!(!cfg.security.drop_loopback && !cfg.security.drop_private);
		assert!(!cfg.security.prefer_post_quantum);
		assert_eq!(cfg.experimental.handshake_buffer, Some(false));
		assert_eq!(cfg.experimental.fast_handshake_recovery, Some(true));
		assert_eq!(cfg.experimental.handshake_copy, Some(true));
		assert!(cfg.experimental.handshake_copy_delay.is_zero());
		let text = toml::to_string(&cfg)?;
		let parsed: toml::Value = toml::from_str(&text)?;
		assert_eq!(parsed["security"]["drop_private"].as_bool(), Some(false));
		assert_eq!(parsed["security"]["prefer-post-quantum"].as_bool(), Some(false));
		assert!(parsed["experimental"].get("drop_loopback").is_none());
		assert!(parsed["tls"].get("prefer-post-quantum").is_none());
		assert!(parsed.get("early_auth").is_none());
		assert_eq!(toml::from_str::<Config>(&text)?.experimental.handshake_copy, Some(true));
		assert!(
			test_parse_config("[experimental]\nhandshake_copy = true", ".toml")
				.await
				.is_err()
		);
		let old = test_parse_config(
			r#"{"experimental":{"drop_loopback":false},"tls":{"prefer-post-quantum":false}}"#,
			".json",
		)
		.await?;
		assert!(!old.security.drop_loopback && old.security.drop_private && !old.security.prefer_post_quantum);
		assert_eq!(old.experimental.handshake_copy, None);
		assert_eq!(old.experimental.handshake_copy_delay, std::time::Duration::from_millis(10));
		Ok(())
	}

	#[tokio::test]
	async fn early_auth_config_roundtrip() -> eyre::Result<()> {
		assert!(!test_parse_config("", ".toml").await?.experimental.early_auth);
		assert!(test_parse_config("early_auth = true", ".toml").await.is_err());
		for (text, ext) in [
			("early_auth = true\nzero_rtt_handshake = true", ".toml"),
			(r#"{"early_auth":true,"zero_rtt_handshake":true}"#, ".json"),
			("early_auth: true\nzero_rtt_handshake: true", ".yaml"),
		] {
			let cfg = test_parse_config(text, ext).await?;
			assert!(cfg.experimental.early_auth);
			assert!(toml::from_str::<Config>(&toml::to_string(&cfg)?)?.experimental.early_auth);
		}
		assert!(
			test_parse_config(
				"early_auth = true\nzero_rtt_handshake = true\n[backend]\nmode = 'quiche'",
				".toml"
			)
			.await
			.is_err()
		);
		Ok(())
	}

	#[tokio::test]
	async fn prefer_post_quantum_config_roundtrip() -> eyre::Result<()> {
		let default = test_parse_config("", ".toml").await?;
		assert_eq!(default.security.prefer_post_quantum, PREFER_POST_QUANTUM_DEFAULT);
		for key in ["prefer-post-quantum", "prefer_post_quantum"] {
			let cfg = test_parse_config(&format!("[tls]\n{key} = true"), ".toml").await?;
			assert!(cfg.security.prefer_post_quantum);
			let disabled = test_parse_config(&format!("[tls]\n{key} = false"), ".toml").await?;
			assert!(!disabled.security.prefer_post_quantum);
		}
		let toggled = test_parse_config(
			&format!("[tls]\nprefer-post-quantum = {}", !PREFER_POST_QUANTUM_DEFAULT),
			".toml",
		)
		.await?;
		assert!(toml::to_string(&toggled.security)?.contains("prefer-post-quantum"));
		Ok(())
	}

	#[test]
	fn certificate_source_preserves_self_signed_precedence() {
		for (self_sign, auto_ssl, expected) in [
			(false, false, CertificateSource::Files),
			(false, true, CertificateSource::Acme),
			(true, false, CertificateSource::SelfSigned),
			(true, true, CertificateSource::SelfSigned),
		] {
			let tls = TlsConfig {
				self_sign,
				auto_ssl,
				..Default::default()
			};
			assert_eq!(tls.certificate_source(), expected);
		}
	}

	#[tokio::test]
	async fn ech_config_roundtrip_and_relative_paths() -> eyre::Result<()> {
		let cfg = test_parse_config("[tls.ech]\nconfig = 'ech.config'\nprivate_key = 'ech.key'", ".toml").await?;
		let ech = cfg.tls.ech.as_ref().ok_or_else(|| eyre::eyre!("missing ECH config"))?;
		assert_eq!(ech.config, cfg.data_dir.join("ech.config"));
		assert_eq!(ech.private_key, cfg.data_dir.join("ech.key"));
		let roundtrip: Config = serde_json::from_str(&serde_json::to_string(&cfg)?)?;
		assert_eq!(roundtrip.tls.ech.as_ref().map(|e| &e.config), Some(&ech.config));
		assert!(serde_json::from_str::<EchConfig>(r#"{"config":"test"}"#).is_err());
		assert!(TlsConfig::default().ech.is_none());
		Ok(())
	}

	async fn test_parse_config(config_content: &str, extension: &str) -> eyre::Result<Config> {
		test_parse_config_with_env(config_content, extension, EnvState::default()).await
	}

	async fn test_parse_config_with_env(config_content: &str, extension: &str, env_state: EnvState) -> eyre::Result<Config> {
		let temp_dir = tempdir().unwrap();
		let config_path = temp_dir.path().join(format!("config{}", extension));

		fs::write(&config_path, config_content).unwrap();

		// Temporarily set command line arguments for clap to parse
		let os_args = vec![
			"test_binary".to_owned(),
			"--config".to_owned(),
			config_path.to_string_lossy().into_owned(),
		];

		// Parse CLI with test arguments
		let cli = Cli::try_parse_from(os_args)?;

		// Call parse_config with the CLI and env_state
		parse_config(cli, env_state).await
	}

	#[tokio::test]
	async fn shared_windows_override_old_server_fields_independently() -> eyre::Result<()> {
		let text = r#"
send_window = 111
receive_window = 222
[quic]
send_window = 333
receive_window = 444
initial_mtu = 1400
[backend]
receive_window = 8388608
[backend.quiche]
send_window = 555
receive_window = 666
"#;
		let mut cfg = test_parse_config(text, ".toml").await?;
		cfg.migrate();
		assert_eq!(cfg.backend.quinn.initial_mtu, 1400);
		assert_eq!(cfg.backend.quinn.send_window, 111);
		assert_eq!(cfg.backend.quiche.send_window, 555);
		assert_eq!(cfg.backend.quinn.receive_window, 8 * 1024 * 1024);
		assert_eq!(cfg.backend.quiche.receive_window, 8 * 1024 * 1024);
		let output = toml::to_string(&cfg)?;
		assert_eq!(output.matches("receive_window =").count(), 1);
		let parsed = test_parse_config(&output, ".toml").await?;
		assert_eq!(parsed.backend.quinn.send_window, 111);
		assert_eq!(parsed.backend.quiche.send_window, 555);
		Ok(())
	}

	#[tokio::test]
	async fn shared_windows_report_the_invalid_field() -> eyre::Result<()> {
		for (key, bad) in [
			("send_window", "-1"),
			("receive_window", "4294967296"),
			("receive_window", "null"),
		] {
			let text = format!(r#"{{"backend":{{"{key}":{bad}}}}}"#);
			let error = test_parse_config(&text, ".json")
				.await
				.err()
				.ok_or_else(|| eyre::eyre!("accepted invalid {key}"))?;
			assert!(error.to_string().contains(&format!("backend.{key}")), "{error:#}");
		}
		Ok(())
	}

	#[tokio::test]
	async fn shared_windows_in_server_files() -> eyre::Result<()> {
		for (text, ext) in [
			(
				r#"{backend:{mode:"quiche",send_window:123456,receive_window:654321}}"#,
				".json5",
			),
			("backend:\n  send_window: 123456\n  receive_window: 654321", ".yaml"),
		] {
			let cfg = test_parse_config(text, ext).await?;
			let q = &cfg.backend.quinn;
			let c = &cfg.backend.quiche;
			assert_eq!((q.send_window, q.receive_window), (123456, 654321));
			assert_eq!((c.send_window, c.receive_window), (123456, 654321));
		}
		Ok(())
	}

	#[tokio::test]
	async fn partial_log_settings_keep_defaults() -> eyre::Result<()> {
		for (text, ext) in [
			("[log]\nformat = 'json'\ncompact = false", ".toml"),
			(r#"{"log":{"format":"json","compact":false}}"#, ".json"),
			("{log: {format: 'json', compact: false,}}", ".json5"),
			("log:\n  format: json\n  compact: false", ".yaml"),
		] {
			let cfg = test_parse_config(text, ext).await?;
			assert_eq!(cfg.log.format, LogFormat::Json);
			assert!(!cfg.log.compact);
			assert_eq!(cfg.log.log_rotation, LogRotation::Never);
		}
		let cfg = test_parse_config("[log]\nlog_rotation = 'daily'", ".toml").await?;
		assert_eq!(cfg.log.format, LogFormat::Text);
		assert!(cfg.log.compact);
		let parsed: Config = toml::from_str(&toml::to_string(&cfg)?)?;
		assert_eq!(parsed.log.log_rotation, LogRotation::Daily);
		assert!(toml::from_str::<Config>("[log]\nlog_rotation = 'invalid'").is_err());
		assert!(toml::from_str::<Config>("[log]\nlog_rotaton = 'daily'").is_err());
		Ok(())
	}

	#[tokio::test]
	async fn test_valid_toml_config() -> eyre::Result<()> {
		let config = include_str!("../tests/config/valid_toml_config.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		assert_eq!(result.log_level, LogLevel::Warn);
		assert_eq!(result.server, "127.0.0.1:8080".parse::<SocketAddr>().unwrap());
		assert!(!result.udp_relay_ipv6);
		assert!(result.zero_rtt_handshake);

		assert!(result.tls.self_sign);
		assert!(result.tls.auto_ssl);
		assert_eq!(result.tls.hostname, "testhost");
		assert_eq!(result.tls.acme_email, "admin@example.com");
		assert_eq!(result.backend.quinn.initial_mtu, 1400);
		assert_eq!(result.backend.quinn.min_mtu, 1300);
		assert_eq!(result.backend.quinn.send_window, 10000000);
		assert_eq!(result.backend.quinn.congestion_control.controller, CongestionController::Bbr);
		assert_eq!(result.backend.quinn.congestion_control.initial_window, 2000000);

		let uuid1 = Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").unwrap();
		let uuid2 = Uuid::parse_str("123e4567-e89b-12d3-a456-426614174001").unwrap();
		assert_eq!(result.users.get(&uuid1), Some(&"password1".to_string()));
		assert_eq!(result.users.get(&uuid2), Some(&"password2".to_string()));

		let _ = tokio::fs::remove_dir_all("__test__custom_data").await;
		Ok(())
	}

	#[tokio::test]
	async fn test_json_config() {
		let config = include_str!("../tests/config/json_config.json");

		// Create dummy cert/key files referenced by the test config.
		let data_dir = std::path::Path::new("__test__legacy_data");
		let _ = std::fs::create_dir_all(data_dir);
		let _ = std::fs::write(data_dir.join("old_cert.pem"), b"dummy");
		let _ = std::fs::write(data_dir.join("old_key.pem"), b"dummy");

		let result = test_parse_config(config, ".json").await.unwrap();

		assert_eq!(result.log_level, LogLevel::Error);
		assert_eq!(
			result.server,
			SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8443, 0, 0))
		);

		let uuid = Uuid::parse_str("123e4567-e89b-12d3-a456-426614174002").unwrap();
		assert_eq!(result.users.get(&uuid), Some(&"old_password".to_string()));

		assert!(!result.tls.self_sign);
		assert!(result.data_dir.ends_with("__test__legacy_data"));
		let _ = tokio::fs::remove_dir_all("__test__legacy_data").await;
	}

	#[tokio::test]
	async fn test_path_handling() {
		let config = include_str!("../tests/config/path_handling.toml");

		// Create dummy cert/key files referenced by the test config.
		let certs_dir = std::path::Path::new("__test__relative_path").join("certs");
		let _ = std::fs::create_dir_all(&certs_dir);
		let _ = std::fs::write(certs_dir.join("server.crt"), b"dummy");
		let _ = std::fs::write(certs_dir.join("server.key"), b"dummy");

		let result = test_parse_config(config, ".toml").await.unwrap();

		let current_dir = env::current_dir().unwrap();

		assert_eq!(result.data_dir, current_dir.join("__test__relative_path"));

		assert_eq!(
			result.tls.certificate,
			current_dir.join("__test__relative_path").join("certs/server.crt")
		);
		assert_eq!(
			result.tls.private_key,
			current_dir.join("__test__relative_path").join("certs/server.key")
		);

		let _ = tokio::fs::remove_dir_all("__test__relative_path").await;
	}

	#[tokio::test]
	async fn test_auto_ssl_path_generation() {
		let config = include_str!("../tests/config/auto_ssl_path_generation.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		let expected_cert = env::current_dir()
			.unwrap()
			.join("__test__ssl_data")
			.join("example.com.cer.pem");

		let expected_key = env::current_dir()
			.unwrap()
			.join("__test__ssl_data")
			.join("example.com.key.pem");

		assert_eq!(result.tls.certificate, expected_cert);
		assert_eq!(result.tls.private_key, expected_key);

		let _ = tokio::fs::remove_dir_all("__test__ssl_data").await;
	}

	#[tokio::test]
	async fn test_error_handling() {
		let config = "invalid toml content";
		let result = test_parse_config(config, ".toml").await;
		assert!(result.is_err());

		let config = "{ invalid json }";
		let result = test_parse_config(config, ".json").await;
		assert!(result.is_err());

		// Test non-existent configuration files - should fail when trying to
		// parse
		let result = Cli::try_parse_from(vec!["test_binary", "--config", "non_existent.toml"]);
		// This will succeed at parsing CLI level, but fail when actually
		// loading the file
		if let Ok(cli) = result {
			assert!(cli.config.is_some());
			assert!(!cli.config.unwrap().exists());
		}

		// Test missing configuration file parameters - should fail at CLI
		// parsing level
		let result = Cli::try_parse_from(vec!["test_binary"]);
		// This should succeed because --config is optional in CLI definition
		assert!(result.is_ok());
		let cli = result.unwrap();
		assert!(cli.config.is_none());
	}

	#[tokio::test]
	async fn test_outbound_no_configuration() {
		// Test that when no outbound configuration is provided, default is used
		let config = include_str!("../tests/config/outbound_no_configuration.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		// Should have default outbound configuration
		assert_eq!(result.outbound.default.kind, "direct");
		assert_eq!(result.outbound.named.len(), 0);
	}

	#[tokio::test]
	async fn test_outbound_valid_with_default() {
		// Test that when named outbound rules exist with a proper default,
		// validation passes
		let config = include_str!("../tests/config/outbound_valid_with_default.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		// Should have default and named outbound configurations
		assert_eq!(result.outbound.default.kind, "direct");
		assert_eq!(result.outbound.named.len(), 2);

		let prefer_v4 = result.outbound.named.get("prefer_v4").unwrap();
		assert_eq!(prefer_v4.kind, "direct");
		assert_eq!(prefer_v4.ip_mode, Some(StackPrefer::V4first));
		assert_eq!(prefer_v4.bind_ipv4, vec!["2.4.6.8".parse::<std::net::Ipv4Addr>().unwrap()]);
		assert_eq!(prefer_v4.bind_device, Some("eth233".to_string()));

		let socks5 = result.outbound.named.get("through_socks5").unwrap();
		assert_eq!(socks5.kind, "socks5");
		assert_eq!(socks5.addr, Some("127.0.0.1:1080".to_string()));
		assert_eq!(socks5.username, Some("optional".to_string()));
		assert_eq!(socks5.password, Some("optional".to_string()));
	}

	#[test]
	fn rejects_unknown_default_and_named_outbound_types() {
		let mut cfg = Config::default();
		cfg.outbound.default.kind = "sock5".into();
		assert!(cfg.validate_outbound_rules().is_err());
		let rule = cfg.outbound.default.clone();
		cfg.outbound.default.kind = "direct".into();
		cfg.outbound.named.insert("upstream".into(), rule);
		assert!(cfg.validate_outbound_rules().is_err());
	}

	#[tokio::test]
	async fn socks5_outbound_without_an_address_is_rejected_at_parse_time() {
		// The server must refuse to start instead of silently lowering the
		// rule to an empty proxy address that fails on every connection.
		let config = r#"
data_dir = "__test__socks5_addr_data"

[users]
"123e4567-e89b-12d3-a456-426614174000" = "password1"

[tls]
self_sign = true

[outbound.default]
type = "direct"

[outbound.through_socks5]
type = "socks5"
username = "optional"
password = "optional"
"#;

		let result = test_parse_config(config, ".toml").await;
		let _ = tokio::fs::remove_dir_all("__test__socks5_addr_data").await;

		// `Config` intentionally has no `Debug`, so inspect the error instead
		// of unwrapping the `Result` value.
		let message = match result {
			Err(err) => err.to_string(),
			Ok(_) => panic!("a socks5 outbound without `addr` must fail config parsing"),
		};
		assert!(
			message.contains("socks5") && message.contains("addr"),
			"the error must name the offending rule field, got: {message}"
		);
		assert!(
			message.contains("through_socks5"),
			"the error must name the offending rule, got: {message}"
		);
	}

	#[tokio::test]
	async fn empty_socks5_address_is_rejected_at_parse_time() {
		// An explicitly blank address is as unusable as a missing one, and it
		// used to reach the SOCKS5 client verbatim.
		let config = r#"
data_dir = "__test__socks5_blank_addr_data"

[users]
"123e4567-e89b-12d3-a456-426614174000" = "password1"

[tls]
self_sign = true

[outbound.default]
type = "socks5"
addr = "   "
"#;

		let result = test_parse_config(config, ".toml").await;
		let _ = tokio::fs::remove_dir_all("__test__socks5_blank_addr_data").await;

		let message = match result {
			Err(err) => err.to_string(),
			Ok(_) => panic!("a blank socks5 address must fail config parsing"),
		};
		assert!(
			message.contains("socks5") && message.contains("\"default\""),
			"the error must name the offending rule field, got: {message}"
		);
	}

	#[tokio::test]
	async fn test_outbound_with_legacy_ip_mode_aliases() {
		// Test backward compatibility with old ip_mode values like "prefer_v4",
		// "only_v4" etc.
		let config = include_str!("../tests/config/outbound_with_legacy_ip_mode_aliases.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		// Verify default uses prefer_v4 (which maps to V4first)
		assert_eq!(result.outbound.default.ip_mode, Some(StackPrefer::V4first));

		// Verify named rules with legacy aliases
		let prefer_v6 = result.outbound.named.get("prefer_v6_rule").unwrap();
		assert_eq!(prefer_v6.ip_mode, Some(StackPrefer::V6first));

		let only_v4 = result.outbound.named.get("only_v4_rule").unwrap();
		assert_eq!(only_v4.ip_mode, Some(StackPrefer::V4only));

		let only_v6 = result.outbound.named.get("only_v6_rule").unwrap();
		assert_eq!(only_v6.ip_mode, Some(StackPrefer::V6only));
	}

	#[tokio::test]
	async fn test_acl_parsing() {
		let config = include_str!("../tests/config/acl_parsing.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		assert_eq!(result.acl.len(), 10);

		// Test first rule: "allow localhost udp/53"
		let rule1 = &result.acl[0];
		assert_eq!(rule1.outbound, "allow");
		assert_eq!(rule1.addr, AclAddress::Localhost);
		assert!(rule1.ports.is_some());
		let ports1 = rule1.ports.as_ref().unwrap();
		assert_eq!(ports1.entries.len(), 1);
		assert_eq!(ports1.entries[0].protocol, Some(AclProtocol::Udp));
		assert_eq!(ports1.entries[0].port_spec, AclPortSpec::Single(53));
		assert!(rule1.hijack.is_none());

		// Test complex ports rule: "allow localhost
		// udp/53,tcp/80,tcp/443,udp/443"
		let rule2 = &result.acl[1];
		assert_eq!(rule2.outbound, "allow");
		assert_eq!(rule2.addr, AclAddress::Localhost);
		let ports2 = rule2.ports.as_ref().unwrap();
		assert_eq!(ports2.entries.len(), 4);

		// Test CIDR rule: "reject 10.6.0.0/16"
		let rule4 = &result.acl[3];
		assert_eq!(rule4.outbound, "reject");
		assert_eq!(rule4.addr, AclAddress::Cidr("10.6.0.0/16".to_string()));

		// Test wildcard domain: "allow *.google.com"
		let rule6 = &result.acl[5];
		assert_eq!(rule6.outbound, "allow");
		assert_eq!(rule6.addr, AclAddress::WildcardDomain("*.google.com".to_string()));

		// Test hijack rule: "default 8.8.4.4 udp/53 1.1.1.1"
		let rule10 = &result.acl[9];
		assert_eq!(rule10.outbound, "default");
		assert_eq!(rule10.addr, AclAddress::Ip("8.8.4.4".to_string()));
		assert!(rule10.ports.is_some());
		assert_eq!(rule10.hijack, Some("1.1.1.1".to_string()));
	}

	#[tokio::test]
	async fn test_acl_parsing_edge_cases() {
		use serde::de::value::StrDeserializer;

		// Test individual parsing functions using serde Deserialize
		let addr: AclAddress =
			serde::Deserialize::deserialize(StrDeserializer::<serde::de::value::Error>::new("localhost")).unwrap();
		assert_eq!(addr, AclAddress::Localhost);

		let addr: AclAddress =
			serde::Deserialize::deserialize(StrDeserializer::<serde::de::value::Error>::new("*.example.com")).unwrap();
		assert_eq!(addr, AclAddress::WildcardDomain("*.example.com".to_string()));

		let addr: AclAddress =
			serde::Deserialize::deserialize(StrDeserializer::<serde::de::value::Error>::new("192.168.1.0/24")).unwrap();
		assert_eq!(addr, AclAddress::Cidr("192.168.1.0/24".to_string()));

		let addr: AclAddress =
			serde::Deserialize::deserialize(StrDeserializer::<serde::de::value::Error>::new("127.0.0.1")).unwrap();
		assert_eq!(addr, AclAddress::Ip("127.0.0.1".to_string()));

		let addr: AclAddress =
			serde::Deserialize::deserialize(StrDeserializer::<serde::de::value::Error>::new("example.com")).unwrap();
		assert_eq!(addr, AclAddress::Domain("example.com".to_string()));

		// Test port parsing
		let ports: AclPorts =
			serde::Deserialize::deserialize(StrDeserializer::<serde::de::value::Error>::new("80,443,1000-2000,udp/53"))
				.unwrap();
		assert_eq!(ports.entries.len(), 4);
		assert_eq!(ports.entries[0].port_spec, AclPortSpec::Single(80));
		assert_eq!(ports.entries[2].port_spec, AclPortSpec::Range(1000, 2000));
		assert_eq!(ports.entries[3].protocol, Some(AclProtocol::Udp));

		// Test rule parsing
		let rule = crate::legacy::parse_acl_rule("allow google.com 80,443").unwrap();
		assert_eq!(rule.outbound, "allow");
		assert_eq!(rule.addr, AclAddress::Domain("google.com".to_string()));
		assert!(rule.ports.is_some());
		assert!(rule.hijack.is_none());
	}

	#[tokio::test]
	async fn test_default_values() {
		// Test minimal configuration with defaults
		let config = include_str!("../tests/config/default_values.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		// Check default values
		assert_eq!(result.log_level, LogLevel::Info);
		assert_eq!(result.server, "[::]:8443".parse::<SocketAddr>().unwrap());
		assert!(result.udp_relay_ipv6);
		assert!(!result.zero_rtt_handshake);
		assert!(result.dual_stack);
		assert_eq!(result.auth_timeout, Duration::from_secs(3));
		assert_eq!(result.task_negotiation_timeout, Duration::from_secs(3));
		assert_eq!(result.gc_interval, Duration::from_secs(10));
		assert_eq!(result.gc_lifetime, Duration::from_secs(30));
		assert_eq!(result.max_external_packet_size, 1500);
		assert_eq!(result.stream_timeout, Duration::from_secs(60));
		assert_eq!(result.udp_idle_timeout, Duration::from_secs(60));
	}
	#[tokio::test]
	async fn test_invalid_uuid() {
		let config = include_str!("../tests/config/invalid_uuid.toml");

		let result = test_parse_config(config, ".toml").await;
		assert!(result.is_err());
	}

	#[tokio::test]
	async fn test_invalid_socket_addr() {
		let config = include_str!("../tests/config/invalid_socket_addr.toml");

		let result = test_parse_config(config, ".toml").await;
		assert!(result.is_err());
	}

	#[tokio::test]
	async fn test_duration_parsing() {
		let config = include_str!("../tests/config/duration_parsing.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		assert_eq!(result.auth_timeout, Duration::from_secs(5));
		assert_eq!(result.task_negotiation_timeout, Duration::from_secs(10));
		assert_eq!(result.gc_interval, Duration::from_secs(30));
		assert_eq!(result.gc_lifetime, Duration::from_secs(60));
		assert_eq!(result.stream_timeout, Duration::from_secs(120));
		assert_eq!(result.udp_idle_timeout, Duration::ZERO);
	}

	#[tokio::test]
	async fn test_empty_acl() {
		let config = include_str!("../tests/config/empty_acl.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();
		assert_eq!(result.acl.len(), 0);
	}

	#[tokio::test]
	async fn test_acl_comments_and_whitespace() {
		let config = include_str!("../tests/config/acl_comments_and_whitespace.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();
		// Should have 3 rules
		assert_eq!(result.acl.len(), 3);
	}

	#[tokio::test]
	async fn bbr3_lfn_server_config() {
		let config = test_parse_config(
			"server = '127.0.0.1:8443'\n[backend.quinn.congestion_control]\ncontroller = 'bbr3-lfn'\ninitial_window = 40500",
			".toml",
		)
		.await
		.unwrap();
		let cc = config.backend.quinn.congestion_control;
		assert_eq!(cc.controller, CongestionController::Bbr3Lfn);
		assert_eq!(cc.initial_window, 40500);
	}

	#[tokio::test]
	async fn test_congestion_control_variants() {
		let config_bbr = include_str!("../tests/config/congestion_control_bbr.toml");

		let result = test_parse_config(config_bbr, ".toml").await.unwrap();
		assert_eq!(result.backend.quinn.congestion_control.controller, CongestionController::Bbr);

		// note: lowercase 'newreno' is the valid variant
		let config_new_reno = include_str!("../tests/config/congestion_control_newreno.toml");

		let result = test_parse_config(config_new_reno, ".toml").await.unwrap();
		assert_eq!(
			result.backend.quinn.congestion_control.controller,
			CongestionController::NewReno
		);
	}

	#[tokio::test]
	async fn test_backend_mode_quiche_and_subsections() {
		// New `[backend]` layout: mode selects the implementation, and each
		// backend has its own tuning subsection.
		let config = r#"
server = "127.0.0.1:8080"

[backend]
mode = "quiche"

[backend.quinn]
initial_mtu = 1400

[backend.quiche]
max_concurrent_bi_streams = 50
zero_rtt = true
max_idle_time = "45s"
max_outstanding_sent_packets = 100000

[backend.quiche.congestion_control]
initial_window = 40500
"#;
		let result = test_parse_config(config, ".toml").await.unwrap();
		assert_eq!(result.backend.mode, BackendMode::Quiche);
		assert_eq!(result.backend.quinn.initial_mtu, 1400);
		assert_eq!(result.backend.quiche.max_concurrent_bi_streams, 50);
		assert!(result.backend.quiche.zero_rtt);
		assert_eq!(result.backend.quiche.max_idle_time, Duration::from_secs(45));
		let quiche = &result.backend.quiche;
		assert_eq!(quiche.max_outstanding_sent_packets.map(|n| n.get()), Some(100_000));
		assert_eq!(quiche.congestion_control.initial_window, Some(40_500));
		#[cfg(not(target_arch = "loongarch64"))]
		{
			let opts = crate::plugin::quiche_connection_opts(&result);
			assert_eq!(opts.cc.max_outstanding_sent_packets, quiche.max_outstanding_sent_packets);
			assert_eq!(opts.cc.initial_cwnd_bytes, Some(40_500));
		}
		let roundtrip: QuicheConfig = toml::from_str(&toml::to_string(quiche).unwrap()).unwrap();
		assert_eq!(roundtrip.max_outstanding_sent_packets, quiche.max_outstanding_sent_packets);
		assert_eq!(roundtrip.congestion_control.initial_window, Some(40_500));
		assert!(toml::from_str::<QuicheConfig>("max_outstanding_sent_packets = 0").is_err());
		let defaults = QuicheConfig::default();
		assert!(defaults.max_outstanding_sent_packets.is_none());
		assert!(defaults.congestion_control.initial_window.is_none());
	}

	#[tokio::test]
	async fn test_backend_mode_defaults_to_quinn() {
		let result = test_parse_config("server = \"127.0.0.1:8080\"\n", ".toml").await.unwrap();
		assert_eq!(result.backend.mode, BackendMode::Quinn);
	}

	#[tokio::test]
	async fn test_legacy_quic_section_migrates_to_backend_quinn() {
		// A deprecated top-level `[quic]` section must still load, migrating
		// into `backend.quinn`.
		let config = r#"
server = "127.0.0.1:8080"

[quic]
initial_mtu = 1456
send_window = 12345678
"#;
		let result = test_parse_config(config, ".toml").await.unwrap();
		assert_eq!(result.backend.mode, BackendMode::Quinn);
		assert_eq!(result.backend.quinn.initial_mtu, 1456);
		assert_eq!(result.backend.quinn.send_window, 12345678);
	}

	#[tokio::test]
	async fn test_backward_compatibility_standard_json() {
		// Test backward compatibility with standard JSON format
		let json_config = include_str!("../tests/config/backward_compatibility_standard_json.json");

		let result = test_parse_config(json_config, ".json").await;
		assert!(result.is_ok(), "Standard JSON should be parseable by JSON5");
	}
	#[tokio::test]
	async fn test_legacy_field_migration_json() {
		// Test legacy field migration with JSON format
		let config = include_str!("../tests/config/legacy_field_migration_json.json");

		let result = test_parse_config(config, ".json").await.unwrap();

		// Verify migration worked
		assert!(result.tls.self_sign);
		assert!(result.tls.certificate.ends_with("cert.pem"));
		assert!(result.tls.private_key.ends_with("key.pem"));
		assert_eq!(result.tls.hostname, "example.com");
		assert_eq!(result.backend.quinn.congestion_control.controller, CongestionController::Bbr);
		assert_eq!(result.backend.quinn.max_idle_time, Duration::from_secs(60));
		assert_eq!(result.backend.quinn.initial_mtu, 1500);
	}

	#[tokio::test]
	async fn test_yaml_config_format() {
		// Test YAML config format with .yaml extension
		// Note: test_parse_config helper trims whitespace which breaks YAML
		// indentation, so we keep indentation minimal and avoid deeply nested
		// structures
		let config = include_str!("../tests/config/yaml_config_format.yaml");

		let result = test_parse_config(config, ".yaml").await.unwrap();
		assert_eq!(result.log_level, LogLevel::Warn);
		assert_eq!(result.server, "127.0.0.1:9000".parse::<SocketAddr>().unwrap());
		assert_eq!(result.tls.hostname, "yaml.test.com");
	}

	#[tokio::test]
	async fn test_json5_with_comments() {
		// Test JSON5 format with comments
		let config = include_str!("../tests/config/json5_with_comments.json5");

		let result = test_parse_config(config, ".json5").await.unwrap();
		assert_eq!(result.log_level, LogLevel::Info);
		assert_eq!(result.server, "127.0.0.1:8080".parse::<SocketAddr>().unwrap());
		assert_eq!(result.tls.hostname, "test.json5.com");
	}

	#[tokio::test]
	async fn test_json5_with_trailing_commas() {
		// Test JSON5 format with trailing commas
		let config = include_str!("../tests/config/json5_with_trailing_commas.json5");

		let result = test_parse_config(config, ".json5").await.unwrap();
		assert_eq!(result.log_level, LogLevel::Debug);
		assert_eq!(
			result.server,
			SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8443, 0, 0))
		);
		assert_eq!(result.users.len(), 2);
	}

	#[tokio::test]
	async fn test_json5_with_unquoted_keys() {
		// Test JSON5 format with unquoted keys
		let config = include_str!("../tests/config/json5_with_unquoted_keys.json5");

		let result = test_parse_config(config, ".json5").await.unwrap();
		assert_eq!(result.log_level, LogLevel::Warn);
		assert_eq!(result.server, "0.0.0.0:8443".parse::<SocketAddr>().unwrap());
		assert_eq!(result.tls.hostname, "unquoted.test.com");
	}

	#[tokio::test]
	async fn test_json5_comprehensive_features() {
		// Test JSON5 with multiple features combined
		let config = include_str!("../tests/config/json5_comprehensive_features.json5");

		let result = test_parse_config(config, ".json5").await.unwrap();

		assert_eq!(result.log_level, LogLevel::Info);
		assert_eq!(result.server, "127.0.0.1:9443".parse::<SocketAddr>().unwrap());
		assert!(!result.udp_relay_ipv6);
		assert!(result.zero_rtt_handshake);

		assert_eq!(result.users.len(), 2);

		assert!(result.tls.self_sign);
		assert!(result.tls.auto_ssl);
		assert_eq!(result.tls.hostname, "json5.example.com");
		assert_eq!(result.backend.quinn.initial_mtu, 1400);
		assert_eq!(result.backend.quinn.min_mtu, 1300);
		assert_eq!(result.backend.quinn.send_window, 8000000);
		assert_eq!(result.backend.quinn.congestion_control.controller, CongestionController::Bbr);
		assert_eq!(result.backend.quinn.congestion_control.initial_window, 1500000);
	}

	#[tokio::test]
	async fn test_json5_with_acl_rules() {
		// Test JSON5 format with ACL rules using multiline string
		let config = include_str!("../tests/config/json5_with_acl_rules.json5");

		let result = test_parse_config(config, ".json5").await.unwrap();

		assert_eq!(result.acl.len(), 4);

		// Verify first ACL rule
		assert_eq!(result.acl[0].outbound, "allow");
		assert_eq!(result.acl[0].addr, AclAddress::Localhost);

		// Verify CIDR rule
		assert_eq!(result.acl[2].outbound, "reject");
		assert_eq!(result.acl[2].addr, AclAddress::Cidr("10.0.0.0/8".to_string()));

		// Verify wildcard domain
		assert_eq!(result.acl[3].outbound, "allow");
		assert_eq!(result.acl[3].addr, AclAddress::WildcardDomain("*.example.com".to_string()));
	}

	#[tokio::test]
	async fn test_json5_backward_compatibility() {
		// Test that JSON5 parser can handle standard JSON
		let config = include_str!("../tests/config/json5_backward_compatibility.json5");

		// Create dummy cert/key files referenced by the test config (no
		// data_dir, so paths resolve relative to CWD).
		let _ = std::fs::write("cert.pem", b"dummy");
		let _ = std::fs::write("key.pem", b"dummy");

		let result = test_parse_config(config, ".json5").await.unwrap();
		assert_eq!(result.log_level, LogLevel::Error);
		assert_eq!(result.server, "192.168.1.1:8443".parse::<SocketAddr>().unwrap());
		assert!(!result.tls.self_sign);

		let _ = std::fs::remove_file("cert.pem");
		let _ = std::fs::remove_file("key.pem");
	}
	#[tokio::test]
	async fn test_dir_parameter_finds_config() {
		// Test that --dir finds the first config file in a directory
		let temp_dir = tempdir().unwrap();
		let dir_path = temp_dir.path();

		// Create multiple config files
		let config_content = r#"
			log_level = "info"
			server = "127.0.0.1:8080"
			[users]
		"#;

		fs::write(dir_path.join("config.toml"), config_content).unwrap();
		fs::write(dir_path.join("other.json"), "{}").unwrap();

		let os_args = vec![
			"test_binary".to_owned(),
			"--dir".to_owned(),
			dir_path.to_string_lossy().into_owned(),
		];

		let cli = Cli::try_parse_from(os_args).unwrap();
		let result = parse_config(cli, EnvState::default()).await;

		assert!(result.is_ok());
		let config = result.unwrap();
		assert_eq!(config.log_level, LogLevel::Info);
		assert_eq!(config.server, "127.0.0.1:8080".parse::<SocketAddr>().unwrap());
	}

	#[tokio::test]
	async fn test_dir_parameter_alphabetical_order() {
		// Test that --dir picks the first file alphabetically
		let temp_dir = tempdir().unwrap();
		let dir_path = temp_dir.path();

		// Create files that would sort alphabetically
		let config_a = r#"log_level = "debug""#;
		let config_z = r#"log_level = "error""#;

		fs::write(dir_path.join("z_config.toml"), config_z).unwrap();
		fs::write(dir_path.join("a_config.toml"), config_a).unwrap();

		let os_args = vec![
			"test_binary".to_owned(),
			"--dir".to_owned(),
			dir_path.to_string_lossy().into_owned(),
		];

		let cli = Cli::try_parse_from(os_args).unwrap();
		let result = parse_config(cli, EnvState::default()).await.unwrap();

		// Should pick a_config.toml which has debug level
		assert_eq!(result.log_level, LogLevel::Debug);
	}

	#[tokio::test]
	async fn test_dir_parameter_no_config_found() {
		// Test that --dir fails when no config files exist
		let temp_dir = tempdir().unwrap();
		let dir_path = temp_dir.path();

		// Create a non-config file
		fs::write(dir_path.join("readme.txt"), "not a config").unwrap();

		let os_args = vec![
			"test_binary".to_owned(),
			"--dir".to_owned(),
			dir_path.to_string_lossy().into_owned(),
		];

		let cli = Cli::try_parse_from(os_args).unwrap();
		let result = parse_config(cli, EnvState::default()).await;

		assert!(result.is_err());
		if let Err(err) = result {
			assert!(err.to_string().contains("No recognizable config file found"));
		}
	}

	#[tokio::test]
	async fn test_dir_parameter_nonexistent_directory() {
		// Test that --dir fails when directory doesn't exist
		let os_args = vec![
			"test_binary".to_owned(),
			"--dir".to_owned(),
			"/nonexistent/directory/path".to_owned(),
		];

		let cli = Cli::try_parse_from(os_args).unwrap();
		let result = parse_config(cli, EnvState::default()).await;

		assert!(result.is_err());
		if let Err(err) = result {
			assert!(err.to_string().contains("Directory not found"));
		}
	}

	#[tokio::test]
	async fn test_config_parameter_takes_precedence() {
		// Test that --config takes precedence over --dir
		let temp_dir = tempdir().unwrap();
		let dir_path = temp_dir.path();

		let config_in_dir = r#"log_level = "error""#;
		let config_explicit = r#"log_level = "warn""#;

		fs::write(dir_path.join("dir_config.toml"), config_in_dir).unwrap();
		let explicit_path = dir_path.join("explicit.toml");
		fs::write(&explicit_path, config_explicit).unwrap();

		let os_args = vec![
			"test_binary".to_owned(),
			"--config".to_owned(),
			explicit_path.to_string_lossy().into_owned(),
			"--dir".to_owned(),
			dir_path.to_string_lossy().into_owned(),
		];

		let cli = Cli::try_parse_from(os_args).unwrap();
		let result = parse_config(cli, EnvState::default()).await.unwrap();

		// Should use explicit config, not dir
		assert_eq!(result.log_level, LogLevel::Warn);
	}

	#[tokio::test]
	async fn test_dir_parameter_supports_all_formats() {
		// Test that --dir recognizes all supported config formats
		let temp_dir = tempdir().unwrap();
		let dir_path = temp_dir.path();

		let json_dir = dir_path.join("json_test");
		fs::create_dir(&json_dir).unwrap();
		fs::write(json_dir.join("config.json"), r#"{"log_level": "debug"}"#).unwrap();

		let os_args = vec![
			"test_binary".to_owned(),
			"--dir".to_owned(),
			json_dir.to_string_lossy().into_owned(),
		];
		let cli = Cli::try_parse_from(os_args).unwrap();
		let result = parse_config(cli, EnvState::default()).await.unwrap();
		assert_eq!(result.log_level, LogLevel::Debug);

		let yaml_dir = dir_path.join("yaml_test");
		fs::create_dir(&yaml_dir).unwrap();
		fs::write(yaml_dir.join("config.yaml"), "log_level: warn").unwrap();

		let os_args = vec![
			"test_binary".to_owned(),
			"--dir".to_owned(),
			yaml_dir.to_string_lossy().into_owned(),
		];
		let cli = Cli::try_parse_from(os_args).unwrap();
		let result = parse_config(cli, EnvState::default()).await.unwrap();
		assert_eq!(result.log_level, LogLevel::Warn);
	}

	#[tokio::test]
	async fn test_env_state_config_format_yaml() {
		// Test TUIC_CONFIG_FORMAT=yaml forces YAML parsing
		let config_content = include_str!("../tests/config/env_format_yaml.yaml");

		let env_state = EnvState {
			tuic_config_format: Some("yaml".to_string()),
		};

		// Use .toml extension but content is YAML
		let result = test_parse_config_with_env(config_content, ".toml", env_state).await.unwrap();
		assert_eq!(result.log_level, LogLevel::Debug);
		assert_eq!(
			result.server,
			SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8443, 0, 0))
		);
	}

	#[tokio::test]
	async fn test_env_state_config_format_json() {
		// Test TUIC_CONFIG_FORMAT=json forces JSON parsing
		let config_content = include_str!("../tests/config/env_format_json.json");

		let env_state = EnvState {
			tuic_config_format: Some("json".to_string()),
		};

		// Use .toml extension but content is JSON
		let result = test_parse_config_with_env(config_content, ".toml", env_state).await.unwrap();
		assert_eq!(result.log_level, LogLevel::Warn);
		assert_eq!(result.server, "127.0.0.1:9999".parse::<SocketAddr>().unwrap());
	}

	#[tokio::test]
	async fn test_env_state_priority_config_format_over_extension() {
		// Test that TUIC_CONFIG_FORMAT has higher priority than file extension
		let config_content = include_str!("../tests/config/env_format_yaml.yaml");

		let env_state = EnvState {
			tuic_config_format: Some("yaml".to_string()),
		};

		// File extension says .json but env says yaml
		let result = test_parse_config_with_env(config_content, ".json", env_state).await.unwrap();
		assert_eq!(result.log_level, LogLevel::Debug);
	}

	#[tokio::test]
	async fn test_env_state_from_system() {
		// Test EnvState::from_system() reads environment variables correctly
		// Note: This test doesn't actually set env vars, just tests the
		// structure
		let env_state = EnvState::from_system();

		// `from_system` must not panic. There is no value we can usefully
		// assert about `tuic_config_format` here without setting up env
		// vars first, so just keep `env_state` alive to confirm it
		// constructs.
		let _ = env_state;
	}

	#[tokio::test]
	async fn test_env_state_case_insensitive_format() {
		// Test that format names are case-insensitive
		let config_content = include_str!("../tests/config/env_format_yaml.yaml");

		let env_state = EnvState {
			tuic_config_format: Some("YAML".to_string()), // Uppercase
		};

		let result = test_parse_config_with_env(config_content, ".toml", env_state).await.unwrap();
		assert_eq!(result.log_level, LogLevel::Debug);
	}

	#[tokio::test]
	async fn test_env_state_invalid_format() {
		// Test that an invalid format in TUIC_CONFIG_FORMAT is rejected
		let config_content = include_str!("../tests/config/env_force_toml.toml");

		let env_state = EnvState {
			tuic_config_format: Some("invalid_format".to_string()),
		};

		let result = test_parse_config_with_env(config_content, ".toml", env_state).await;
		assert!(result.is_err());
	}

	#[tokio::test]
	async fn test_unknown_extension_errors() {
		// Without TUIC_CONFIG_FORMAT, an unrecognized extension must be
		// rejected rather than inferred from content.
		let config_content = include_str!("../tests/config/env_force_toml.toml");

		let result = test_parse_config(config_content, ".txt").await;
		assert!(result.is_err());
	}

	#[tokio::test]
	async fn test_rules_parsing() {
		let config = include_str!("../tests/config/rules_parsing.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		assert_eq!(result.rules.len(), 8);

		assert_eq!(result.rules[0].to_string(), "DOMAIN,ad.example.com,REJECT");
		assert_eq!(result.rules[0].target, "REJECT");

		assert_eq!(result.rules[1].to_string(), "DOMAIN-SUFFIX,google.com,proxy");

		assert_eq!(result.rules[2].target, "reject");

		assert_eq!(result.rules[3].target, "direct");
		assert!(result.rules[3].no_resolve());

		assert_eq!(result.rules[4].to_string(), "IP-CIDR6,fc00::/7,direct");

		assert_eq!(result.rules[5].to_string(), "DST-PORT,443,proxy");

		assert_eq!(result.rules[6].to_string(), "NETWORK,udp,direct");

		assert_eq!(result.rules[7].to_string(), "MATCH,proxy");
	}

	#[tokio::test]
	async fn test_rules_empty() {
		let config = include_str!("../tests/config/rules_empty.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();
		assert_eq!(result.rules.len(), 0);
	}

	#[tokio::test]
	async fn test_rules_default_when_omitted() {
		// When rules field is not specified, it should default to empty
		let config = include_str!("../tests/config/default_values.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();
		assert_eq!(result.rules.len(), 0);
	}

	#[tokio::test]
	async fn test_rules_coexist_with_acl() {
		let config = include_str!("../tests/config/rules_with_acl.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		// Legacy ACL rules
		assert_eq!(result.acl.len(), 2);
		assert_eq!(result.acl[0].outbound, "reject");
		assert_eq!(result.acl[0].addr, AclAddress::Private);
		assert_eq!(result.acl[1].outbound, "allow");
		assert_eq!(result.acl[1].addr, AclAddress::Localhost);

		// New Metacubex rules
		assert_eq!(result.rules.len(), 2);
		assert_eq!(result.rules[0].to_string(), "DOMAIN-SUFFIX,ads.example.com,reject");
		assert_eq!(result.rules[1].to_string(), "MATCH,proxy");
	}

	#[tokio::test]
	async fn test_rules_serialize_roundtrip() {
		let config = include_str!("../tests/config/rules_parsing.toml");

		let result = test_parse_config(config, ".toml").await.unwrap();

		// Serialize to TOML string and verify rules appear as strings
		let serialized = toml::to_string_pretty(&result).unwrap();
		assert!(
			serialized.contains("DOMAIN,ad.example.com,REJECT"),
			"serialized:\n{serialized}"
		);
		assert!(serialized.contains("MATCH,proxy"), "serialized:\n{serialized}");
		assert!(
			serialized.contains("IP-CIDR,10.0.0.0/8,direct,no-resolve"),
			"serialized:\n{serialized}"
		);

		// Verify the serialized form is a string array
		assert!(
			serialized.contains(r#""DOMAIN,ad.example.com,REJECT""#),
			"rules should be serialized as quoted strings"
		);
	}

	#[tokio::test]
	async fn test_rules_invalid_rule_string() {
		let temp_dir = tempdir().unwrap();
		let config_path = temp_dir.path().join("config.toml");

		let bad_config = r#"
[users]
"123e4567-e89b-12d3-a456-426614174000" = "password"

[tls]
self_sign = true

rules = ["INVALID_TYPE,value,target"]
"#;

		fs::write(&config_path, bad_config).unwrap();

		let cli = Cli::try_parse_from(vec!["test_binary", "--config", &config_path.to_string_lossy()]).unwrap();

		let result = parse_config(cli, EnvState::default()).await;
		assert!(result.is_err());
	}

	#[tokio::test]
	async fn test_v1811_camouflage_migrates_to_masquerade() {
		// v1.8.11 `[camouflage]` section must parse and fold into `masquerade`.
		let cfg = r#"
log_level = "info"
server = "127.0.0.1:8443"

[tls]
self_sign = true

[camouflage]
enabled = true
reverse_proxy_url = "https://upstream.example.com"
reverse_proxy_hostname = "example.com"
request_timeout = "15s"
skip_backend_tls_verify = true

[users]
"123e4567-e89b-12d3-a456-426614174000" = "password1"
"#;
		let parsed = test_parse_config(cfg, ".toml").await.unwrap();
		assert!(
			parsed.masquerade.enabled,
			"camouflage.enabled should migrate to masquerade.enabled"
		);
		assert_eq!(
			parsed.masquerade.upstream, "https://upstream.example.com",
			"camouflage.reverse_proxy_url should migrate to masquerade.upstream"
		);
	}

	#[tokio::test]
	async fn test_v1811_camouflage_default_upstream_keeps_modern_default() {
		// camouflage without reverse_proxy_url must not clobber the modern
		// default.
		let cfg = r#"
server = "127.0.0.1:8443"

[tls]
self_sign = true

[camouflage]
enabled = true

[users]
"123e4567-e89b-12d3-a456-426614174000" = "password1"
"#;
		let parsed = test_parse_config(cfg, ".toml").await.unwrap();
		assert!(parsed.masquerade.enabled);
		assert_eq!(parsed.masquerade.upstream, "https://example.com");
	}

	#[tokio::test]
	async fn test_legacy_restful_server_migrates_and_enables_api() {
		let cfg = r#"
server = "127.0.0.1:8443"
restful_server = "127.0.0.1:9000"

[tls]
self_sign = true

[users]
"123e4567-e89b-12d3-a456-426614174000" = "password1"
"#;
		let parsed = test_parse_config(cfg, ".toml").await.unwrap();
		assert!(parsed.restful.enabled, "legacy restful_server must enable the RESTful API");
		assert_eq!(parsed.restful.addr.to_string(), "127.0.0.1:9000");
	}

	#[tokio::test]
	async fn test_bind_ipv4_accepts_single_and_array() {
		// v1.8.11 accepted both a scalar and an array for bind_ipv4/bind_ipv6.
		let cfg = r#"
server = "127.0.0.1:8443"

[tls]
self_sign = true

[outbound]
[outbound.default]
type = "direct"
bind_ipv4 = "1.2.3.4"
bind_ipv6 = ["2001:db8::1", "2001:db8::2"]

[users]
"123e4567-e89b-12d3-a456-426614174000" = "password1"
"#;
		let parsed = test_parse_config(cfg, ".toml").await.unwrap();
		assert_eq!(
			parsed.outbound.default.bind_ipv4,
			vec!["1.2.3.4".parse::<std::net::Ipv4Addr>().unwrap()]
		);
		assert_eq!(
			parsed.outbound.default.bind_ipv6,
			vec![
				"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap(),
				"2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap(),
			]
		);

		// Absent field defaults to an empty vec (no bind address).
		let cfg_empty = r#"
server = "127.0.0.1:8443"

[tls]
self_sign = true

[users]
"123e4567-e89b-12d3-a456-426614174000" = "password1"
"#;
		let parsed_empty = test_parse_config(cfg_empty, ".toml").await.unwrap();
		assert!(parsed_empty.outbound.default.bind_ipv4.is_empty());
		assert!(parsed_empty.outbound.default.bind_ipv6.is_empty());
	}

	/// The example written by `--init` must be loadable by the server itself.
	#[test]
	fn example_configuration_serializes_to_loadable_toml() {
		let config = Config::full_example();

		let text = serialize_example_config(&config).expect("the bundled example must serialize");

		let reparsed: Config = toml::from_str(&text).expect("the generated example must be loadable again");

		assert_eq!(reparsed.server, config.server);
		assert_eq!(reparsed.users, config.users);
	}

	/// A value the serializer cannot represent must surface as an error from
	/// the init path instead of panicking while generating the example.
	#[test]
	fn unrepresentable_example_configuration_is_reported_instead_of_panicking() {
		let config = Config {
			data_dir: unrepresentable_path(),
			..Default::default()
		};

		let err = serialize_example_config(&config).unwrap_err();

		assert!(
			format!("{err:?}").contains("failed to serialize the example configuration"),
			"a serializer failure must name the failing step, got: {err:?}"
		);
	}

	#[cfg(windows)]
	fn unrepresentable_path() -> PathBuf {
		use std::os::windows::ffi::OsStringExt;

		PathBuf::from(std::ffi::OsString::from_wide(&[0xD800]))
	}

	#[cfg(not(windows))]
	fn unrepresentable_path() -> PathBuf {
		use std::os::unix::ffi::OsStringExt;

		PathBuf::from(std::ffi::OsString::from_vec(vec![0xFF]))
	}
}
