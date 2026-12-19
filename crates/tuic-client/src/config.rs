use std::{
	io::Error as IoError,
	net::{IpAddr, Ipv4Addr, SocketAddr},
	path::PathBuf,
	sync::Arc,
	time::Duration,
};

use clap::Parser;
use educe::Educe;
use eyre::bail;
use figment::{
	Figment,
	providers::{Format, Serialized, Toml, Yaml},
};
use humantime::Duration as HumanDuration;
use serde::{Deserialize, Deserializer, de::Error as DeError};
use thiserror::Error;
use uuid::Uuid;

use crate::utils::{CongestionControl, StackPrefer, UdpRelayMode};

#[path = "../../json5_format.rs"]
mod json5_format;
use json5_format::Json5;

const PREFER_POST_QUANTUM_DEFAULT: bool = true;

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

/// Command-line arguments for tuic-client.
#[derive(Parser, Debug)]
#[command(name = "tuic-client")]
#[command(author, version, about, long_about = None)]
pub struct Cli {
	/// Path to the config file
	#[arg(short, long, value_name = "PATH")]
	pub config: Option<PathBuf>,
}

/// On-disk configuration, grouped like tuic-server. Runtime callers can keep
/// using Config/Relay; serialization always emits this modern layout.
#[derive(Debug, Clone, Deserialize, serde::Serialize, Educe)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
struct ConfigFile {
	pub sniffer: wind_core::sniff::TlsSnifferConfig,
	#[serde(deserialize_with = "deserialize_server", serialize_with = "serialize_server")]
	pub server: (String, u16),

	#[educe(Default(expression = Uuid::nil()))]
	pub uuid: Uuid,

	#[serde(deserialize_with = "deserialize_password", serialize_with = "serialize_password")]
	#[educe(Default(expression = Arc::from([])))]
	pub password: Arc<[u8]>,

	#[educe(Default = None)]
	pub ip: Option<IpAddr>,

	#[educe(Default(expression = StackPrefer::V4first))]
	pub ipstack_prefer: StackPrefer,

	#[educe(Default(expression = UdpRelayMode::Native))]
	pub udp_relay_mode: UdpRelayMode,

	/// On Quinn, a resumed TCP request may send the CONNECT
	/// header before handshake completion.
	#[educe(Default = false)]
	pub zero_rtt_handshake: bool,

	pub security: SecurityConfig,
	pub experimental: ExperimentalConfig,

	#[educe(Default(expression = Duration::from_secs(8)))]
	#[serde(with = "humantime_serde")]
	pub timeout: Duration,

	#[educe(Default(expression = Duration::from_secs(3)))]
	#[serde(with = "humantime_serde")]
	pub heartbeat: Duration,

	#[educe(Default(expression = Duration::from_secs(3)))]
	#[serde(with = "humantime_serde")]
	pub gc_interval: Duration,

	#[educe(Default(expression = Duration::from_secs(15)))]
	#[serde(with = "humantime_serde")]
	pub gc_lifetime: Duration,

	#[educe(Default = None)]
	pub proxy: Option<ProxyConfig>,

	/// Automatically reconnect to the relay after the connection drops.
	#[educe(Default = true)]
	pub reconnect: bool,

	/// Delay before the first reconnect attempt; doubled after each failure.
	#[educe(Default(expression = Duration::from_millis(500)))]
	#[serde(with = "humantime_serde")]
	pub reconnect_initial_backoff: Duration,

	/// Upper bound on the reconnect backoff delay.
	#[educe(Default(expression = Duration::from_secs(30)))]
	#[serde(with = "humantime_serde")]
	pub reconnect_max_backoff: Duration,

	/// Defer the QUIC connection establishment until the first actual
	/// traffic arrives.  When `false` (eager), the connection is
	/// established immediately at startup and the process exits on
	/// failure.  Defaults to `true` (matching v1.8.11 `startup_mode =
	/// "lazy"`).
	#[educe(Default = true)]
	pub lazy: bool,

	pub tls: TlsConfig,
	pub backend: BackendConfig,
	pub local: Local,
	#[educe(Default = "info")]
	pub log_level: String,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize, Educe)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
	/// Prefer hybrid post-quantum key exchange without requiring it from the server.
	#[educe(Default = PREFER_POST_QUANTUM_DEFAULT)]
	#[serde(rename = "prefer-post-quantum", alias = "prefer_post_quantum")]
	pub prefer_post_quantum: bool,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize, Educe)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct ExperimentalConfig {
	/// Allow replayable early authentication and TCP/UDP data before Finished.
	#[educe(Default = false)]
	pub early_auth: bool,

	/// Suppress periodic TUIC heartbeat traffic without disabling incoming streams.
	#[educe(Default = false)]
	pub disable_heartbeat: bool,

	/// Quinn idle timeout. Zero disables the local limit. Both peers must
	/// opt out to retain a connection indefinitely.
	#[educe(Default(expression = Duration::from_secs(30)))]
	#[serde(with = "humantime_serde")]
	pub max_idle_time: Duration,

	/// Pad the first Quinn application datagram after silence to 1200 bytes.
	#[educe(Default = false)]
	pub idle_padding: bool,

	#[educe(Default(expression = Duration::from_secs(30)))]
	#[serde(with = "humantime_serde")]
	pub idle_padding_threshold: Duration,

	/// Override the Quinn's bounded queue for packets arriving before their keys.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub handshake_buffer: Option<bool>,
	/// Override early CRYPTO recovery and cross-space PTO probing during resumption.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub fast_handshake_recovery: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize, Educe)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
	/// Path to a binary ECHConfigList.
	pub ech_config_list: Option<PathBuf>,
	#[educe(Default(expression = Vec::new()))]
	pub certificates: Vec<PathBuf>,

	#[educe(Default(expression = Vec::new()))]
	#[serde(deserialize_with = "deserialize_alpn", serialize_with = "serialize_alpn")]
	pub alpn: Vec<Vec<u8>>,

	#[educe(Default = false)]
	pub disable_sni: bool,

	#[educe(Default = None)]
	pub sni: Option<String>,

	#[educe(Default = false)]
	pub disable_native_certs: bool,

	#[educe(Default = false)]
	pub skip_cert_verify: bool,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize, Educe)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct QuinnConfig {
	pub congestion_control: CongestionControlConfig,

	#[educe(Default(expression = backend::DEFAULT_SEND_WINDOW))]
	pub send_window: u64,

	#[educe(Default(expression = backend::DEFAULT_RECEIVE_WINDOW))]
	pub receive_window: u32,

	#[educe(Default = 1200)]
	pub initial_mtu: u16,

	#[educe(Default = 1200)]
	pub min_mtu: u16,

	#[educe(Default = true)]
	pub gso: bool,

	#[educe(Default = true)]
	pub pmtu: bool,
}

/// Transport tuning for the tokio-quiche backend. Mirrors tuic-server's
/// `[backend.quiche]`; the shared `[tls]`, `udp_relay_mode`, heartbeat, GC, and
/// reconnect fields still apply to both backends.
#[derive(Debug, Clone, Deserialize, serde::Serialize, Educe)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct QuicheConfig {
	pub congestion_control: CongestionControlConfig,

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

	/// Enable 0-RTT early data, in addition to the shared
	/// `zero_rtt_handshake` flag.
	#[educe(Default = false)]
	pub zero_rtt: bool,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize, Educe)]
#[educe(Default)]
#[serde(default, deny_unknown_fields)]
pub struct CongestionControlConfig {
	/// Use `bbr3-lfn` to select Bbr3Lfn on the Quinn backend.
	#[educe(Default(expression = CongestionControl::Bbr))]
	pub controller: CongestionControl,
}

#[path = "../../backend.rs"]
mod backend;
pub(crate) use backend::default_connection_window;
pub use backend::{BackendConfig, BackendMode};

// List each shared field once. Both directions use exhaustive struct literals,
// so adding a field to either layout requires updating the same mapping.
macro_rules! relay_layout {
	(top: [$($top:ident),*], tls: [$($tls:ident),*], experimental: [$($exp:ident),*], quinn: [$($quinn:ident),*]) => {
		impl From<ConfigFile> for Config {
			fn from(file: ConfigFile) -> Self {
				Self {
					sniffer: file.sniffer,
					local: file.local,
					log_level: file.log_level,
					relay: Relay {
						$($top: file.$top,)*
						$($tls: file.tls.$tls,)*
						$($exp: file.experimental.$exp,)*
						$($quinn: file.backend.quinn.$quinn,)*
						prefer_post_quantum: file.security.prefer_post_quantum,
						congestion_control: file.backend.quinn.congestion_control.controller,
						backend_mode: file.backend.mode,
						quiche: file.backend.quiche,
					},
				}
			}
		}

		impl From<Config> for ConfigFile {
			fn from(config: Config) -> Self {
				let relay = config.relay;
				Self {
					sniffer: config.sniffer,
					local: config.local,
					log_level: config.log_level,
					$($top: relay.$top,)*
					tls: TlsConfig { $($tls: relay.$tls,)* },
					experimental: ExperimentalConfig { $($exp: relay.$exp,)* },
					security: SecurityConfig { prefer_post_quantum: relay.prefer_post_quantum },
					backend: BackendConfig {
						mode: relay.backend_mode,
						quinn: QuinnConfig {
							congestion_control: CongestionControlConfig { controller: relay.congestion_control },
							$($quinn: relay.$quinn,)*
						},
						quiche: relay.quiche,
					},
				}
			}
		}
	};
}

relay_layout! {
	top: [server, uuid, password, ip, ipstack_prefer, udp_relay_mode, zero_rtt_handshake,
		timeout, heartbeat, gc_interval, gc_lifetime, proxy, reconnect, reconnect_initial_backoff,
		reconnect_max_backoff, lazy],
	tls: [ech_config_list, certificates, alpn, disable_sni, sni, disable_native_certs, skip_cert_verify],
	experimental: [early_auth, handshake_buffer, fast_handshake_recovery, disable_heartbeat,
		max_idle_time, idle_padding, idle_padding_threshold],
	quinn: [send_window, receive_window, initial_mtu, min_mtu, gso, pmtu]
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(into = "ConfigFile")]
pub struct Config {
	pub sniffer: wind_core::sniff::TlsSnifferConfig,
	pub relay: Relay,
	pub local: Local,
	pub log_level: String,
}

impl Default for Config {
	fn default() -> Self {
		ConfigFile::default().into()
	}
}

impl Default for Relay {
	fn default() -> Self {
		Config::default().relay
	}
}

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

	for key in [
		"early_auth",
		"disable_heartbeat",
		"max_idle_time",
		"idle_padding",
		"idle_padding_threshold",
		"handshake_buffer",
		"fast_handshake_recovery",
	] {
		if let Some(value) = values.remove(key) {
			experimental.entry(key.to_owned()).or_insert(value);
		}
	}
	values.insert("security".into(), Value::from(security));
	values.insert("experimental".into(), Value::from(experimental));
	Ok(())
}

impl ConfigFile {
	fn from_input(mut values: figment::value::Dict) -> eyre::Result<Self> {
		migrate_relay(&mut values)?;
		migrate_sections(&mut values)?;
		let source = Figment::from(Serialized::defaults(values));
		let mut file: ConfigFile = source.extract()?;
		// Check presence after legacy migration: explicit 30s, 0s and false
		// must take precedence even when they match a normal default.
		if file.experimental.disable_heartbeat {
			const IDLE_WITHOUT_HEARTBEAT: Duration = Duration::from_secs(5 * 60);
			match file.backend.mode {
				BackendMode::Quinn => {
					if !source.contains("experimental.max_idle_time") {
						file.experimental.max_idle_time = IDLE_WITHOUT_HEARTBEAT;
					}
					if !source.contains("experimental.idle_padding") {
						file.experimental.idle_padding = true;
					}
				}
				BackendMode::Quiche => {
					if !source.contains("backend.quiche.max_idle_time") {
						file.backend.quiche.max_idle_time = IDLE_WITHOUT_HEARTBEAT;
					}
				}
			}
		}
		Ok(file)
	}
}

fn deserialize_input<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Config, D::Error> {
	let values = figment::value::Dict::deserialize(deserializer)?;
	Ok(ConfigFile::from_input(values).map_err(D::Error::custom)?.into())
}

impl<'de> Deserialize<'de> for Config {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		let config = deserialize_input(deserializer)?;
		config.validate().map_err(D::Error::custom)?;
		Ok(config)
	}
}

impl<'de> Deserialize<'de> for RuntimeConfig {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		deserialize_input(deserializer)?.into_runtime().map_err(D::Error::custom)
	}
}

#[derive(Debug, Deserialize, serde::Serialize, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct Relay {
	/// Prefer hybrid post-quantum key exchange for this relay only.
	#[serde(rename = "prefer-post-quantum", alias = "prefer_post_quantum")]
	pub prefer_post_quantum: bool,
	/// Path to a binary ECHConfigList.
	pub ech_config_list: Option<PathBuf>,
	#[serde(deserialize_with = "deserialize_server", serialize_with = "serialize_server")]
	pub server: (String, u16),
	pub uuid: Uuid,

	#[serde(deserialize_with = "deserialize_password", serialize_with = "serialize_password")]
	pub password: Arc<[u8]>,
	pub ip: Option<IpAddr>,
	pub ipstack_prefer: StackPrefer,
	pub certificates: Vec<PathBuf>,
	pub udp_relay_mode: UdpRelayMode,
	pub congestion_control: CongestionControl,

	#[serde(deserialize_with = "deserialize_alpn", serialize_with = "serialize_alpn")]
	pub alpn: Vec<Vec<u8>>,
	pub zero_rtt_handshake: bool,

	/// Allow replayable early authentication and TCP/UDP data before Finished.
	pub early_auth: bool,
	/// Override the Quinn's bounded queue for packets arriving before their keys.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub handshake_buffer: Option<bool>,
	/// Override early CRYPTO recovery and cross-space PTO probing during resumption.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub fast_handshake_recovery: Option<bool>,

	/// Suppress periodic TUIC heartbeat traffic without disabling incoming streams.
	pub disable_heartbeat: bool,

	/// Quinn idle timeout. Zero disables the local limit. Both peers must
	/// opt out to retain a connection indefinitely.
	#[serde(with = "humantime_serde")]
	pub max_idle_time: Duration,

	/// Pad the first Quinn application datagram after silence to 1200 bytes.
	pub idle_padding: bool,

	#[serde(with = "humantime_serde")]
	pub idle_padding_threshold: Duration,
	pub disable_sni: bool,
	pub sni: Option<String>,

	#[serde(with = "humantime_serde")]
	pub timeout: Duration,

	#[serde(with = "humantime_serde")]
	pub heartbeat: Duration,
	pub disable_native_certs: bool,
	pub send_window: u64,
	pub receive_window: u32,
	pub initial_mtu: u16,
	pub min_mtu: u16,
	pub gso: bool,
	pub pmtu: bool,

	#[serde(with = "humantime_serde")]
	pub gc_interval: Duration,

	#[serde(with = "humantime_serde")]
	pub gc_lifetime: Duration,
	pub skip_cert_verify: bool,
	pub proxy: Option<ProxyConfig>,

	/// Automatically reconnect to the relay after the connection drops.
	pub reconnect: bool,

	/// Delay before the first reconnect attempt; doubled after each failure.
	#[serde(with = "humantime_serde")]
	pub reconnect_initial_backoff: Duration,

	/// Upper bound on the reconnect backoff delay.
	#[serde(with = "humantime_serde")]
	pub reconnect_max_backoff: Duration,

	/// Defer the QUIC connection establishment until the first actual
	/// traffic arrives.  When `false` (eager), the connection is
	/// established immediately at startup and the process exits on
	/// failure.  Defaults to `true` (matching v1.8.11 `startup_mode =
	/// "lazy"`).
	pub lazy: bool,

	/// Selected QUIC backend. Mirrors `backend.mode`.
	pub backend_mode: BackendMode,

	/// Transport tuning for the quiche backend. Mirrors `backend.quiche`.
	pub quiche: QuicheConfig,
}

#[derive(Debug, Deserialize, serde::Serialize, Educe, Clone, PartialEq, Eq)]
#[educe(Default)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyConfig {
	#[serde(deserialize_with = "deserialize_server", serialize_with = "serialize_server")]
	#[educe(Default(expression = ("".to_string(), 0)))]
	pub server: (String, u16),

	#[educe(Default = None)]
	pub username: Option<String>,

	#[educe(Default = None)]
	pub password: Option<String>,

	#[educe(Default = 2048)]
	pub udp_buffer_size: usize,
}

#[derive(Debug, Deserialize, serde::Serialize, Educe)]
#[educe(Default)]
#[serde(deny_unknown_fields, default)]
#[derive(Clone)]
pub struct Local {
	#[educe(Default(expression = SocketAddr::from((Ipv4Addr::LOCALHOST, 1080))))]
	pub server: SocketAddr,

	#[educe(Default = None)]
	#[serde(
		deserialize_with = "deserialize_optional_bytes",
		serialize_with = "serialize_optional_bytes"
	)]
	pub username: Option<Vec<u8>>,

	#[educe(Default = None)]
	#[serde(
		deserialize_with = "deserialize_optional_bytes",
		serialize_with = "serialize_optional_bytes"
	)]
	pub password: Option<Vec<u8>>,

	#[educe(Default = None)]
	pub dual_stack: Option<bool>,

	#[educe(Default = 1500)]
	pub max_packet_size: usize,

	#[educe(Default(expression = Vec::new()))]
	pub tcp_forward: Vec<TcpForward>,

	#[educe(Default(expression = Vec::new()))]
	pub udp_forward: Vec<UdpForward>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpForward {
	pub listen: SocketAddr,
	#[serde(deserialize_with = "deserialize_server", serialize_with = "serialize_server")]
	pub remote: (String, u16),
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct UdpForward {
	pub listen: SocketAddr,
	#[serde(deserialize_with = "deserialize_server", serialize_with = "serialize_server")]
	pub remote: (String, u16),
	#[serde(default = "default_udp_timeout", with = "humantime_serde")]
	pub timeout: Duration,
}

fn default_udp_timeout() -> Duration {
	Duration::from_secs(60)
}

/// Only a checked relay can enter the eager or deferred dial path.
#[derive(Clone)]
pub(crate) enum ValidatedRelay {
	Quinn(Relay),
	#[cfg(not(target_arch = "loongarch64"))]
	Quiche(Relay),
}

impl ValidatedRelay {
	pub fn settings(&self) -> &Relay {
		match self {
			Self::Quinn(relay) => relay,
			#[cfg(not(target_arch = "loongarch64"))]
			Self::Quiche(relay) => relay,
		}
	}
}

// The public Quinn builder forces Quinn and has its own historical diagnostics.
pub(crate) enum RelayEntry {
	Config,
	QuinnOutbound,
}

impl Relay {
	pub(crate) fn validate(&self, entry: RelayEntry) -> eyre::Result<()> {
		let explicit_quinn = matches!(entry, RelayEntry::QuinnOutbound);
		let quinn = explicit_quinn || self.backend_mode == BackendMode::Quinn;
		let resumed_quinn = quinn && self.zero_rtt_handshake;
		if self.early_auth && !resumed_quinn {
			if explicit_quinn {
				bail!("early_auth requires zero_rtt_handshake = true");
			}
			bail!("early_auth requires the quinn backend and zero_rtt_handshake = true");
		}
		if (self.handshake_buffer == Some(true) || self.fast_handshake_recovery == Some(true)) && !resumed_quinn {
			bail!("handshake_buffer and fast_handshake_recovery require the quinn backend and zero_rtt_handshake = true");
		}
		if self.idle_padding && !quinn {
			bail!("idle_padding requires the quinn backend");
		}
		if self.idle_padding && self.idle_padding_threshold.is_zero() {
			if explicit_quinn {
				bail!("idle_padding requires a positive idle_padding_threshold");
			}
			bail!("idle_padding_threshold must be positive");
		}
		if !self.max_idle_time.is_zero() && self.max_idle_time.as_millis() == 0 {
			bail!("max_idle_time must be zero or at least 1ms");
		}
		if self.heartbeat.is_zero() {
			bail!("heartbeat must be positive, use disable_heartbeat to disable keepalives");
		}
		if self.ech_config_list.is_some() && self.disable_sni {
			return Err(crate::tls::TlsConfigError::EchWithoutSni.into());
		}
		if !quinn && (self.disable_sni || self.disable_native_certs || !self.certificates.is_empty()) {
			eyre::bail!(
				"quiche does not support tls.disable_sni, tls.disable_native_certs or tls.certificates; use the quinn backend"
			);
		}

		Ok(())
	}

	fn select_backend(self) -> eyre::Result<ValidatedRelay> {
		match self.backend_mode {
			BackendMode::Quinn => Ok(ValidatedRelay::Quinn(self)),
			#[cfg(not(target_arch = "loongarch64"))]
			BackendMode::Quiche => Ok(ValidatedRelay::Quiche(self)),
			#[cfg(target_arch = "loongarch64")]
			BackendMode::Quiche => bail!("Quiche is unavailable on LoongArch64; set backend.mode to \"quinn\""),
		}
	}
}

/// Opaque startup input for the binary. Public Config values always pass
/// through the same validation when supplied to run or the plugin.
#[doc(hidden)]
pub struct RuntimeConfig {
	log_level: String,
	pub(crate) sniffer: wind_core::sniff::TlsSnifferConfig,
	pub(crate) local: Local,
	pub(crate) credentials: Option<(String, String)>,
	pub(crate) relay: ValidatedRelay,
}

impl RuntimeConfig {
	pub fn log_level(&self) -> &str {
		&self.log_level
	}

	pub fn parse(cli: Cli, env_state: EnvState) -> eyre::Result<Self> {
		cli.read(env_state)
	}
}

impl Config {
	fn validate(&self) -> eyre::Result<Option<(&[u8], &[u8])>> {
		self.relay.validate(RelayEntry::Config)?;
		match (self.local.username.as_deref(), self.local.password.as_deref()) {
			(None, None) => Ok(None),
			(Some(username), Some(password)) => Ok(Some((username, password))),
			_ => bail!("local.username and local.password must be configured together"),
		}
	}

	pub(crate) fn into_runtime(self) -> eyre::Result<RuntimeConfig> {
		let credentials = self.validate()?.map(|(user, pass)| {
			(
				String::from_utf8_lossy(user).into_owned(),
				String::from_utf8_lossy(pass).into_owned(),
			)
		});
		Ok(RuntimeConfig {
			log_level: self.log_level,
			sniffer: self.sniffer,
			local: self.local,
			credentials,
			relay: self.relay.select_backend()?,
		})
	}

	pub fn parse(cli: Cli, env_state: EnvState) -> eyre::Result<Self> {
		cli.read(env_state)
	}
}

impl Cli {
	fn read<T: serde::de::DeserializeOwned>(self, env_state: EnvState) -> eyre::Result<T> {
		let path = self.config.ok_or(ConfigError::NoConfig)?;

		if !path.exists() {
			bail!(ConfigError::ConfigNotFound(path));
		}

		let figment = Figment::new();

		// Priority: TUIC_CONFIG_FORMAT > file extension
		let format = if let Some(ref env_format) = env_state.tuic_config_format {
			match env_format.to_lowercase().as_str() {
				"json" | "json5" => ConfigFormat::Json,
				"yaml" | "yml" => ConfigFormat::Yaml,
				"toml" => ConfigFormat::Toml,
				other => bail!(ConfigError::UnsupportedFormat(other.to_string())),
			}
		} else {
			match path
				.extension()
				.and_then(|v| v.to_str())
				.unwrap_or_default()
				.to_lowercase()
				.as_str()
			{
				"json" | "json5" => ConfigFormat::Json,
				"yaml" | "yml" => ConfigFormat::Yaml,
				"toml" => ConfigFormat::Toml,
				_ => bail!(ConfigError::UnknownFormat),
			}
		};

		let figment = match format {
			ConfigFormat::Json => figment.merge(Json5::file(&path)),
			ConfigFormat::Toml => figment.merge(Toml::file(&path)),
			ConfigFormat::Yaml => figment.merge(Yaml::file(&path)),
		};

		Ok(figment.extract().map_err(ConfigError::Figment)?)
	}
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum ConfigFormat {
	Json,
	Toml,
	Yaml,
}

/// Move explicitly supplied legacy fields before merging defaults, so modern
/// fields (including explicit default values) always take precedence.
///
/// Transport tuning follows the **selected** backend: `congestion_control`,
/// `send_window`, and `receive_window` have a quiche counterpart, so they land
/// in `[backend.quiche]` when `backend.mode = "quiche"` picks that backend
/// (previously they were always written to `[backend.quinn]` and silently
/// discarded). `initial_mtu`, `min_mtu`, `gso`, and `pmtu` have no quiche
/// equivalent, so they keep their historical `[backend.quinn]` destination and
/// a warning names them when they cannot take effect.
fn migrate_relay(values: &mut figment::value::Dict) -> eyre::Result<()> {
	use figment::value::Value;
	let Some(legacy) = values.remove("relay") else {
		return Ok(());
	};
	let Value::Dict(_, legacy) = legacy else {
		bail!("relay must be a table");
	};
	// Validate the entire old section, including fields shadowed by modern
	// ones.
	let _: Relay = Figment::from(Serialized::defaults(legacy.clone())).extract()?;
	// Which backend the file selects. Read from the surviving top-level
	// `[backend]` table (default `quinn`, matching `BackendMode`); an unknown
	// value is left for the modern deserializer to reject.
	let selected_mode: Option<String> = values
		.get("backend")
		.and_then(Value::as_dict)
		.and_then(|backend| backend.get("mode"))
		.and_then(Value::as_str)
		.map(str::to_owned);
	let quiche_selected = selected_mode.as_deref() == Some("quiche");
	let mut ignored_quinn_only: Vec<String> = Vec::new();
	for (key, value) in legacy {
		let to_quiche = quiche_selected && matches!(key.as_str(), "congestion_control" | "send_window" | "receive_window");
		// Legacy `[relay]` keys are full paths; `backend` is the top-level
		// section, not a destination path.
		let path: &[&str] = if to_quiche {
			// `congestion_control` keeps its nested `controller` sub-table in
			// both backends; the sibling window keys are flat.
			if key == "congestion_control" {
				&["backend", "quiche", "congestion_control"]
			} else {
				&["backend", "quiche"]
			}
		} else {
			match key.as_str() {
				"prefer-post-quantum" | "prefer_post_quantum" => &["tls"],
				"certificates" | "alpn" | "disable_sni" | "sni" | "disable_native_certs" | "skip_cert_verify" => &["tls"],
				"congestion_control" => &["backend", "quinn", "congestion_control"],
				"send_window" | "receive_window" | "initial_mtu" | "min_mtu" | "gso" | "pmtu" => &["backend", "quinn"],
				_ => &[],
			}
		};
		if quiche_selected && matches!(key.as_str(), "initial_mtu" | "min_mtu" | "gso" | "pmtu") {
			ignored_quinn_only.push(key.clone());
		}
		let mut target = &mut *values;
		for section in path {
			let entry = target
				.entry((*section).to_owned())
				.or_insert_with(|| Value::from(figment::value::Dict::new()));
			let Value::Dict(_, dict) = entry else {
				bail!("{section} must be a table");
			};
			target = dict;
		}
		// A modern spelling wins over either alias in the legacy section.
		if matches!(key.as_str(), "prefer-post-quantum" | "prefer_post_quantum")
			&& (target.contains_key("prefer-post-quantum") || target.contains_key("prefer_post_quantum"))
		{
			continue;
		}
		// Only the quinn table nests the controller under a
		// `congestion_control` sub-table; the quiche table does the same
		// (`QuicheConfig::congestion_control.controller`), but its sibling
		// transport keys are flat.
		let key = if key == "congestion_control" {
			"controller".to_owned()
		} else {
			key
		};
		match target.entry(key) {
			std::collections::btree_map::Entry::Vacant(entry) => {
				entry.insert(value);
			}
			std::collections::btree_map::Entry::Occupied(mut entry) => {
				// A partially migrated [proxy] inherits unspecified legacy
				// fields.
				if let (Value::Dict(_, modern), Value::Dict(_, legacy)) = (entry.get_mut(), value) {
					for (key, value) in legacy {
						modern.entry(key).or_insert(value);
					}
				}
			}
		}
	}
	tracing::warn!("The [relay] section is deprecated; use top-level connection fields, [tls], and [backend]");
	if !ignored_quinn_only.is_empty() {
		tracing::warn!(
			"legacy [relay] transport keys {} have no quiche equivalent and were kept under [backend.quinn]; they take effect \
			 only with `backend.mode = \"quinn\"`",
			ignored_quinn_only.join(", ")
		);
	}
	Ok(())
}

pub fn serialize_server<S: serde::Serializer>(server: &(String, u16), serializer: S) -> Result<S::Ok, S::Error> {
	let host = server.0.trim_start_matches('[').trim_end_matches(']');
	let address = if host.contains(':') {
		format!("[{host}]:{}", server.1)
	} else {
		format!("{host}:{}", server.1)
	};
	serializer.serialize_str(&address)
}

pub fn serialize_alpn<S: serde::Serializer>(alpn: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
	use serde::Serialize;
	alpn.iter()
		.map(|value| String::from_utf8_lossy(value))
		.collect::<Vec<_>>()
		.serialize(serializer)
}

pub fn serialize_optional_bytes<S: serde::Serializer>(value: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error> {
	use serde::Serialize;
	value
		.as_ref()
		.map(|bytes| String::from_utf8_lossy(bytes))
		.serialize(serializer)
}

pub fn deserialize_server<'de, D>(deserializer: D) -> Result<(String, u16), D::Error>
where
	D: Deserializer<'de>,
{
	let s = String::deserialize(deserializer)?;

	// Bracketed IPv6: "[host]:port" — the host may itself contain colons.
	if let Some(rest) = s.strip_prefix('[') {
		let (host, after) = rest
			.split_once(']')
			.ok_or_else(|| DeError::custom("unterminated '[' in IPv6 server address"))?;
		let port = after
			.strip_prefix(':')
			.ok_or_else(|| DeError::custom("expected ':port' after ']' in server address"))?;
		let port = port.parse().map_err(DeError::custom)?;
		return Ok((host.to_string(), port));
	}

	let (host, port) = s
		.rsplit_once(':')
		.ok_or_else(|| DeError::custom("server address must be 'host:port'"))?;
	// A leftover colon in the host means an unbracketed IPv6 literal, which is
	// ambiguous (`rsplit_once` would treat part of the address as the port).
	if host.contains(':') {
		return Err(DeError::custom("IPv6 server address must be bracketed as '[addr]:port'"));
	}
	let port = port.parse().map_err(DeError::custom)?;

	Ok((host.to_string(), port))
}

pub fn deserialize_password<'de, D>(deserializer: D) -> Result<Arc<[u8]>, D::Error>
where
	D: Deserializer<'de>,
{
	let s = String::deserialize(deserializer)?;
	Ok(Arc::from(s.into_bytes().into_boxed_slice()))
}

pub fn serialize_password<S>(password: &Arc<[u8]>, serializer: S) -> Result<S::Ok, S::Error>
where
	S: serde::Serializer,
{
	use serde::Serialize;
	let s = String::from_utf8_lossy(password);
	s.serialize(serializer)
}

pub fn deserialize_alpn<'de, D>(deserializer: D) -> Result<Vec<Vec<u8>>, D::Error>
where
	D: Deserializer<'de>,
{
	let s = Vec::<String>::deserialize(deserializer)?;
	Ok(s.into_iter().map(|alpn| alpn.into_bytes()).collect())
}

pub fn deserialize_optional_bytes<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
where
	D: Deserializer<'de>,
{
	Ok(Option::<String>::deserialize(deserializer)?.map(|s| s.into_bytes()))
}

pub fn deserialize_duration<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
	D: Deserializer<'de>,
{
	String::deserialize(deserializer)?
		.parse::<HumanDuration>()
		.map(|d| *d)
		.map_err(DeError::custom)
}

#[derive(Debug, Error)]
pub enum ConfigError {
	#[error("no config file specified")]
	NoConfig,
	#[error("config file not found: {0}")]
	ConfigNotFound(PathBuf),
	#[error(
		"cannot determine config format from file extension, please use a .toml, .json, .json5, .yaml, or .yml file or set \
		 TUIC_CONFIG_FORMAT"
	)]
	UnknownFormat,
	#[error("unsupported TUIC_CONFIG_FORMAT value {0:?}, expected one of: toml, json, json5, yaml, yml")]
	UnsupportedFormat(String),
	#[error(transparent)]
	Io(#[from] IoError),
	#[error("configuration error: {0}")]
	Figment(#[from] figment::Error),
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn file_and_runtime_defaults_and_credentials_agree() -> eyre::Result<()> {
		let defaults = toml::to_string(&Config::default())?;
		assert_eq!(toml::to_string(&toml::from_str::<Config>("")?)?, defaults);
		assert_eq!(
			toml::to_string(&toml::from_str::<Relay>("")?)?,
			toml::to_string(&Relay::default())?
		);
		for (ext, input) in [
			(".toml", "[relay]\nlazy = false\n[local]\nusername = 'u'\npassword = 'p'"),
			(".json5", "{relay:{lazy:false},local:{username:'u',password:'p'}}"),
			(".yaml", "relay:\n  lazy: false\nlocal:\n  username: u\n  password: p"),
		] {
			let dir = tempfile::tempdir()?;
			let path = dir.path().join(format!("config{ext}"));
			std::fs::write(&path, input)?;
			let cli = || Cli {
				config: Some(path.clone()),
			};
			let runtime = RuntimeConfig::parse(cli(), EnvState::default())?;
			assert_eq!(runtime.credentials, Some(("u".into(), "p".into())));
			assert!(!runtime.relay.settings().lazy);
			let config = Config::parse(cli(), EnvState::default())?;
			let text = toml::to_string(&config)?;
			let parsed: Config = toml::from_str(&text)?;
			assert_eq!(toml::to_string(&parsed)?, text);
			assert_eq!(runtime.credentials, parsed.into_runtime()?.credentials);
		}
		Ok(())
	}

	#[tokio::test]
	async fn mutated_lazy_config_fails_before_traffic() -> eyre::Result<()> {
		let mut cfg = test_parse_config("{backend:{mode:'quiche'}}", ".json5")?;
		cfg.local.server = "127.0.0.1:0".parse()?;
		cfg.relay.disable_native_certs = true;
		let error = crate::run(cfg)
			.await
			.err()
			.ok_or_else(|| eyre::eyre!("accepted unsupported Quiche TLS options"))?;
		assert!(error.to_string().contains("quiche does not support"), "{error:#}");

		let mut cfg = Config::default();
		cfg.local.server = "127.0.0.1:0".parse()?;
		cfg.relay.handshake_buffer = Some(true);
		let error = crate::run(cfg)
			.await
			.err()
			.ok_or_else(|| eyre::eyre!("accepted handshake_buffer without 0-RTT"))?;
		assert!(error.to_string().contains("zero_rtt_handshake"), "{error:#}");
		Ok(())
	}

	#[test]
	fn heartbeat_disabled_idle_defaults() -> eyre::Result<()> {
		for (text, ext) in [
			("[experimental]\ndisable_heartbeat = true", ".toml"),
			(r#"{"disable_heartbeat":true}"#, ".json"),
			("{experiment: {disable_heartbeat: true}}", ".json5"),
			("relay:\n  disable_heartbeat: true", ".yaml"),
		] {
			let cfg = test_parse_config(text, ext)?;
			assert_eq!(cfg.relay.max_idle_time, Duration::from_secs(300));
			assert!(cfg.relay.idle_padding);
			assert_eq!(cfg.relay.idle_padding_threshold, Duration::from_secs(30));
			let parsed: Config = toml::from_str(&toml::to_string(&cfg)?)?;
			assert_eq!(parsed.relay.max_idle_time, cfg.relay.max_idle_time);
			assert!(parsed.relay.idle_padding);
		}
		let explicit: Config =
			toml::from_str("[experimental]\ndisable_heartbeat = true\nmax_idle_time = '30s'\nidle_padding = false")?;
		assert_eq!(explicit.relay.max_idle_time, Duration::from_secs(30));
		assert!(!explicit.relay.idle_padding);
		let unlimited: Config = toml::from_str("[relay]\ndisable_heartbeat = true\nmax_idle_time = '0s'")?;
		assert!(unlimited.relay.max_idle_time.is_zero());
		assert!(unlimited.relay.idle_padding);
		let unpadded: Config = toml::from_str("disable_heartbeat = true\nidle_padding = false")?;
		assert_eq!(unpadded.relay.max_idle_time, Duration::from_secs(300));
		assert!(!unpadded.relay.idle_padding);
		assert!(toml::from_str::<Config>("disable_heartbeat = true\nidle_padding_threshold = '0s'").is_err());
		Ok(())
	}

	#[test]
	fn heartbeat_disabled_quiche_idle_defaults() -> eyre::Result<()> {
		let base = "disable_heartbeat = true\n[backend]\nmode = 'quiche'";
		let cfg: Config = toml::from_str(base)?;
		assert_eq!(cfg.relay.quiche.max_idle_time, Duration::from_secs(300));
		assert!(!cfg.relay.idle_padding);
		let explicit: Config = toml::from_str(&format!("{base}\n[backend.quiche]\nmax_idle_time = '30s'"))?;
		assert_eq!(explicit.relay.quiche.max_idle_time, Duration::from_secs(30));
		assert!(toml::from_str::<Config>(&format!("{base}\n[experimental]\nidle_padding = true")).is_err());
		Ok(())
	}

	#[test]
	fn relay_options_roundtrip() -> eyre::Result<()> {
		let defaults = Config::default();
		assert_eq!(defaults.relay.max_idle_time, Duration::from_secs(30));
		assert!(!defaults.relay.idle_padding);
		assert_eq!(defaults.relay.idle_padding_threshold, Duration::from_secs(30));
		for options in [
			"idle_padding = true\nidle_padding_threshold = '0s'",
			"idle_padding = true\n[backend]\nmode = 'quiche'",
			"max_idle_time = '100us'",
		] {
			assert!(toml::from_str::<Config>(options).is_err());
		}
		let unlimited: Config = toml::from_str("max_idle_time = '0s'")?;
		assert!(unlimited.relay.max_idle_time.is_zero());
		assert!(!defaults.relay.disable_heartbeat);
		assert!(!defaults.relay.early_auth);
		assert!(toml::from_str::<Config>("early_auth = true").is_err());
		assert!(
			toml::from_str::<Config>(
				r#"early_auth = true
zero_rtt_handshake = true
[backend]
mode = "quiche""#
			)
			.is_err()
		);
		let cfg: Config = toml::from_str(
			r#"
server = "localhost:443"
disable_heartbeat = true
max_idle_time = "10m"
idle_padding = true
idle_padding_threshold = "20s"
zero_rtt_handshake = true
early_auth = true
[relay]
disable_heartbeat = false
heartbeat = "7s"
"#,
		)?;
		let parsed: Config = toml::from_str(&toml::to_string(&cfg)?)?;
		assert_eq!(parsed.relay.max_idle_time, Duration::from_secs(600));
		assert!(parsed.relay.idle_padding);
		assert_eq!(parsed.relay.idle_padding_threshold, Duration::from_secs(20));
		assert!(parsed.relay.disable_heartbeat);
		assert!(parsed.relay.early_auth);
		assert_eq!(parsed.relay.heartbeat, Duration::from_secs(7));
		let legacy: Config = toml::from_str("[relay]\nserver = \"localhost:443\"\ndisable_heartbeat = true")?;
		assert!(legacy.relay.disable_heartbeat);
		for (text, ext) in [
			(
				r#"{"server":"localhost:443","early_auth":true,"disable_heartbeat":true,"zero_rtt_handshake":true}"#,
				".json",
			),
			(
				"server: localhost:443\nearly_auth: true\ndisable_heartbeat: true\nzero_rtt_handshake: true",
				".yaml",
			),
		] {
			let cfg = test_parse_config(text, ext)?;
			assert!(cfg.relay.early_auth && cfg.relay.disable_heartbeat);
		}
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

	#[test]
	fn security_and_idle_settings() -> eyre::Result<()> {
		let cfg = test_parse_config(
			r#"
disable_heartbeat = false
max_idle_time = "5s"
[tls]
prefer-post-quantum = true
[security]
prefer_post_quantum = false
[experiment]
zero_rtt_handshake = true
early_auth = true
disable_heartbeat = true
max_idle_time = "2m"
idle_padding = true
idle_padding_threshold = "45s"
handshake_buffer = true
fast_handshake_recovery = false
"#,
			".toml",
		)?;
		assert!(!cfg.relay.prefer_post_quantum);
		assert!(cfg.relay.zero_rtt_handshake && cfg.relay.early_auth);
		assert!(cfg.relay.disable_heartbeat && cfg.relay.idle_padding);
		assert_eq!(cfg.relay.max_idle_time.as_secs(), 120);
		assert_eq!(cfg.relay.idle_padding_threshold.as_secs(), 45);
		assert_eq!(cfg.relay.handshake_buffer, Some(true));
		assert_eq!(cfg.relay.fast_handshake_recovery, Some(false));
		let text = toml::to_string(&cfg)?;
		let parsed: toml::Value = toml::from_str(&text)?;
		assert_eq!(parsed["security"]["prefer-post-quantum"].as_bool(), Some(false));
		assert_eq!(parsed["experimental"]["disable_heartbeat"].as_bool(), Some(true));
		assert!(parsed["tls"].get("prefer-post-quantum").is_none());
		assert!(parsed.get("disable_heartbeat").is_none());
		assert!(toml::from_str::<Config>(&text)?.relay.early_auth);
		let legacy = test_parse_config("relay:\n  prefer_post_quantum: false\n  disable_heartbeat: true", ".yaml")?;
		assert!(legacy.relay.disable_heartbeat && !legacy.relay.prefer_post_quantum);
		Ok(())
	}

	#[test]
	fn prefer_post_quantum_config_roundtrip() -> eyre::Result<()> {
		assert_eq!(
			toml::from_str::<Config>("")?.relay.prefer_post_quantum,
			PREFER_POST_QUANTUM_DEFAULT
		);
		for key in ["prefer-post-quantum", "prefer_post_quantum"] {
			let cfg: Config = toml::from_str(&format!("[tls]\n{key} = true"))?;
			assert!(cfg.relay.prefer_post_quantum);
			let serialized = toml::to_string(&cfg)?;
			assert!(serialized.contains("prefer-post-quantum = true"));
			assert!(toml::from_str::<Config>(&serialized)?.relay.prefer_post_quantum);
			let disabled: Config = toml::from_str(&format!("[tls]\n{key} = false"))?;
			assert!(!disabled.relay.prefer_post_quantum);
			let legacy: Config = toml::from_str(&format!("[relay]\n{key} = true"))?;
			assert!(legacy.relay.prefer_post_quantum);
		}
		let mixed: Config = toml::from_str("[relay]\nprefer-post-quantum = true\n[tls]\nprefer_post_quantum = false")?;
		assert!(!mixed.relay.prefer_post_quantum);
		Ok(())
	}

	#[test]
	fn ech_config_roundtrip_and_backend_validation() -> eyre::Result<()> {
		let input = "[backend]\nmode = 'quiche'\n[tls]\nech_config_list = 'ech.list'";
		let config: Config = toml::from_str(input)?;
		assert_eq!(
			config.relay.ech_config_list.as_deref(),
			Some(std::path::Path::new("ech.list"))
		);
		let roundtrip: Config = toml::from_str(&toml::to_string(&config)?)?;
		assert_eq!(roundtrip.relay.ech_config_list, config.relay.ech_config_list);
		let quinn: Config = toml::from_str("[tls]\nech_config_list = 'ech.list'")?;
		assert_eq!(quinn.relay.backend_mode, BackendMode::Quinn);
		assert_eq!(quinn.relay.ech_config_list, config.relay.ech_config_list);
		assert!(toml::from_str::<Config>("[tls]\nech_config_list = 'ech.list'\ndisable_sni = true").is_err());
		assert!(Config::default().relay.ech_config_list.is_none());
		Ok(())
	}

	#[test]
	fn omitted_lazy_matches_runtime_default() -> eyre::Result<()> {
		for content in ["server = '127.0.0.1:4433'", "[relay]\nserver = '127.0.0.1:4433'"] {
			let cfg: Config = toml::from_str(content)?;
			assert!(cfg.relay.lazy);
			assert_eq!(cfg.relay.lazy, Config::default().relay.lazy);
		}
		let cfg: Config = toml::from_str("lazy = false")?;
		assert!(!cfg.relay.lazy);
		Ok(())
	}

	#[test]
	fn unsafe_partial_credentials_and_unsupported_tls_are_rejected() {
		for input in [
			"[local]\nusername = 'test'",
			"[local]\npassword = 'test'",
			"[backend]\nmode = 'quiche'\n[tls]\ndisable_sni = true",
			"[backend]\nmode = 'quiche'\n[tls]\ndisable_native_certs = true",
			"[backend]\nmode = 'quiche'\n[tls]\ncertificates = ['test.pem']",
		] {
			assert!(toml::from_str::<Config>(input).is_err());
		}
		assert!(toml::from_str::<Config>("[local]\nusername = 'test'\npassword = 'test'").is_ok());
	}

	#[test]
	fn modern_and_legacy_layouts_are_equivalent() {
		let modern = test_parse_config(include_str!("../tests/config/toml_full_config.toml"), ".toml").unwrap();
		let legacy = test_parse_config(include_str!("../tests/config/legacy_full_config.toml"), ".toml").unwrap();
		assert_eq!(toml::to_string(&modern).unwrap(), toml::to_string(&legacy).unwrap());
	}

	#[test]
	fn shared_windows_override_legacy_values_independently() -> eyre::Result<()> {
		let text = r#"
server = "localhost:8443"
password = "test"
[backend]
mode = "quiche"
send_window = 16777216
[backend.quinn]
send_window = 10
receive_window = 111
[relay]
send_window = 20
receive_window = 222
"#;
		let cfg = test_parse_config(text, ".toml")?;
		assert_eq!(cfg.relay.send_window, 16 * 1024 * 1024);
		assert_eq!(cfg.relay.quiche.send_window, cfg.relay.send_window);
		assert_eq!(cfg.relay.receive_window, 111);
		assert_eq!(cfg.relay.quiche.receive_window, 222);

		let output = toml::to_string(&cfg)?;
		let parsed: Config = toml::from_str(&output)?;
		assert_eq!(parsed.relay.receive_window, 111);
		assert_eq!(parsed.relay.quiche.receive_window, 222);
		assert_eq!(output.matches("send_window =").count(), 1);
		Ok(())
	}

	#[test]
	fn shared_windows_in_client_files() -> eyre::Result<()> {
		for (text, ext) in [
			(
				r#"{server:"localhost:8443",password:"test",backend:{send_window:123456,receive_window:654321}}"#,
				".json5",
			),
			(
				"server: localhost:8443\npassword: test\nbackend:\n  mode: quiche\n  send_window: 123456\n  receive_window: \
				 654321",
				".yaml",
			),
		] {
			let cfg = test_parse_config(text, ext)?;
			assert_eq!((cfg.relay.send_window, cfg.relay.receive_window), (123456, 654321));
			assert_eq!(
				(cfg.relay.quiche.send_window, cfg.relay.quiche.receive_window),
				(123456, 654321)
			);
		}
		Ok(())
	}

	#[test]
	fn modern_layout_across_formats() {
		for (content, extension) in
			[
				(
					r#"server = "example.com:8443"
uuid = "00000000-0000-0000-0000-000000000000"
password = "test"
"#,
					".toml",
				),
				(
					r#"{server: "example.com:8443", password: "test", tls: {alpn: ["h3"]}, backend: {quinn: {congestion_control: {controller: "cubic"}}}}"#,
					".json5",
				),
				(
					"server: example.com:8443\npassword: test\ntls:\n  alpn: [h3]\nbackend:\n  quinn:\n    \
					 congestion_control:\n      controller: cubic\n",
					".yaml",
				),
			] {
			let config = test_parse_config(content, extension).unwrap();
			assert_eq!(config.relay.server, ("example.com".into(), 8443));
			assert_eq!(&*config.relay.password, b"test");
			if !content.starts_with("server =") {
				assert_eq!(config.relay.alpn, vec![b"h3".to_vec()]);
				assert_eq!(config.relay.congestion_control, CongestionControl::Cubic);
			}
		}
	}

	#[test]
	fn bbr3_lfn_client_config() {
		let config = test_parse_config(
			"server = 'example.com:8443'\npassword = 'test'\n[backend.quinn.congestion_control]\ncontroller = 'bbr3-lfn'",
			".toml",
		)
		.unwrap();
		assert_eq!(config.relay.congestion_control, CongestionControl::Bbr3Lfn);
	}

	#[test]
	fn modern_explicit_defaults_override_legacy_fields() {
		let config = test_parse_config(
			r#"
server = "modern.example:8443"
zero_rtt_handshake = false
[tls]
skip_cert_verify = false
alpn = []
[backend.quinn]
gso = true
[backend.quinn.congestion_control]
controller = "bbr"
[proxy]
username = "modern_user"
[relay]
server = "legacy.example:443"
zero_rtt_handshake = true
skip_cert_verify = true
alpn = ["h3"]
gso = false
congestion_control = "cubic"
heartbeat = "7s"
[relay.proxy]
server = "127.0.0.1:1080"
username = "legacy_user"
"#,
			".toml",
		)
		.unwrap();
		assert_eq!(config.relay.server.0, "modern.example");
		assert!(!config.relay.zero_rtt_handshake);
		assert!(!config.relay.skip_cert_verify);
		assert!(config.relay.alpn.is_empty());
		assert!(config.relay.gso);
		assert_eq!(config.relay.congestion_control, CongestionControl::Bbr);
		assert_eq!(config.relay.heartbeat, Duration::from_secs(7));
		let proxy = config.relay.proxy.unwrap();
		assert_eq!(proxy.server, ("127.0.0.1".into(), 1080));
		assert_eq!(proxy.username.as_deref(), Some("modern_user"));
	}

	#[test]
	fn rejects_invalid_sections_and_unknown_fields() {
		for content in [
			"typo = true",
			"[tls]\nskip_cert_verfy = true",
			"[backend]\nmode = 'quic'",
			"[backend.quinn]\nsend_windw = 10",
			"[backend.quinn.congestion_control]\ncontroller = 'invalid'",
			"[backend.quiche]\nunknown_knob = 1",
			"[relay]\ntypo = true",
			"relay = false",
			"tls = false\n[relay]\nalpn = ['h3']",
		] {
			assert!(test_parse_config(content, ".toml").is_err(), "accepted {content}");
		}
	}

	#[test]
	fn test_backend_mode_quiche_and_subsections() {
		let config = r#"
server = "127.0.0.1:8443"
password = "test"

[backend]
mode = "quiche"

[backend.quinn]
initial_mtu = 1400

[backend.quiche]
max_concurrent_bi_streams = 50
zero_rtt = true
max_idle_time = "45s"
"#;
		let parsed = test_parse_config(config, ".toml").unwrap();
		assert_eq!(parsed.relay.backend_mode, BackendMode::Quiche);
		assert_eq!(parsed.relay.initial_mtu, 1400);
		assert_eq!(parsed.relay.quiche.max_concurrent_bi_streams, 50);
		assert!(parsed.relay.quiche.zero_rtt);
		assert_eq!(parsed.relay.quiche.max_idle_time, Duration::from_secs(45));
	}

	#[test]
	fn test_backend_mode_defaults_to_quinn() {
		let parsed = test_parse_config("server = \"127.0.0.1:8443\"\n", ".toml").unwrap();
		assert_eq!(parsed.relay.backend_mode, BackendMode::Quinn);
	}

	#[test]
	fn legacy_transport_fields_follow_the_selected_quiche_backend() {
		let config = r#"
server = "127.0.0.1:8443"
password = "test"

[backend]
mode = "quiche"

[relay]
congestion_control = "cubic"
send_window = 111
receive_window = 222
initial_mtu = 1400
pmtu = false
"#;
		let parsed = test_parse_config(config, ".toml").unwrap();
		// The three keys with a quiche counterpart must reach the backend that
		// is actually built, not the quinn table the quiche builder never
		// reads.
		assert_eq!(parsed.relay.quiche.congestion_control.controller, CongestionControl::Cubic);
		assert_eq!(parsed.relay.quiche.send_window, 111);
		assert_eq!(parsed.relay.quiche.receive_window, 222);
		// The unchanged quinn table still absorbs the modern `[backend.quinn]`
		// contract, but the quiche path must take its tuning from `quiche`.
		assert_ne!(parsed.relay.send_window, 111);
		assert_ne!(parsed.relay.receive_window, 222);
		// Keys without a quiche equivalent keep their legacy destination.
		assert_eq!(parsed.relay.initial_mtu, 1400);
		assert!(!parsed.relay.pmtu);

		let serialized = toml::to_string_pretty(&parsed).unwrap();
		let reparsed: Config = toml::from_str(&serialized).unwrap();
		assert_eq!(reparsed.relay.quiche.congestion_control.controller, CongestionControl::Cubic);
		assert_eq!(reparsed.relay.quiche.send_window, 111);
		assert_eq!(reparsed.relay.quiche.receive_window, 222);
		assert_eq!(reparsed.relay.initial_mtu, 1400);
	}

	#[test]
	fn legacy_transport_fields_stay_on_quinn_by_default() {
		let config = r#"
server = "127.0.0.1:8443"
password = "test"

[relay]
congestion_control = "cubic"
send_window = 111
receive_window = 222
initial_mtu = 1400
"#;
		let parsed = test_parse_config(config, ".toml").unwrap();
		// Without an explicit `backend.mode`, quinn remains selected and the
		// historical destinations are unchanged.
		assert_eq!(parsed.relay.backend_mode, BackendMode::Quinn);
		assert_eq!(parsed.relay.congestion_control, CongestionControl::Cubic);
		assert_eq!(parsed.relay.send_window, 111);
		assert_eq!(parsed.relay.receive_window, 222);
		assert_eq!(parsed.relay.initial_mtu, 1400);
		// The untouched quiche table keeps its own defaults.
		assert_eq!(parsed.relay.quiche.congestion_control.controller, CongestionControl::Bbr);
		assert_eq!(parsed.relay.quiche.send_window, 20 * 1024 * 1024);
	}

	#[test]
	fn modern_quiche_values_win_over_legacy_transport_fields() {
		let config = r#"
server = "127.0.0.1:8443"
password = "test"

[backend]
mode = "quiche"

[backend.quiche]
send_window = 555

[backend.quiche.congestion_control]
controller = "newreno"

[relay]
congestion_control = "cubic"
send_window = 111
receive_window = 222
"#;
		let parsed = test_parse_config(config, ".toml").unwrap();
		assert_eq!(parsed.relay.quiche.send_window, 555);
		assert_eq!(parsed.relay.quiche.congestion_control.controller, CongestionControl::NewReno);
		// Keys the modern table leaves unspecified still inherit the legacy
		// value.
		assert_eq!(parsed.relay.quiche.receive_window, 222);
	}

	#[test]
	fn serialization_emits_modern_layout_and_roundtrips_values() {
		let mut config = test_parse_config(include_str!("../tests/config/all_relay_options_toml.toml"), ".toml").unwrap();
		config.sniffer.enabled = true;
		config.sniffer.override_destination = true;
		config.relay.server = ("::1".into(), 8443);
		config.relay.proxy = Some(ProxyConfig {
			server: ("::1".into(), 1080),
			username: Some("proxy_user".into()),
			password: Some("proxy_password".into()),
			..Default::default()
		});
		config.local.tcp_forward.push(TcpForward {
			listen: "127.0.0.1:8080".parse().unwrap(),
			remote: ("::1".into(), 80),
		});
		config.local.udp_forward.push(UdpForward {
			listen: "127.0.0.1:5353".parse().unwrap(),
			remote: ("::1".into(), 53),
			timeout: Duration::from_secs(12),
		});
		let output = toml::to_string_pretty(&config).unwrap();
		assert!(!output.contains("[relay"));
		assert!(output.contains("[tls]"));
		assert!(output.contains("[backend.quinn.congestion_control]"));
		assert!(output.contains("[backend.quiche]"));
		assert!(output.contains("[::1]:8443"));
		let reparsed: Config = toml::from_str(&output).unwrap();
		assert!(reparsed.sniffer.enabled && reparsed.sniffer.override_destination);
		assert_eq!(output, toml::to_string_pretty(&reparsed).unwrap());
	}

	#[test]
	fn direct_serde_still_accepts_legacy_files() {
		let config: Config = toml::from_str(include_str!("../tests/config/legacy_full_config.toml")).unwrap();
		assert_eq!(config.relay.server.0, "example.com");
		assert_eq!(config.relay.alpn, vec![b"h3".to_vec(), b"h2".to_vec()]);
	}

	fn parse_server(s: &str) -> Result<(String, u16), serde::de::value::Error> {
		use serde::de::IntoDeserializer;
		deserialize_server(s.into_deserializer())
	}

	#[test]
	fn deserialize_server_handles_ipv6_domains_and_rejects_ambiguous() {
		assert_eq!(parse_server("example.com:443").unwrap(), ("example.com".to_string(), 443));
		assert_eq!(parse_server("1.2.3.4:8443").unwrap(), ("1.2.3.4".to_string(), 8443));
		assert_eq!(parse_server("[2001:db8::1]:443").unwrap(), ("2001:db8::1".to_string(), 443));
		assert_eq!(parse_server("[::1]:8443").unwrap(), ("::1".to_string(), 8443));

		// Unbracketed IPv6 is ambiguous and must be rejected rather than split
		// wrong.
		assert!(parse_server("2001:db8::1").is_err());
		assert!(parse_server("::1").is_err());
		// Missing port / malformed.
		assert!(parse_server("example.com").is_err());
		assert!(parse_server("[2001:db8::1]").is_err());
	}

	fn test_parse_config(config_content: &str, extension: &str) -> eyre::Result<Config> {
		test_parse_config_with_env(config_content, extension, EnvState::default())
	}

	fn test_parse_config_with_env(config_content: &str, extension: &str, env_state: EnvState) -> eyre::Result<Config> {
		use std::fs;

		use tempfile::tempdir;

		let temp_dir = tempdir().unwrap();

		let config_path = temp_dir.path().join(format!("config{}", extension));

		fs::write(&config_path, config_content).unwrap();

		let os_args = vec![
			"test_binary".to_owned(),
			"--config".to_owned(),
			config_path.to_string_lossy().into_owned(),
		];

		let cli = Cli::try_parse_from(os_args).map_err(|e| ConfigError::Figment(figment::Error::from(e.to_string())))?;

		Config::parse(cli, env_state)
	}
	#[test]
	fn test_backward_compatibility_standard_json() {
		let json_config = include_str!("../tests/config/backward_compatibility_standard_json.json");

		let config = test_parse_config(json_config, ".json5");
		assert!(config.is_ok(), "Standard JSON should be parseable by JSON5");

		let config = config.unwrap();
		assert_eq!(config.log_level, "info");
		assert_eq!(config.relay.server.0, "example.com");
		assert_eq!(config.relay.server.1, 8443);
	}

	#[test]
	fn test_json5_syntax_error_identifies_file() {
		let result = test_parse_config("{ relay: ", ".json5");
		assert!(result.is_err_and(|error| error.to_string().contains("config.json5")));
	}

	#[test]
	fn test_json5_comments() {
		let json5_config = include_str!("../tests/config/json5_comments.json5");

		let config = test_parse_config(json5_config, ".json5");
		assert!(config.is_ok(), "JSON5 with comments should be parseable");
	}

	#[test]
	fn test_json5_trailing_commas() {
		let json5_config = include_str!("../tests/config/json5_trailing_commas.json5");

		let config = test_parse_config(json5_config, ".json5");
		assert!(config.is_ok(), "JSON5 with trailing commas should be parseable");
	}

	#[test]
	fn test_json5_unquoted_keys() {
		let json5_config = include_str!("../tests/config/json5_unquoted_keys.json5");

		let config = test_parse_config(json5_config, ".json5");
		assert!(config.is_ok(), "JSON5 with unquoted keys should be parseable");
	}

	#[test]
	fn test_json5_single_quotes() {
		let json5_config = include_str!("../tests/config/json5_single_quotes.json5");

		let config = test_parse_config(json5_config, ".json5");
		assert!(config.is_ok(), "JSON5 with single quotes should be parseable");
	}

	#[test]
	fn test_json5_multiline_strings() {
		let json5_config = include_str!("../tests/config/json5_multiline_strings.json5");

		let config = test_parse_config(json5_config, ".json5");
		assert!(config.is_ok(), "JSON5 with multiline strings should be parseable");
	}

	#[test]
	fn test_json5_mixed_features() {
		let json5_config = include_str!("../tests/config/json5_mixed_features.json5");

		let config = test_parse_config(json5_config, ".json5");
		assert!(config.is_ok(), "JSON5 with mixed features should be parseable");

		let config = config.unwrap();
		assert_eq!(config.log_level, "info");
	}

	#[test]
	fn test_complex_config_with_all_fields() {
		let json5_config = include_str!("../tests/config/complex_config_with_all_fields.json5");

		let config = test_parse_config(json5_config, ".json5");
		assert!(config.is_ok(), "Complex JSON5 config should be parseable");

		let config = config.unwrap();
		assert_eq!(config.log_level, "debug");
		assert!(config.relay.zero_rtt_handshake);
	}

	#[test]
	fn test_default_values() {
		let json5_config = include_str!("../tests/config/default_values.json5");

		let config = test_parse_config(json5_config, ".json5").unwrap();

		assert_eq!(config.log_level, "info");
		assert_eq!(config.relay.ipstack_prefer, StackPrefer::V4first);
		assert_eq!(config.relay.udp_relay_mode, UdpRelayMode::Native);
		assert_eq!(config.relay.congestion_control, CongestionControl::Bbr);
		assert!(!config.relay.zero_rtt_handshake);
		assert!(!config.relay.disable_sni);
		assert_eq!(config.relay.timeout, Duration::from_secs(8));
		assert_eq!(config.relay.heartbeat, Duration::from_secs(3));
		assert!(!config.relay.disable_native_certs);
		assert_eq!(config.relay.send_window, 20 * 1024 * 1024);
		assert_eq!(config.relay.receive_window, 8 * 1024 * 1024);
		assert_eq!(config.relay.initial_mtu, 1200);
		assert_eq!(config.relay.min_mtu, 1200);
		assert!(config.relay.gso);
		assert!(config.relay.pmtu);
		assert_eq!(config.relay.gc_interval, Duration::from_secs(3));
		assert_eq!(config.relay.gc_lifetime, Duration::from_secs(15));
		assert!(!config.relay.skip_cert_verify);
		// Reconnect defaults: enabled, 500ms initial backoff capped at 30s.
		assert!(config.relay.reconnect);
		assert_eq!(config.relay.reconnect_initial_backoff, Duration::from_millis(500));
		assert_eq!(config.relay.reconnect_max_backoff, Duration::from_secs(30));
		assert_eq!(config.local.max_packet_size, 1500);
	}

	#[test]
	fn test_reconnect_can_be_disabled_and_tuned() {
		// A config omitting reconnect keeps the defaults (backward compatible).
		let default_cfg = r#"{ "relay": { "server": "example.com:8443", "uuid": "00000000-0000-0000-0000-000000000000", "password": "pw" } }"#;
		let config = test_parse_config(default_cfg, ".json5").unwrap();
		assert!(config.relay.reconnect);

		// Explicit values are honoured, including disabling reconnect and
		// humantime-formatted backoff durations.
		let tuned = r#"{
			"relay": {
				"server": "example.com:8443",
				"uuid": "00000000-0000-0000-0000-000000000000",
				"password": "pw",
				"reconnect": false,
				"reconnect_initial_backoff": "2s",
				"reconnect_max_backoff": "1m"
			}
		}"#;
		let config = test_parse_config(tuned, ".json5").unwrap();
		assert!(!config.relay.reconnect);
		assert_eq!(config.relay.reconnect_initial_backoff, Duration::from_secs(2));
		assert_eq!(config.relay.reconnect_max_backoff, Duration::from_secs(60));
	}

	#[test]
	fn test_tcp_udp_forward() {
		let json5_config = include_str!("../tests/config/tcp_udp_forward.json5");

		let config = test_parse_config(json5_config, ".json5").unwrap();

		assert_eq!(config.local.tcp_forward.len(), 2);
		assert_eq!(config.local.tcp_forward[0].listen.to_string(), "127.0.0.1:8080");
		assert_eq!(config.local.tcp_forward[0].remote.0, "google.com");
		assert_eq!(config.local.tcp_forward[0].remote.1, 80);

		assert_eq!(config.local.udp_forward.len(), 1);
		assert_eq!(config.local.udp_forward[0].listen.to_string(), "127.0.0.1:5353");
		assert_eq!(config.local.udp_forward[0].remote.0, "8.8.8.8");
		assert_eq!(config.local.udp_forward[0].remote.1, 53);
		assert_eq!(config.local.udp_forward[0].timeout, Duration::from_secs(10));
	}

	#[test]
	fn test_invalid_uuid() {
		let json5_config = include_str!("../tests/config/invalid_uuid.json5");

		let config = test_parse_config(json5_config, ".json5");
		assert!(config.is_err());
	}

	#[test]
	fn test_invalid_socket_addr() {
		let json5_config = include_str!("../tests/config/invalid_socket_addr.json5");

		let config = test_parse_config(json5_config, ".json5");
		assert!(config.is_err());
	}

	#[test]
	fn test_alpn_configuration() {
		let json5_config = include_str!("../tests/config/alpn_configuration.json5");

		let config = test_parse_config(json5_config, ".json5").unwrap();
		assert_eq!(config.relay.alpn.len(), 3);
		assert_eq!(config.relay.alpn[0], b"h3".to_vec());
		assert_eq!(config.relay.alpn[1], b"h2".to_vec());
		assert_eq!(config.relay.alpn[2], b"http/1.1".to_vec());
	}

	#[test]
	fn test_proxy_config() {
		let toml_config = r#"
[relay]
server = "example.com:443"
uuid = "00000000-0000-0000-0000-000000000000"
password = "pass"
[relay.proxy]
server = "127.0.0.1:1080"
username = "user"
password = "pwd"

[local]
server = "127.0.0.1:1081"
"#;
		let config = test_parse_config(toml_config, ".toml").unwrap();
		let proxy = config.relay.proxy.unwrap();
		assert_eq!(proxy.server.0, "127.0.0.1");
		assert_eq!(proxy.server.1, 1080);
		assert_eq!(proxy.username.unwrap(), "user");
		assert_eq!(proxy.password.unwrap(), "pwd");
	}

	#[test]
	fn test_proxy_config_json5() {
		let json5_config = include_str!("../tests/config/proxy_json5.json5");

		let config = test_parse_config(json5_config, ".json5").unwrap();
		let proxy = config.relay.proxy.unwrap();
		assert_eq!(proxy.server.0, "127.0.0.1");
		assert_eq!(proxy.server.1, 1080);
		assert_eq!(proxy.username.unwrap(), "proxy_user");
		assert_eq!(proxy.password.unwrap(), "proxy_pass");
		assert_eq!(proxy.udp_buffer_size, 4096);
	}

	#[test]
	fn test_proxy_config_yaml() {
		let yaml_config = include_str!("../tests/config/proxy_yaml.yaml");

		let config = test_parse_config(yaml_config, ".yaml").unwrap();
		let proxy = config.relay.proxy.unwrap();
		assert_eq!(proxy.server.0, "socks5.proxy.com");
		assert_eq!(proxy.server.1, 1080);
		assert_eq!(proxy.username.unwrap(), "yaml_user");
		assert_eq!(proxy.password.unwrap(), "yaml_pass");
		assert_eq!(proxy.udp_buffer_size, 8192);
	}

	#[test]
	fn test_proxy_minimal_config() {
		let toml_config = include_str!("../tests/config/proxy_minimal.toml");

		let config = test_parse_config(toml_config, ".toml").unwrap();
		let proxy = config.relay.proxy.unwrap();
		assert_eq!(proxy.server.0, "proxy.example.com");
		assert_eq!(proxy.server.1, 1080);
		assert!(proxy.username.is_none());
		assert!(proxy.password.is_none());
		assert_eq!(proxy.udp_buffer_size, 2048);
	}

	#[test]
	fn test_proxy_defaults() {
		let json5_config = include_str!("../tests/config/proxy_defaults.json5");

		let config = test_parse_config(json5_config, ".json5").unwrap();
		let proxy = config.relay.proxy.unwrap();
		assert_eq!(proxy.server.0, "127.0.0.1");
		assert_eq!(proxy.server.1, 1080);
		assert!(proxy.username.is_none());
		assert!(proxy.password.is_none());
		assert_eq!(proxy.udp_buffer_size, 2048);
	}

	#[test]
	fn test_no_proxy_config() {
		let toml_config = include_str!("../tests/config/no_proxy.toml");

		let config = test_parse_config(toml_config, ".toml").unwrap();
		assert!(config.relay.proxy.is_none());
	}

	#[test]
	fn test_ipv6_server_address() {
		let json5_config = include_str!("../tests/config/ipv6_server_address.json5");

		let config = test_parse_config(json5_config, ".json5").unwrap();
		assert!(config.local.server.is_ipv6());
		assert_eq!(config.local.server.to_string(), "[::1]:1080");
	}

	#[test]
	fn test_socks5_authentication() {
		let json5_config = include_str!("../tests/config/socks5_authentication.json5");

		let config = test_parse_config(json5_config, ".json5").unwrap();
		assert!(config.local.username.is_some());
		assert!(config.local.password.is_some());
		assert_eq!(config.local.username.as_ref().unwrap(), b"socks_user");
		assert_eq!(config.local.password.as_ref().unwrap(), b"socks_pass");
	}

	#[test]
	fn test_toml_basic_config() {
		let toml_config = include_str!("../tests/config/toml_basic_config.toml");

		let config = test_parse_config(toml_config, ".toml").unwrap();

		assert_eq!(config.log_level, "info");
		assert_eq!(config.relay.server.0, "example.com");
		assert_eq!(config.relay.server.1, 443);
		assert_eq!(config.local.server.to_string(), "127.0.0.1:1080");
	}

	#[test]
	fn test_toml_with_defaults() {
		let toml_config = include_str!("../tests/config/toml_with_defaults.toml");

		let config = test_parse_config(toml_config, ".toml").unwrap();

		assert_eq!(config.log_level, "info");
		assert_eq!(config.relay.congestion_control, CongestionControl::Bbr);
		assert_eq!(config.relay.udp_relay_mode, UdpRelayMode::Native);
		assert_eq!(config.relay.timeout, Duration::from_secs(8));
		assert_eq!(config.relay.heartbeat, Duration::from_secs(3));
		assert_eq!(config.relay.initial_mtu, 1200);
		assert_eq!(config.relay.min_mtu, 1200);
		assert!(config.relay.gso);
		assert!(config.relay.pmtu);
		assert!(!config.relay.zero_rtt_handshake);
		assert!(!config.relay.disable_sni);
	}

	#[test]
	fn test_toml_full_config() {
		let toml_config = include_str!("../tests/config/toml_full_config.toml");

		let config = test_parse_config(toml_config, ".toml").unwrap();

		assert_eq!(config.log_level, "debug");
		assert_eq!(config.relay.server.0, "example.com");
		assert_eq!(config.relay.server.1, 8443);
		assert_eq!(config.relay.ipstack_prefer, StackPrefer::V6first);
		assert_eq!(config.relay.udp_relay_mode, UdpRelayMode::Quic);
		assert_eq!(config.relay.congestion_control, CongestionControl::Bbr);
		assert_eq!(config.relay.alpn.len(), 2);
		assert_eq!(config.relay.alpn[0], b"h3".to_vec());
		assert_eq!(config.relay.alpn[1], b"h2".to_vec());
		assert!(config.relay.prefer_post_quantum);
		assert!(config.relay.zero_rtt_handshake);
		assert!(config.relay.disable_sni);
		assert_eq!(config.relay.timeout, Duration::from_secs(10));
		assert_eq!(config.relay.heartbeat, Duration::from_secs(5));
		assert_eq!(config.relay.send_window, 32777216);
		assert_eq!(config.relay.receive_window, 16388608);
		assert_eq!(config.relay.initial_mtu, 1400);
		assert_eq!(config.relay.min_mtu, 1300);
		assert!(!config.relay.gso);
		assert!(!config.relay.pmtu);
		assert_eq!(config.relay.gc_interval, Duration::from_secs(5));
		assert_eq!(config.relay.gc_lifetime, Duration::from_secs(20));
		assert_eq!(config.local.server.to_string(), "[::1]:1080");
		assert_eq!(config.local.dual_stack, Some(false));
		assert_eq!(config.local.max_packet_size, 2000);
	}

	#[test]
	fn test_toml_with_forwarding() {
		let toml_config = include_str!("../tests/config/toml_with_forwarding.toml");

		let config = test_parse_config(toml_config, ".toml").unwrap();

		assert_eq!(config.local.tcp_forward.len(), 1);
		assert_eq!(config.local.tcp_forward[0].listen.to_string(), "127.0.0.1:8080");
		assert_eq!(config.local.tcp_forward[0].remote.0, "example.com");
		assert_eq!(config.local.tcp_forward[0].remote.1, 80);

		assert_eq!(config.local.udp_forward.len(), 1);
		assert_eq!(config.local.udp_forward[0].listen.to_string(), "127.0.0.1:5353");
		assert_eq!(config.local.udp_forward[0].remote.0, "8.8.8.8");
		assert_eq!(config.local.udp_forward[0].remote.1, 53);
		assert_eq!(config.local.udp_forward[0].timeout, Duration::from_secs(30));
	}

	#[test]
	fn test_parse_json5_file() {
		let config_content = include_str!("../tests/config/basic.json5");

		let config = test_parse_config(config_content, ".json5").unwrap();
		assert_eq!(config.log_level, "debug");
		assert_eq!(config.relay.server.0, "example.com");
		assert_eq!(config.relay.server.1, 8443);
	}

	#[test]
	fn test_parse_toml_file() {
		let config_content = include_str!("../tests/config/basic.toml");

		let config = test_parse_config(config_content, ".toml").unwrap();
		assert_eq!(config.log_level, "warn");
		assert_eq!(config.relay.server.0, "test.example.com");
		assert_eq!(config.relay.server.1, 9443);
		assert_eq!(config.relay.udp_relay_mode, UdpRelayMode::Quic);
		assert!(config.relay.zero_rtt_handshake);
	}

	#[test]
	fn test_parse_yaml_file() {
		let config_content = include_str!("../tests/config/basic.yaml");

		let config = test_parse_config(config_content, ".yaml").unwrap();
		assert_eq!(config.log_level, "info");
		assert_eq!(config.relay.server.0, "yaml.example.com");
		assert_eq!(config.relay.server.1, 8443);
	}

	#[test]
	fn test_env_var_config_format() {
		let config_content = include_str!("../tests/config/env_yaml.toml");

		let env_state = EnvState {
			tuic_config_format: Some("yaml".to_string()),
		};

		// Even with .toml extension, should parse as YAML
		let config = test_parse_config_with_env(config_content, ".toml", env_state).unwrap();
		assert_eq!(config.relay.server.0, "env.example.com");
		assert_eq!(config.log_level, "error");
	}

	#[test]
	fn test_env_var_unsupported_format() {
		let config_content = include_str!("../tests/config/env_yaml.toml");

		let env_state = EnvState {
			tuic_config_format: Some("invalid_format".to_string()),
		};

		let result = test_parse_config_with_env(config_content, ".toml", env_state);
		assert!(matches!(
			result.unwrap_err().downcast_ref::<ConfigError>(),
			Some(ConfigError::UnsupportedFormat(_))
		));
	}

	#[test]
	fn test_unknown_extension_errors() {
		let config_content = include_str!("../tests/config/env_yaml.toml");

		let result = test_parse_config(config_content, ".txt");
		assert!(matches!(
			result.unwrap_err().downcast_ref::<ConfigError>(),
			Some(ConfigError::UnknownFormat)
		));
	}

	#[test]
	fn test_config_not_found() {
		let cli = Cli {
			config: Some(PathBuf::from("/nonexistent/path/config.json")),
		};

		let result = Config::parse(cli, EnvState::default());
		assert!(result.is_err());
		let err = result.unwrap_err();
		let config_err = err.downcast_ref::<ConfigError>().unwrap();
		assert!(matches!(config_err, ConfigError::ConfigNotFound(_)));
	}

	#[test]
	fn test_no_config_specified() {
		let cli = Cli { config: None };

		let result = Config::parse(cli, EnvState::default());
		assert!(result.is_err());
		let err = result.unwrap_err();
		let config_err = err.downcast_ref::<ConfigError>().unwrap();
		assert!(matches!(config_err, ConfigError::NoConfig));
	}

	#[test]
	fn test_backward_compat_json_to_toml() {
		let json5_content = include_str!("../tests/config/compat_json.json5");

		let json_config = test_parse_config(json5_content, ".json5").unwrap();

		assert_eq!(json_config.relay.server.0, "compat.example.com");
		assert_eq!(json_config.relay.server.1, 8443);
		assert_eq!(json_config.log_level, "warn");
	}

	#[test]
	fn test_all_relay_options_toml() {
		let config_content = include_str!("../tests/config/all_relay_options_toml.toml");

		let config = test_parse_config(config_content, ".toml").unwrap();

		assert_eq!(config.log_level, "trace");
		assert_eq!(config.relay.server.0, "full.example.com");
		assert_eq!(config.relay.server.1, 8443);
		assert_eq!(config.relay.ip, Some("192.168.1.100".parse().unwrap()));
		assert_eq!(config.relay.ipstack_prefer, StackPrefer::V4only);
		assert_eq!(config.relay.certificates.len(), 2);
		assert_eq!(config.relay.udp_relay_mode, UdpRelayMode::Quic);
		assert_eq!(config.relay.congestion_control, CongestionControl::Cubic);
		assert_eq!(config.relay.alpn.len(), 1);
		assert!(config.relay.zero_rtt_handshake);
		assert!(config.relay.disable_sni);
		assert_eq!(config.relay.timeout, Duration::from_secs(20));
		assert_eq!(config.relay.heartbeat, Duration::from_secs(10));
		assert!(config.relay.disable_native_certs);
		assert_eq!(config.relay.send_window, 20000000);
		assert_eq!(config.relay.receive_window, 10000000);
		assert_eq!(config.relay.initial_mtu, 1500);
		assert_eq!(config.relay.min_mtu, 1280);
		assert!(!config.relay.gso);
		assert!(!config.relay.pmtu);
		assert_eq!(config.relay.gc_interval, Duration::from_secs(10));
		assert_eq!(config.relay.gc_lifetime, Duration::from_secs(60));
		assert!(config.relay.skip_cert_verify);

		assert_eq!(config.local.server.to_string(), "[::1]:9999");
		assert_eq!(config.local.username, Some(b"user123".to_vec()));
		assert_eq!(config.local.password, Some(b"pass456".to_vec()));
		assert_eq!(config.local.dual_stack, Some(true));
		assert_eq!(config.local.max_packet_size, 2000);
	}

	#[test]
	fn test_forwarding_yaml() {
		let config_content = include_str!("../tests/config/forwarding.yaml");

		let config = test_parse_config(config_content, ".yaml").unwrap();

		assert_eq!(config.local.tcp_forward.len(), 1);
		assert_eq!(config.local.tcp_forward[0].listen.to_string(), "127.0.0.1:8080");
		assert_eq!(config.local.tcp_forward[0].remote.0, "example.com");
		assert_eq!(config.local.tcp_forward[0].remote.1, 80);

		assert_eq!(config.local.udp_forward.len(), 1);
		assert_eq!(config.local.udp_forward[0].listen.to_string(), "127.0.0.1:5353");
		assert_eq!(config.local.udp_forward[0].remote.0, "8.8.8.8");
		assert_eq!(config.local.udp_forward[0].timeout, Duration::from_secs(30));
	}
}
