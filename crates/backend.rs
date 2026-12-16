//! On-disk QUIC settings shared by tuic-client and tuic-server.

use figment::value::{Dict, Value};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _, ser::SerializeMap};

use super::{QuicheConfig, QuinnConfig};

pub(super) const DEFAULT_SEND_WINDOW: u64 = 20 * 1024 * 1024;
pub(super) const DEFAULT_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;

// The default stream and connection windows match Hysteria 2. A custom
// legacy receive_window keeps the backend's original flow control policy.
pub(crate) fn default_connection_window(stream: u64) -> Option<u32> {
	(stream == u64::from(DEFAULT_RECEIVE_WINDOW)).then_some(20 * 1024 * 1024)
}

#[cfg(not(target_arch = "loongarch64"))]
impl QuicheConfig {
	pub(crate) fn connection_opts(&self) -> wind_tuic::quiche::ConnectionOpts {
		let conn = default_connection_window(self.receive_window).map(u64::from);
		wind_tuic::quiche::ConnectionOpts {
			max_idle_timeout: self.max_idle_time,
			max_concurrent_bi_streams: self.max_concurrent_bi_streams,
			max_concurrent_uni_streams: self.max_concurrent_uni_streams,
			congestion_control: self.congestion_control.controller.into(),
			send_window: self.send_window,
			receive_window: self.receive_window,
			init_stream_receive_window: conn.map(|_| self.receive_window),
			max_stream_receive_window: conn.map(|_| self.receive_window),
			init_conn_receive_window: conn,
			max_conn_receive_window: conn,
			..Default::default()
		}
	}
}

/// LoongArch64 builds support Quinn. Other targets also provide Quiche.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendMode {
	#[default]
	Quinn,
	Quiche,
}

/// Keep the existing runtime fields so embedders can still tune each backend.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(from = "BackendFile")]
pub struct BackendConfig {
	pub mode: BackendMode,
	pub quinn: QuinnConfig,
	pub quiche: QuicheConfig,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct BackendFile {
	mode: BackendMode,
	#[serde(deserialize_with = "send_window")]
	send_window: Option<u64>,
	// Shared values must fit Quinn. A legacy Quiche-only window remains u64.
	#[serde(deserialize_with = "receive_window")]
	receive_window: Option<u32>,
	quinn: QuinnConfig,
	quiche: QuicheConfig,
}

// Only a missing key falls back to legacy settings. Keep the field name
// when the server deserializes from an intermediate Figment value.
fn send_window<'de, D: Deserializer<'de>>(de: D) -> Result<Option<u64>, D::Error> {
	u64::deserialize(de)
		.map(Some)
		.map_err(|err| D::Error::custom(format_args!("backend.send_window {err}")))
}

fn receive_window<'de, D: Deserializer<'de>>(de: D) -> Result<Option<u32>, D::Error> {
	u32::deserialize(de)
		.map(Some)
		.map_err(|err| D::Error::custom(format_args!("backend.receive_window {err}")))
}

impl From<BackendFile> for BackendConfig {
	fn from(mut file: BackendFile) -> Self {
		if let Some(send) = file.send_window {
			file.quinn.send_window = send;
			file.quiche.send_window = send;
		}
		if let Some(receive) = file.receive_window {
			file.quinn.receive_window = receive;
			file.quiche.receive_window = u64::from(receive);
		}
		Self {
			mode: file.mode,
			quinn: file.quinn,
			quiche: file.quiche,
		}
	}
}

impl Serialize for BackendConfig {
	fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
		fn table<E: serde::ser::Error>(config: &impl Serialize) -> Result<Dict, E> {
			Value::serialize(config)
				.map_err(E::custom)?
				.into_dict()
				.ok_or_else(|| E::custom("expected a backend settings table"))
		}

		let mut quinn = table(&self.quinn)?;
		let mut quiche = table(&self.quiche)?;
		let mut out = serializer.serialize_map(None)?;
		out.serialize_entry("mode", &self.mode)?;
		// An old file can carry two different values. Only lift matching
		// windows, so switching modes after a round trip remains lossless.
		if self.quinn.send_window == self.quiche.send_window {
			out.serialize_entry("send_window", &self.quinn.send_window)?;
			quinn.remove("send_window");
			quiche.remove("send_window");
		}
		if u64::from(self.quinn.receive_window) == self.quiche.receive_window {
			out.serialize_entry("receive_window", &self.quinn.receive_window)?;
			quinn.remove("receive_window");
			quiche.remove("receive_window");
		}
		out.serialize_entry("quinn", &quinn)?;
		out.serialize_entry("quiche", &quiche)?;
		out.end()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn shared_windows_keep_custom_limits_independent() -> eyre::Result<()> {
		let cfg: BackendConfig = toml::from_str("send_window = 16777216")?;
		assert_eq!(cfg.quinn.send_window, 16 * 1024 * 1024);
		assert_eq!(cfg.quiche.send_window, cfg.quinn.send_window);
		assert_eq!(
			default_connection_window(cfg.quinn.receive_window.into()),
			Some(20 * 1024 * 1024)
		);
		assert_eq!(default_connection_window(65536), None);
		Ok(())
	}

	#[cfg(not(target_arch = "loongarch64"))]
	#[test]
	fn shared_windows_set_both_quiche_receive_limits() -> eyre::Result<()> {
		let opts = QuicheConfig::default().connection_opts();
		assert_eq!(opts.send_window, 20 * 1024 * 1024);
		assert_eq!(opts.init_stream_receive_window, Some(8 * 1024 * 1024));
		assert_eq!(opts.max_stream_receive_window, opts.init_stream_receive_window);
		assert_eq!(opts.init_conn_receive_window, Some(20 * 1024 * 1024));
		assert_eq!(opts.max_conn_receive_window, opts.init_conn_receive_window);
		for text in ["receive_window = 65536", "[quiche]\nreceive_window = 4294967296"] {
			let cfg: BackendConfig = toml::from_str(text)?;
			let opts = cfg.quiche.connection_opts();
			assert_eq!(opts.receive_window, cfg.quiche.receive_window);
			assert_eq!(opts.init_stream_receive_window, None);
			assert_eq!(opts.init_conn_receive_window, None);
			assert_eq!(opts.max_stream_receive_window, None);
			assert_eq!(opts.max_conn_receive_window, None);
		}
		Ok(())
	}

	#[test]
	fn shared_windows_are_emitted_once_and_survive_switching_modes() -> eyre::Result<()> {
		let defaults = toml::to_string(&BackendConfig::default())?;
		assert!(defaults.contains("send_window = 20971520"));
		assert!(defaults.contains("receive_window = 8388608"));
		for mode in ["quinn", "quiche"] {
			let mut cfg: BackendConfig = toml::from_str(&format!(
				"mode = '{mode}'\nsend_window = 4294967296\nreceive_window = 65536\n[quinn]\nsend_window = \
				 1\n[quiche]\nreceive_window = 2"
			))?;
			cfg.mode = match cfg.mode {
				BackendMode::Quinn => BackendMode::Quiche,
				BackendMode::Quiche => BackendMode::Quinn,
			};
			let output = toml::to_string(&cfg)?;
			let table: toml::Table = toml::from_str(&output)?;
			for key in ["send_window", "receive_window"] {
				assert!(table.contains_key(key));
				assert!(table["quinn"].get(key).is_none());
				assert!(table["quiche"].get(key).is_none());
			}
			let parsed: BackendConfig = toml::from_str(&output)?;
			assert_eq!(parsed.mode, cfg.mode);
			assert_eq!((parsed.quinn.send_window, parsed.quinn.receive_window), (1 << 32, 65536));
			assert_eq!((parsed.quiche.send_window, parsed.quiche.receive_window), (1 << 32, 65536));
		}
		Ok(())
	}

	#[test]
	fn shared_windows_keep_legacy_width_and_validate_shadowed_fields() -> eyre::Result<()> {
		let cfg: BackendConfig = toml::from_str("[quiche]\nreceive_window = 4294967296")?;
		let parsed: BackendConfig = toml::from_str(&toml::to_string(&cfg)?)?;
		assert_eq!(parsed.quiche.receive_window, 1 << 32);
		assert_eq!(parsed.quinn.receive_window, DEFAULT_RECEIVE_WINDOW);
		for invalid in [
			"receive_window = 4294967296",
			"send_window = -1",
			"send_window = 4096\n[quiche]\nsend_window = 'wrong'",
			"send_window = 4096\n[quinn]\nsend_windw = 1024",
		] {
			assert!(toml::from_str::<BackendConfig>(invalid).is_err(), "{invalid}");
		}
		Ok(())
	}
}
