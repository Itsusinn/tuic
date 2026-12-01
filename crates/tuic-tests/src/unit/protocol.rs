//! Public TUIC command writers, UDP reassembly and backend configuration.

use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use uuid::Uuid;
use wind_core::types::TargetAddr;
use wind_quic::QuicSendStream as _;
use wind_tuic::proto::{ClientProtoExt as _, open_connect_stream};

use super::wire_capture::Capture;

#[tokio::test]
async fn connect_writes_tuic_v5_address_then_application_bytes() -> eyre::Result<()> {
	use tokio::io::AsyncWriteExt as _;

	let peer = Capture::new(1200);
	let mut v6_frame = vec![5, 1, 2];
	v6_frame.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
	v6_frame.extend_from_slice(&8443u16.to_be_bytes());
	for (target, mut frame) in [
		(TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 80), vec![5, 1, 1, 127, 0, 0, 1, 0, 80]),
		(TargetAddr::IPv6(Ipv6Addr::LOCALHOST, 8443), v6_frame),
		(
			TargetAddr::Domain("ab.cd".into(), 443),
			b"\x05\x01\x00\x05ab.cd\x01\xbb".to_vec(),
		),
	] {
		let (mut send, _recv) = open_connect_stream(&peer, &target).await?;
		send.write_all(b"data").await?;
		send.finish()?;
		frame.extend_from_slice(b"data");
		assert_eq!(peer.drain(), [Bytes::from(frame)]);
	}
	Ok(())
}

#[tokio::test]
async fn auth_dissociate_and_heartbeat_match_wire_format() -> eyre::Result<()> {
	let peer = Capture::new(1200);
	let uuid = Uuid::from_u128(123);
	peer.send_auth(&uuid, b"test secret").await?;
	peer.drop_udp(0x1234).await?;
	peer.send_heartbeat().await?;

	let mut auth = vec![5, 0];
	auth.extend_from_slice(uuid.as_bytes());
	auth.extend_from_slice(&[1; 32]); // The test transport's TLS exporter.
	assert_eq!(
		peer.drain(),
		[
			Bytes::from(auth),
			Bytes::from_static(&[5, 3, 0x12, 0x34]),
			Bytes::from_static(&[5, 4]),
		]
	);
	Ok(())
}

#[tokio::test]
async fn packet_on_stream_and_datagram_has_identical_wire_bytes() -> eyre::Result<()> {
	let peer = Capture::new(1200);
	let target = TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 9000);
	let expected = Bytes::from_static(b"\x05\x02\x00\x07\x00\x09\x01\x00\x00\x04\x01\x7f\x00\x00\x01\x23\x28data");
	for datagram in [true, false] {
		peer.send_udp(7, 9, &target, Bytes::from_static(b"data"), datagram).await?;
		assert_eq!(peer.drain(), std::slice::from_ref(&expected));
	}
	Ok(())
}


// UDP fragment reassembly state machine (shared via wind-tuic), driven from a
// consumer crate to check the reassembly state machine in isolation.
// ---------------------------------------------------------------------------

mod udp {
	use std::net::Ipv4Addr;

	use bytes::Bytes;
	use wind_core::types::TargetAddr;
	use wind_tuic::udp::{FragmentInfo, FragmentReassemblyBuffer};

	fn info(frag_total: u8, frag_id: u8, target: TargetAddr) -> FragmentInfo {
		FragmentInfo {
			assoc_id: 1,
			pkt_id: 7,
			frag_total,
			frag_id,
			source: None,
			target,
		}
	}

	/// A buffer with the default fragment lifetime; the reassembly scenarios
	/// below complete long before it elapses.
	fn buffer() -> FragmentReassemblyBuffer {
		FragmentReassemblyBuffer::default()
	}

	#[tokio::test]
	async fn single_fragment_completes_immediately() {
		let buf = buffer();
		let target = TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 9);
		let pkt = buf
			.add_fragment(info(1, 0, target.clone()), Bytes::from_static(b"hello"))
			.await
			.expect("single fragment completes");
		assert_eq!(&pkt.payload[..], b"hello");
		assert_eq!(pkt.target, target);
	}

	#[tokio::test]
	async fn out_of_order_fragments_reassemble() {
		let buf = buffer();
		let target = TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 9);
		assert!(
			buf.add_fragment(info(3, 2, target.clone()), Bytes::from_static(b"C"))
				.await
				.is_none()
		);
		assert!(
			buf.add_fragment(info(3, 0, target.clone()), Bytes::from_static(b"A"))
				.await
				.is_none()
		);
		let pkt = buf
			.add_fragment(info(3, 1, target.clone()), Bytes::from_static(b"B"))
			.await
			.expect("third fragment completes the packet");
		assert_eq!(&pkt.payload[..], b"ABC");
	}

	#[tokio::test]
	async fn forged_fragment_fields_are_rejected() {
		let buf = buffer();
		let target = TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 9);
		// frag_total == 0 is meaningless.
		assert!(
			buf.add_fragment(info(0, 0, target.clone()), Bytes::from_static(b"x"))
				.await
				.is_none()
		);
		// frag_id >= frag_total is out of range.
		assert!(
			buf.add_fragment(info(2, 5, target.clone()), Bytes::from_static(b"x"))
				.await
				.is_none()
		);
		// A legitimate packet still reassembles afterwards.
		assert!(
			buf.add_fragment(info(2, 0, target.clone()), Bytes::from_static(b"AA"))
				.await
				.is_none()
		);
		let pkt = buf
			.add_fragment(info(2, 1, target.clone()), Bytes::from_static(b"BB"))
			.await
			.expect("legitimate packet completes");
		assert_eq!(&pkt.payload[..], b"AABB");
	}
}

// ---------------------------------------------------------------------------
// `[backend]` configuration: mode selection + per-backend tuning subsections.
// ---------------------------------------------------------------------------

mod backend_config {
	use tuic_server::config::{BackendConfig, BackendMode};

	#[test]
	fn defaults_to_quinn() {
		let cfg = BackendConfig::default();
		assert_eq!(cfg.mode, BackendMode::Quinn);
		// Per-backend tuning falls back to sane defaults.
		assert_eq!(cfg.quinn.initial_mtu, 1200);
		assert_eq!(cfg.quiche.max_concurrent_bi_streams, 100);
	}

	#[test]
	fn deserializes_quiche_mode_with_subsections() {
		let cfg: BackendConfig = json5::from_str(
			r#"{
				mode: "quiche",
				quinn: { initial_mtu: 1400 },
				quiche: { max_concurrent_bi_streams: 50, zero_rtt: true }
			}"#,
		)
		.expect("backend config should deserialize");

		assert_eq!(cfg.mode, BackendMode::Quiche);
		assert_eq!(cfg.quinn.initial_mtu, 1400);
		assert_eq!(cfg.quiche.max_concurrent_bi_streams, 50);
		assert!(cfg.quiche.zero_rtt);
		// Unspecified quiche fields keep their defaults.
		assert_eq!(cfg.quiche.max_concurrent_uni_streams, 100);
	}

	#[test]
	fn mode_is_case_insensitive_lowercase_only() {
		// serde rename_all = "lowercase": only the lowercase spelling is valid.
		assert_eq!(json5::from_str::<BackendMode>(r#""quiche""#).unwrap(), BackendMode::Quiche);
		assert!(json5::from_str::<BackendMode>(r#""Quiche""#).is_err());
	}
}
