//! Boundary cases at the public TUIC packet and stream writers.
use bytes::Bytes;
use wind_core::{types::TargetAddr, udp::UdpPacket};
use wind_quic::QuicSendStream as _;
use wind_tuic::proto::{ClientProtoExt as _, UdpStream, open_connect_stream};

use super::wire_capture::Capture;

#[tokio::test]
async fn native_fragments_carry_the_address_only_on_the_first_datagram() -> eyre::Result<()> {
	let peer = Capture::new(64);
	let (tx, _rx) = tokio::sync::mpsc::channel(1);
	let association = UdpStream::new(peer.clone(), u16::MAX, tx);
	let target = TargetAddr::IPv4([127, 0, 0, 1].into(), 5353);
	// First fragment has a 17-byte prefix, subsequent ones have 11 bytes.
	for (count, size) in [(3, 120), (255, 47 + 254 * 53)] {
		let payload = Bytes::from((0..size).map(|i| i as u8).collect::<Vec<_>>());
		association
			.send_packet(UdpPacket {
				source: None,
				target: target.clone(),
				payload: payload.clone(),
			})
			.await?;
		let frames = peer.drain();
		assert_eq!(frames.len(), count);
		let mut received = Vec::new();
		for (id, frame) in frames.iter().enumerate() {
			assert!(frame.len() <= 64);
			assert_eq!(&frame[..4], &[5, 2, 0xff, 0xff]);
			assert_eq!(&frame[4..6], &frames[0][4..6]); // A single packet ID across all fragments.
			assert_eq!(usize::from(frame[6]), count);
			assert_eq!(usize::from(frame[7]), id);
			let address: &[u8] = if id == 0 { &[1, 127, 0, 0, 1, 0x14, 0xe9] } else { &[0xff] };
			assert_eq!(&frame[10..10 + address.len()], address);
			let chunk = &frame[10 + address.len()..];
			assert_eq!(usize::from(u16::from_be_bytes([frame[8], frame[9]])), chunk.len());
			received.extend_from_slice(chunk);
		}
		assert_eq!(received, payload);
	}
	Ok(())
}

#[tokio::test]
async fn packet_identifiers_and_length_cover_the_u16_boundaries() -> eyre::Result<()> {
	let peer = Capture::new(1200);
	let target = TargetAddr::IPv4([127, 0, 0, 1].into(), 1);
	for (assoc, packet, size) in [(0, 0, 0), (32768, 16384, 8192), (u16::MAX, u16::MAX, u16::MAX)] {
		let payload = Bytes::from(vec![0x42; usize::from(size)]);
		peer.send_udp(assoc, packet, &target, payload.clone(), false).await?;
		let frames = peer.drain();
		assert_eq!(frames.len(), 1);
		let frame = &frames[0];
		assert_eq!(&frame[2..4], &assoc.to_be_bytes());
		assert_eq!(&frame[4..6], &packet.to_be_bytes());
		assert_eq!(&frame[6..8], &[1, 0]);
		assert_eq!(&frame[8..10], &size.to_be_bytes());
		assert_eq!(&frame[17..], &payload[..]);
	}
	assert!(peer.send_udp(0, 0, &target, vec![0; 65536].into(), false).await.is_err());
	assert!(peer.drain().is_empty());
	Ok(())
}

#[tokio::test]
async fn domain_names_use_their_utf8_byte_length() -> eyre::Result<()> {
	let peer = Capture::new(1200);
	let max_name = format!("{}x", "é".repeat(127));
	for domain in [
		"a.b",
		"example.com",
		"subdomain.example.com",
		"very.long.subdomain.example.com",
		"localhost",
		"192-168-1-1.example.com",
		&"a".repeat(63),
		&max_name,
	] {
		let (mut stream, _) = open_connect_stream(&peer, &TargetAddr::Domain(domain.into(), 443)).await?;
		stream.finish()?;
		let frames = peer.drain();
		assert_eq!(frames.len(), 1);
		let frame = &frames[0];
		assert_eq!(&frame[..4], &[5, 1, 0, u8::try_from(domain.len())?]);
		assert_eq!(&frame[4..frame.len() - 2], domain.as_bytes());
		assert_eq!(&frame[frame.len() - 2..], &443u16.to_be_bytes());
	}
	assert!(
		open_connect_stream(&peer, &TargetAddr::Domain("é".repeat(128), 443))
			.await
			.is_err()
	);
	assert!(peer.drain().is_empty());
	Ok(())
}
