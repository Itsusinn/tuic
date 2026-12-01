//! In-memory QUIC peer for inspecting commands emitted by the public TUIC send API.
use std::{
	io,
	net::SocketAddr,
	pin::Pin,
	sync::{Arc, Mutex},
	task::{Context, Poll},
};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use wind_quic::{QuicConnection, QuicError, QuicRecvStream, QuicSendStream};

#[derive(Clone)]
pub struct Capture {
	mtu: usize,
	frames: Arc<Mutex<Vec<Bytes>>>,
}

impl Capture {
	pub fn new(mtu: usize) -> Self {
		Self {
			mtu,
			frames: Arc::default(),
		}
	}

	pub fn drain(&self) -> Vec<Bytes> {
		std::mem::take(&mut *self.frames.lock().unwrap())
	}
}

pub struct CaptureSend {
	peer: Capture,
	bytes: Vec<u8>,
}

impl AsyncWrite for CaptureSend {
	fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
		self.bytes.extend_from_slice(bytes);
		Poll::Ready(Ok(bytes.len()))
	}

	fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
		Poll::Ready(Ok(()))
	}

	fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
		Poll::Ready(self.finish().map_err(io::Error::other))
	}
}

impl QuicSendStream for CaptureSend {
	fn finish(&mut self) -> Result<(), QuicError> {
		if !self.bytes.is_empty() {
			self.peer.frames.lock().unwrap().push(std::mem::take(&mut self.bytes).into());
		}
		Ok(())
	}

	fn reset(&mut self, _: u64) {
		self.bytes.clear();
	}

	fn id(&self) -> u64 {
		0
	}
}

pub struct EmptyRecv;

impl AsyncRead for EmptyRecv {
	fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		Poll::Ready(Ok(()))
	}
}

impl QuicRecvStream for EmptyRecv {
	fn stop(&mut self, _: u64) {}

	fn id(&self) -> u64 {
		0
	}
}

impl QuicConnection for Capture {
	type RecvStream = EmptyRecv;
	type SendStream = CaptureSend;

	async fn open_uni(&self) -> Result<CaptureSend, QuicError> {
		Ok(CaptureSend {
			peer: self.clone(),
			bytes: Vec::new(),
		})
	}

	async fn open_bi(&self) -> Result<(CaptureSend, EmptyRecv), QuicError> {
		Ok((self.open_uni().await?, EmptyRecv))
	}

	async fn accept_bi(&self) -> Result<(CaptureSend, EmptyRecv), QuicError> {
		Err(QuicError::LocallyClosed)
	}

	async fn accept_uni(&self) -> Result<EmptyRecv, QuicError> {
		Err(QuicError::LocallyClosed)
	}

	fn send_datagram(&self, data: Bytes) -> Result<(), QuicError> {
		if data.len() > self.mtu {
			return Err(QuicError::Datagram("datagram exceeds peer limit".into()));
		}
		self.frames.lock().unwrap().push(data);
		Ok(())
	}

	async fn read_datagram(&self) -> Result<Bytes, QuicError> {
		Err(QuicError::LocallyClosed)
	}

	fn max_datagram_size(&self) -> Option<usize> {
		Some(self.mtu)
	}

	async fn export_keying_material(&self, out: &mut [u8], _: &[u8], _: &[u8]) -> Result<(), QuicError> {
		out.fill(1);
		Ok(())
	}

	fn close(&self, _: u32, _: &[u8]) {}

	async fn closed(&self) {
		std::future::pending().await
	}

	fn peer_addr(&self) -> Option<SocketAddr> {
		None
	}
}
