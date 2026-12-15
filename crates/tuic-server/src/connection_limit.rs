//! Per-user connection admission, independent of the RESTful API listener.

use std::{
	collections::HashMap,
	sync::{Arc, Mutex},
};

use async_trait::async_trait;
use wind_core::{ConnInfo, ConnectionHooks, ConnectionPermit, UserId};

enum Reservation {
	Pending,
	Reserved(UserId),
}

#[derive(Default)]
struct Reservations {
	connections: HashMap<u64, Reservation>,
	counts: HashMap<UserId, usize>,
}

pub(crate) struct PerUserConnectionLimit {
	maximum: usize,
	reservations: Arc<Mutex<Reservations>>,
}

impl PerUserConnectionLimit {
	pub(crate) fn new(maximum: usize) -> Self {
		Self {
			maximum,
			reservations: Arc::default(),
		}
	}
}

impl Reservations {
	fn release(&mut self, conn_id: u64) {
		if let Some(Reservation::Reserved(user)) = self.connections.remove(&conn_id)
			&& let Some(count) = self.counts.get_mut(&user)
		{
			*count -= 1;
			if *count == 0 {
				self.counts.remove(&user);
			}
		}
	}
}

#[async_trait]
impl ConnectionHooks for PerUserConnectionLimit {
	async fn on_connect(&self, info: &ConnInfo) -> Result<ConnectionPermit, String> {
		if self.maximum == 0 {
			return Ok(ConnectionPermit::default());
		}
		let id = info.conn_id;
		let reservations = self.reservations.clone();
		let mut state = reservations.lock().unwrap_or_else(|e| e.into_inner());
		if state.connections.contains_key(&id) {
			return Ok(ConnectionPermit::default());
		}
		state.connections.insert(id, Reservation::Pending);
		drop(state);
		Ok(ConnectionPermit::new(move || {
			reservations.lock().unwrap_or_else(|e| e.into_inner()).release(id);
		}))
	}

	async fn on_authenticated(&self, info: &ConnInfo, user: &UserId) -> Result<ConnectionPermit, String> {
		if self.maximum == 0 {
			return Ok(ConnectionPermit::default());
		}
		let id = info.conn_id;
		let reservations = self.reservations.clone();
		let mut state = reservations.lock().unwrap_or_else(|e| e.into_inner());
		let Reservations { connections, counts } = &mut *state;
		match connections.get(&id) {
			None => return Err("connection closed before authentication".into()),
			Some(Reservation::Reserved(existing)) if existing == user => return Ok(ConnectionPermit::default()),
			Some(Reservation::Reserved(_)) => return Err("connection already reserved for another user".into()),
			Some(Reservation::Pending) => {}
		}
		let count = counts.entry(user.clone()).or_default();
		if *count >= self.maximum {
			return Err("maximum clients per user reached".into());
		}
		*count += 1;
		connections.insert(id, Reservation::Reserved(user.clone()));
		drop(state);
		// A later hook may reject this identity before disconnect is reported.
		Ok(ConnectionPermit::new(move || {
			reservations.lock().unwrap_or_else(|e| e.into_inner()).release(id);
		}))
	}
}

#[cfg(test)]
mod tests {
	use std::{net::SocketAddr, sync::Arc, time::Duration};

	use tokio::{sync::Barrier, task::JoinSet, time::timeout};
	use wind_core::{Protocol, hooks::FanOutConnectionHooks};

	use super::*;

	fn info(conn_id: u64) -> ConnInfo {
		ConnInfo {
			remote_addr: SocketAddr::from(([127, 0, 0, 1], 1000)),
			protocol: Protocol::Tuic,
			conn_id,
		}
	}

	async fn admit(
		limit: &PerUserConnectionLimit,
		conn_id: u64,
		user: &UserId,
	) -> Result<(ConnectionPermit, ConnectionPermit), String> {
		let connection = limit.on_connect(&info(conn_id)).await?;
		let auth = limit.on_authenticated(&info(conn_id), user).await?;
		Ok((connection, auth))
	}

	#[tokio::test]
	async fn per_user_connection_limit_releases_only_reserved_connections() {
		let limit = PerUserConnectionLimit::new(1);
		let alice = UserId::from("alice");
		let bob = UserId::from("bob");
		let permit1 = admit(&limit, 1, &alice).await;
		assert!(permit1.is_ok());
		let permit2 = admit(&limit, 2, &bob).await;
		assert!(permit2.is_ok());
		assert!(admit(&limit, 3, &alice).await.is_err());
		assert!(admit(&limit, 5, &alice).await.is_err());
		drop(permit1);
		let permit6 = admit(&limit, 6, &alice).await;
		assert!(permit6.is_ok());
		assert!(admit(&limit, 7, &bob).await.is_err());
		drop(permit6);
		drop(permit2);
		let reservations = limit.reservations.lock().unwrap_or_else(|e| e.into_inner());
		assert!(reservations.connections.is_empty());
		assert!(reservations.counts.is_empty());
	}

	#[tokio::test]
	async fn zero_per_user_connection_limit_is_unlimited() {
		let limit = PerUserConnectionLimit::new(0);
		let user = UserId::from("alice");
		for conn_id in 1..=16 {
			assert!(admit(&limit, conn_id, &user).await.is_ok());
		}
		assert!(
			limit
				.reservations
				.lock()
				.unwrap_or_else(|e| e.into_inner())
				.connections
				.is_empty()
		);
	}

	#[tokio::test]
	async fn repeated_admission_does_not_reserve_twice() {
		let limit = PerUserConnectionLimit::new(2);
		let user = UserId::from("alice");
		let permit1 = admit(&limit, 1, &user).await;
		assert!(permit1.is_ok());
		assert!(limit.on_authenticated(&info(1), &user).await.is_ok());
		assert!(limit.on_authenticated(&info(1), &UserId::from("bob")).await.is_err());
		let permit2 = admit(&limit, 2, &user).await;
		assert!(permit2.is_ok());
		assert!(admit(&limit, 3, &user).await.is_err());
	}

	#[tokio::test]
	async fn pending_connection_can_retry_after_capacity_is_released() {
		let limit = PerUserConnectionLimit::new(1);
		let user = UserId::from("alice");
		let permit1 = admit(&limit, 1, &user).await;
		assert!(permit1.is_ok());
		let _connection = limit.on_connect(&info(2)).await;
		assert!(limit.on_authenticated(&info(2), &user).await.is_err());
		drop(permit1);
		let retry = limit.on_authenticated(&info(2), &user).await;
		assert!(retry.is_ok());
		assert!(admit(&limit, 3, &user).await.is_err());
	}

	struct RejectAuth;

	#[async_trait]
	impl ConnectionHooks for RejectAuth {
		async fn on_authenticated(&self, _info: &ConnInfo, _user: &UserId) -> Result<ConnectionPermit, String> {
			Err("test veto".into())
		}
	}

	#[tokio::test]
	async fn later_authentication_rejection_does_not_leak_reservation() {
		let limit = Arc::new(PerUserConnectionLimit::new(1));
		let hooks = FanOutConnectionHooks(vec![limit.clone(), Arc::new(RejectAuth)]);
		let user = UserId::from("alice");
		let _connection = hooks.on_connect(&info(1)).await;
		assert!(_connection.is_ok());
		assert!(hooks.on_authenticated(&info(1), &user).await.is_err());
		assert!(limit.reservations.lock().unwrap_or_else(|e| e.into_inner()).counts.is_empty());
		let permit2 = admit(&limit, 2, &user).await;
		assert!(permit2.is_ok());
	}

	#[tokio::test]
	async fn disconnect_before_authentication_cannot_leak_a_reservation() {
		let limit = PerUserConnectionLimit::new(1);
		let user = UserId::from("alice");
		let permit1 = limit.on_connect(&info(1)).await;
		assert!(permit1.is_ok());
		drop(permit1);
		assert!(limit.on_authenticated(&info(1), &user).await.is_err());
		let permit2 = admit(&limit, 2, &user).await;
		assert!(permit2.is_ok());
		drop(permit2);
		let reservations = limit.reservations.lock().unwrap_or_else(|e| e.into_inner());
		assert!(reservations.connections.is_empty());
		assert!(reservations.counts.is_empty());
	}

	#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
	async fn concurrent_per_user_connection_admission_cannot_exceed_limit() -> eyre::Result<()> {
		const MAXIMUM: usize = 3;
		const ATTEMPTS: usize = 32;
		let limit = Arc::new(PerUserConnectionLimit::new(MAXIMUM));
		let barrier = Arc::new(Barrier::new(ATTEMPTS));
		let user = UserId::from("alice");
		let mut tasks = JoinSet::new();
		for conn_id in 0..ATTEMPTS as u64 {
			let limit = limit.clone();
			let barrier = barrier.clone();
			let user = user.clone();
			tasks.spawn(async move {
				let connection = limit.on_connect(&info(conn_id)).await;
				assert!(connection.is_ok());
				barrier.wait().await;
				(connection, limit.on_authenticated(&info(conn_id), &user).await)
			});
		}
		let outcomes = timeout(Duration::from_secs(5), async {
			let mut outcomes = Vec::new();
			while let Some(outcome) = tasks.join_next().await {
				outcomes.push(outcome?);
			}
			Ok::<_, eyre::Report>(outcomes)
		})
		.await??;
		assert_eq!(outcomes.iter().filter(|(_, admitted)| admitted.is_ok()).count(), MAXIMUM);
		drop(outcomes);
		let reservations = limit.reservations.lock().unwrap_or_else(|e| e.into_inner());
		assert!(reservations.connections.is_empty());
		assert!(reservations.counts.is_empty());
		Ok(())
	}
}
