// Copyright 2025 Chainflip Labs GmbH
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//! QUIC transport implementation for P2P networking.
//!
//! This module provides an alternative to the ZMQ transport using QUIC with
//! TLS 1.3 and Ed25519 certificates for peer authentication.

mod auth;
mod cert;
mod connection;
#[cfg(test)]
mod tests;

use std::{cell::Cell, sync::Arc};

use anyhow::Context;
use cf_utilities::{make_periodic_tick, Port};
use connection::{
	configure_client, configure_server, connect_to_peer, create_endpoint, receive_message,
	ActiveConnectionWrapper, ConnectionLost, ConnectionState, ConnectionStateInfo, PeerConnection,
	ReconnectContext, MAX_INACTIVITY_THRESHOLD, MAX_PENDING_MESSAGES,
};
use quinn::{Connection, Endpoint};
use tokio::sync::{
	mpsc::{error::TrySendError, UnboundedReceiver, UnboundedSender},
	oneshot,
};
use tracing::{debug, info, info_span, trace, warn, Instrument};

pub use auth::AllowlistVerifier;
pub use cert::CertificateIdentity;

use crate::{
	message::{AccountId, OutgoingMessage},
	P2PKey,
};

/// How often to check for stale connections
const ACTIVITY_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

// Peer-identity types are shared across transports.
pub use crate::peer::{PeerInfo, PeerUpdate};

/// QUIC transport context holding all state.
struct QuicContext {
	endpoint: Endpoint,
	allowlist: Arc<AllowlistVerifier>,
	active_connections: ActiveConnectionWrapper,
	reconnect_context: ReconnectContext,
	our_account_id: AccountId,
	connect_result_sender: UnboundedSender<ConnectResult>,
	connection_lost_sender: UnboundedSender<ConnectionLost>,
}

/// The outcome of a handshake that was run off the control loop.
struct ConnectResult {
	peer_info: PeerInfo,
	connection: anyhow::Result<Connection>,
}

/// A connection a peer opened to us, handed to the control loop once its identity is known.
struct IncomingConnection {
	account_id: AccountId,
	ed_pubkey: [u8; 32],
	connection: Connection,
}

impl QuicContext {
	fn send_messages(&mut self, messages: OutgoingMessage) {
		match messages {
			OutgoingMessage::Broadcast { recipients, payload } => {
				trace!("Broadcasting a message to {} peers", recipients.len());
				for acc_id in recipients {
					self.send_message_to(acc_id, payload.clone());
				}
			},
			OutgoingMessage::Private { messages } => {
				trace!("Sending private messages to {} peers", messages.len());
				for (acc_id, payload) in messages {
					self.send_message_to(acc_id, payload);
				}
			},
		}
	}

	fn send_message_to(&mut self, account_id: AccountId, payload: Vec<u8>) {
		let Some(peer) = self.active_connections.get_mut(&account_id) else {
			warn!("Cannot send to {}: peer not registered", account_id);
			return;
		};
		peer.last_activity.set(tokio::time::Instant::now());

		match &mut peer.state {
			ConnectionState::Connected(conn) => match conn.try_send(payload) {
				Ok(()) => {},
				Err(TrySendError::Full(_)) => {
					warn!("Dropping message to {}: peer is not keeping up", account_id);
				},
				// The connection died and its loss hasn't been processed yet: dial again with
				// this message held for the new connection rather than dropping it.
				Err(TrySendError::Closed(payload)) => {
					debug!("Connection to {} failed, reconnecting", account_id);
					if let ConnectionState::Connected(conn) =
						std::mem::replace(&mut peer.state, ConnectionState::Stale)
					{
						conn.connection.close(0u32.into(), b"connection failed");
					}
					self.start_connecting(&account_id, vec![payload]);
				},
			},
			ConnectionState::Connecting { pending } =>
				if pending.len() < MAX_PENDING_MESSAGES {
					pending.push(payload);
				} else {
					warn!("Dropping message to {}: connection still pending", account_id);
				},
			ConnectionState::ReconnectionScheduled => {
				warn!("Cannot send to {}: reconnection scheduled", account_id);
			},
			ConnectionState::Stale => {
				// Connect lazily, holding on to this message until the handshake completes.
				self.start_connecting(&account_id, vec![payload]);
			},
		}
	}

	fn on_peer_update(&mut self, update: PeerUpdate) {
		match update {
			PeerUpdate::Registered(peer_info) => {
				let account_id = peer_info.account_id.clone();
				if account_id == self.our_account_id {
					return;
				}

				// Add to allowlist (this also revokes any previously-registered key for
				// this account, e.g. after a node-key rotation).
				self.allowlist.add_peer(peer_info.ed_pubkey, account_id.clone());

				let mut incoming = None;
				if let Some(existing) = self.active_connections.remove(&account_id) {
					match existing.state {
						ConnectionState::Connected(conn) => {
							conn.connection.close(0u32.into(), b"peer info updated");
						},
						ConnectionState::ReconnectionScheduled => {
							self.reconnect_context.reset(&account_id);
						},
						// An in-flight handshake is discarded when it reports back, since it
						// no longer matches this peer's registered info.
						ConnectionState::Connecting { .. } | ConnectionState::Stale => {},
					}
					// The peer's connection to us stays valid across an address change, but not
					// across a key change: it authenticated with a key that has just been revoked.
					if existing.info.ed_pubkey == peer_info.ed_pubkey {
						incoming = existing.incoming;
					} else if let Some(conn) = existing.incoming {
						conn.close(0u32.into(), b"peer key changed");
					}
				}

				// Add as stale - will connect on first message send
				self.active_connections.insert(
					account_id,
					ConnectionStateInfo {
						state: ConnectionState::Stale,
						incoming,
						last_activity: Cell::new(tokio::time::Instant::now()),
						info: peer_info,
					},
				);
			},
			PeerUpdate::Deregistered(account_id, ed_pubkey) => {
				if account_id == self.our_account_id {
					return;
				}

				self.allowlist.remove_peer(&ed_pubkey.0);
				self.reconnect_context.reset(&account_id);

				if let Some(peer) = self.active_connections.remove(&account_id) {
					if let ConnectionState::Connected(conn) = peer.state {
						conn.connection.close(0u32.into(), b"peer deregistered");
					}
					if let Some(conn) = peer.incoming {
						conn.close(0u32.into(), b"peer deregistered");
					}
				}
			},
		}
	}

	fn on_incoming_connection(&mut self, incoming: IncomingConnection) {
		let IncomingConnection { account_id, ed_pubkey, connection } = incoming;

		// The peer may have been deregistered, or re-registered under a different key, while
		// this was queued.
		match self.active_connections.get_mut(&account_id) {
			Some(peer) if peer.info.ed_pubkey == ed_pubkey => {
				// A peer only sends on its newest connection, so an older one is already dead
				// from its side.
				if let Some(previous) = peer.incoming.replace(connection) {
					previous.close(0u32.into(), b"connection superseded");
				}
			},
			_ => {
				debug!("Closing incoming connection from peer that is no longer registered: {account_id}");
				connection.close(0u32.into(), b"peer no longer registered");
			},
		}
	}

	/// Start a handshake in the background, holding `pending` until it completes.
	///
	/// The handshake is not awaited here: it can take seconds against an unreachable peer, and
	/// the control loop must stay free to route messages to everyone else in the meantime.
	fn start_connecting(&mut self, account_id: &AccountId, pending: Vec<Vec<u8>>) {
		let Some(peer) = self.active_connections.get_mut(account_id) else {
			return;
		};
		peer.state = ConnectionState::Connecting { pending };

		let peer_info = peer.info.clone();
		let endpoint = self.endpoint.clone();
		let result_sender = self.connect_result_sender.clone();

		tokio::spawn(async move {
			let connection = connect_to_peer(&endpoint, &peer_info).await;
			let _ = result_sender.send(ConnectResult { peer_info, connection });
		});
	}

	fn on_connect_result(&mut self, result: ConnectResult) {
		let ConnectResult { peer_info, connection } = result;
		let account_id = peer_info.account_id.clone();

		// The peer may have been deregistered, or re-registered at a different address or key,
		// while the handshake was in flight; that connection is no longer the one we want.
		let peer = match self.active_connections.get_mut(&account_id) {
			Some(peer) if peer.info == peer_info => peer,
			_ => {
				debug!("Discarding connection to peer that is no longer registered: {account_id}");
				if let Ok(connection) = connection {
					connection.close(0u32.into(), b"peer no longer registered");
				}
				return;
			},
		};
		let pending = match std::mem::replace(&mut peer.state, ConnectionState::Stale) {
			ConnectionState::Connecting { pending } => pending,
			superseded => {
				peer.state = superseded;
				debug!("Discarding superseded connection to {account_id}");
				if let Ok(connection) = connection {
					connection.close(0u32.into(), b"connection superseded");
				}
				return;
			},
		};

		peer.state = match connection {
			Ok(connection) => {
				info!("Connected to peer {}", account_id);
				self.reconnect_context.reset(&account_id);

				let peer_conn = PeerConnection::new(
					connection,
					account_id.clone(),
					self.connection_lost_sender.clone(),
				);
				for payload in pending {
					// The queue has room for everything `pending` can hold, so this only fails if
					// the connection has already died.
					if peer_conn.try_send(payload).is_err() {
						warn!("Dropping queued message to {}: connection failed", account_id);
					}
				}
				ConnectionState::Connected(peer_conn)
			},
			Err(e) => {
				warn!("Failed to connect to {}: {e}", account_id);
				if !pending.is_empty() {
					warn!("Dropping {} queued message(s) to {}", pending.len(), account_id);
				}
				self.reconnect_context.schedule_reconnect(account_id.clone());

				ConnectionState::ReconnectionScheduled
			},
		};
	}

	fn on_connection_lost(&mut self, lost: ConnectionLost) {
		let Some(peer) = self.active_connections.get_mut(&lost.account_id) else {
			return;
		};
		// Reports about connections that have since been replaced or retired are stale.
		if matches!(&peer.state, ConnectionState::Connected(conn)
			if conn.connection.stable_id() == lost.connection_id)
		{
			debug!("Lost connection to {}, will reconnect on demand", lost.account_id);
			peer.state = ConnectionState::Stale;
		}
	}

	fn reconnect_to_peer(&mut self, account_id: &AccountId) {
		match self.active_connections.get(account_id).map(|peer| &peer.state) {
			Some(ConnectionState::ReconnectionScheduled) => {
				info!("Reconnecting to peer: {account_id}");
				self.start_connecting(account_id, Vec::new());
			},
			Some(ConnectionState::Connected(_)) => {
				debug!("Reconnection cancelled for {}: already connected", account_id);
			},
			Some(ConnectionState::Connecting { .. }) => {
				debug!("Reconnection cancelled for {}: already connecting", account_id);
			},
			Some(ConnectionState::Stale) => {
				debug!("Reconnection cancelled for {}: connection is stale", account_id);
			},
			None => {
				debug!("Will not reconnect to deregistered peer: {}", account_id);
			},
		}
	}

	fn check_activity(&mut self) {
		for (account_id, state) in &mut self.active_connections.map {
			if !matches!(state.state, ConnectionState::Stale | ConnectionState::Connecting { .. }) &&
				state.last_activity.get().elapsed() > MAX_INACTIVITY_THRESHOLD
			{
				debug!("Peer connection is deemed stale due to inactivity: {}", account_id);
				self.reconnect_context.reset(account_id);

				// Close the connection if active
				if let ConnectionState::Connected(conn) =
					std::mem::replace(&mut state.state, ConnectionState::Stale)
				{
					conn.connection.close(0u32.into(), b"stale connection");
				}
			}
		}
	}
}

/// Start the QUIC P2P transport.
///
/// This function has the same interface as `core::start` for ZMQ transport. It runs until
/// `shutdown` fires, then closes the endpoint and returns, releasing the UDP socket so a
/// replacement transport can take over.
pub async fn start(
	p2p_key: P2PKey,
	port: Port,
	current_peers: Vec<PeerInfo>,
	our_account_id: AccountId,
	incoming_message_sender: UnboundedSender<(AccountId, Vec<u8>)>,
	outgoing_message_receiver: UnboundedReceiver<OutgoingMessage>,
	peer_update_receiver: UnboundedReceiver<PeerUpdate>,
	shutdown: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
	// Generate TLS certificate from Ed25519 signing key
	let identity = CertificateIdentity::from_ed25519(&p2p_key.signing_key)
		.context("Failed to generate TLS certificate")?;

	debug!("Our Ed25519 pubkey: {}", hex::encode(identity.ed25519_pubkey));

	// Create allowlist verifier
	let allowlist = Arc::new(AllowlistVerifier::new());

	// Configure QUIC endpoint
	let server_config = configure_server(&identity, allowlist.clone())?;
	let client_config = configure_client(&identity, allowlist.clone())?;
	let endpoint = create_endpoint(port, server_config, client_config)?;

	let (reconnect_sender, reconnect_receiver) = tokio::sync::mpsc::unbounded_channel();
	let (connect_result_sender, connect_result_receiver) = tokio::sync::mpsc::unbounded_channel();
	let (incoming_connection_sender, incoming_connection_receiver) =
		tokio::sync::mpsc::unbounded_channel();
	let (connection_lost_sender, connection_lost_receiver) = tokio::sync::mpsc::unbounded_channel();

	let mut context = QuicContext {
		endpoint: endpoint.clone(),
		allowlist: allowlist.clone(),
		active_connections: ActiveConnectionWrapper::new(),
		reconnect_context: ReconnectContext::new(reconnect_sender),
		our_account_id: our_account_id.clone(),
		connect_result_sender,
		connection_lost_sender,
	};

	// Register initial peers
	debug!("Registering peer info for {} peers", current_peers.len());
	for peer_info in current_peers {
		context.on_peer_update(PeerUpdate::Registered(peer_info));
	}

	// Run the listener and control loop concurrently until we are asked to shut down. The
	// listener is kept inside this future (rather than a detached `tokio::spawn`) so that
	// dropping it on shutdown releases its `Endpoint` clone — otherwise the UDP socket would
	// stay bound after the transport stops.
	tokio::select! {
		biased;
		_ = shutdown => {
			info!("Shutting down QUIC transport");
		},
		_ = run_listener(endpoint.clone(), incoming_message_sender, incoming_connection_sender, allowlist)
			.instrument(info_span!("quic_listener")) => {},
		_ = control_loop(
			context,
			outgoing_message_receiver,
			peer_update_receiver,
			reconnect_receiver,
			connect_result_receiver,
			incoming_connection_receiver,
			connection_lost_receiver,
		)
			.instrument(info_span!("quic")) => {},
	}

	// Close the endpoint so peers see the connection go away promptly and the UDP socket is
	// released once the (now-dropped) connection tasks finish.
	endpoint.close(0u32.into(), b"transport shutdown");

	Ok(())
}

/// Main control loop for the QUIC transport.
async fn control_loop(
	mut context: QuicContext,
	mut outgoing_message_receiver: UnboundedReceiver<OutgoingMessage>,
	mut peer_update_receiver: UnboundedReceiver<PeerUpdate>,
	mut reconnect_receiver: UnboundedReceiver<AccountId>,
	mut connect_result_receiver: UnboundedReceiver<ConnectResult>,
	mut incoming_connection_receiver: UnboundedReceiver<IncomingConnection>,
	mut connection_lost_receiver: UnboundedReceiver<ConnectionLost>,
) {
	let mut check_activity_interval = make_periodic_tick(ACTIVITY_CHECK_INTERVAL, false);

	loop {
		tokio::select! {
			Some(messages) = outgoing_message_receiver.recv() => {
				context.send_messages(messages);
			}
			Some(peer_update) = peer_update_receiver.recv() => {
				context.on_peer_update(peer_update);
			}
			Some(account_id) = reconnect_receiver.recv() => {
				context.reconnect_to_peer(&account_id);
			}
			Some(result) = connect_result_receiver.recv() => {
				context.on_connect_result(result);
			}
			Some(incoming) = incoming_connection_receiver.recv() => {
				context.on_incoming_connection(incoming);
			}
			Some(lost) = connection_lost_receiver.recv() => {
				context.on_connection_lost(lost);
			}
			_ = check_activity_interval.tick() => {
				context.check_activity();
			}
		}
	}
}

/// Listen for incoming QUIC connections and forward messages.
async fn run_listener(
	endpoint: Endpoint,
	incoming_sender: UnboundedSender<(AccountId, Vec<u8>)>,
	incoming_connection_sender: UnboundedSender<IncomingConnection>,
	allowlist: Arc<AllowlistVerifier>,
) {
	info!("QUIC listener started");

	while let Some(incoming) = endpoint.accept().await {
		let sender = incoming_sender.clone();
		let connection_sender = incoming_connection_sender.clone();
		let allowlist = allowlist.clone();

		tokio::spawn(async move {
			match incoming.await {
				Ok(connection) => {
					// Extract peer's Ed25519 pubkey from their certificate
					// We need to extract before any await to avoid Send issues
					let (account_id, ed_pubkey) = {
						let peer_certs = connection.peer_identity();
						match extract_peer_identity(&peer_certs, &allowlist) {
							Ok(identity) => identity,
							Err(e) => {
								warn!("Failed to verify peer identity: {e}");
								return;
							},
						}
					};

					debug!("Accepted connection from {}", account_id);

					let _ = connection_sender.send(IncomingConnection {
						account_id: account_id.clone(),
						ed_pubkey,
						connection: connection.clone(),
					});

					// Handle incoming streams from this connection
					handle_incoming_connection(connection, account_id, sender).await;
				},
				Err(e) => {
					warn!("Incoming connection failed: {e}");
				},
			}
		});
	}
}

/// Extract and verify peer identity from TLS certificates, returning the peer's account and key.
fn extract_peer_identity(
	peer_identity: &Option<Box<dyn std::any::Any>>,
	allowlist: &AllowlistVerifier,
) -> anyhow::Result<(AccountId, [u8; 32])> {
	let certs = peer_identity
		.as_ref()
		.and_then(|id| id.downcast_ref::<Vec<rustls_pki_types::CertificateDer<'static>>>())
		.ok_or_else(|| anyhow::anyhow!("No peer certificates"))?;

	let cert = certs.first().ok_or_else(|| anyhow::anyhow!("Empty certificate chain"))?;

	let pubkey = CertificateIdentity::extract_pubkey_from_cert(cert)?;

	let account_id = allowlist
		.get_account_id(&pubkey)
		.ok_or_else(|| anyhow::anyhow!("Peer not on allowlist"))?;

	Ok((account_id, pubkey))
}

/// Handle incoming streams from a connected peer.
async fn handle_incoming_connection(
	connection: quinn::Connection,
	account_id: AccountId,
	incoming_sender: UnboundedSender<(AccountId, Vec<u8>)>,
) {
	loop {
		match connection.accept_uni().await {
			Ok(mut recv_stream) => {
				if incoming_sender.is_closed() {
					debug!("Incoming message channel closed");
					return;
				}

				// Read each stream in its own task: one message per stream is only free of
				// head-of-line blocking if a peer stalling part-way through one message can't
				// hold up the messages queued behind it.
				let incoming_sender = incoming_sender.clone();
				let account_id = account_id.clone();
				tokio::spawn(async move {
					match receive_message(&mut recv_stream).await {
						Ok(payload) => {
							let _ = incoming_sender.send((account_id, payload));
						},
						Err(e) => {
							trace!("Error receiving message from {account_id}: {e}");
						},
					}
				});
			},
			Err(
				e @ (quinn::ConnectionError::ApplicationClosed(_) |
				quinn::ConnectionError::LocallyClosed),
			) => {
				debug!("Connection from {account_id} closed: {e}");
				return;
			},
			Err(e) => {
				warn!("Error accepting stream from {}: {e}", account_id);
				return;
			},
		}
	}
}
