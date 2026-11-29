//! Networking for the `iroh-gossip` protocol

use std::{
    collections::{hash_map::Entry, BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    net::SocketAddr,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_concurrency::stream::{stream_group, StreamGroup};
use iroh::{
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
    Endpoint, EndpointAddr, EndpointId, PublicKey, RelayUrl, Watcher,
};
use irpc::WithChannels;
use n0_error::{e, stack_error};
use n0_future::{
    task::{self, AbortOnDropHandle, JoinSet},
    time::Instant,
    FutureExt as _, FuturesUnordered, Stream, StreamExt as _,
};
use rand::{rngs::StdRng, SeedableRng};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, error_span, trace, warn, Instrument};

use self::{
    address_lookup::GossipAddressLookup,
    util::{RecvLoop, SendLoop, Timers},
};
use crate::{
    api::{self, Command, Event, GossipApi, Neighbor, RpcMessage},
    metrics::Metrics,
    proto::{self, state::MessageKind, HyparviewConfig, PeerData, PlumtreeConfig, Scope, TopicId},
};

mod address_lookup;
mod admission;
mod shutdown;

use admission::{Admission, AuthenticatedConnection, ConnectionRegistry};
use shutdown::GossipShutdown;
mod util;

/// ALPN protocol name
pub const GOSSIP_ALPN: &[u8] = b"/iroh-gossip/1";

/// Channel capacity for the send queue (one per connection)
///
/// The actor never waits for room. Allow a burst from one protocol step, such as
/// the disconnect messages of many topics quitting at once (upstream d450a8f).
const SEND_QUEUE_CAP: usize = 1024;
/// Channel capacity for the ToActor message queue (single)
const TO_ACTOR_CAP: usize = 64;
/// Channel capacity for the InEvent message queue (single)
const IN_EVENT_CAP: usize = 1024;
/// Channel capacity for broadcast subscriber event queue (one per topic)
const TOPIC_EVENT_CAP: usize = 256;

/// Events emitted from the gossip protocol
pub type ProtoEvent = proto::Event<PublicKey>;
/// Commands for the gossip protocol
pub type ProtoCommand = proto::Command<PublicKey>;

type InEvent = proto::InEvent<PublicKey>;
type OutEvent = proto::OutEvent<PublicKey>;
type Timer = proto::Timer<PublicKey>;
type ProtoMessage = proto::Message<PublicKey>;

#[derive(Debug)]
pub(crate) struct ConnectionMessage {
    peer_id: EndpointId,
    conn_id: ConnId,
    message: ProtoMessage,
}

/// Application authentication runs before a connection enters gossip membership.
pub trait ConnectionAuthenticator: std::fmt::Debug + Send + Sync + 'static {
    /// Authenticate this TLS connection and return the application principal's
    /// public key. Dropping this future cancels its exchange.
    fn authenticate<'a>(
        &'a self,
        connection: &'a Connection,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<PublicKey, AcceptError>> + Send + 'a>>;
}

/// Publish and subscribe on gossiping topics.
///
/// Each topic is a separate broadcast tree with separate memberships.
///
/// A topic has to be joined before you can publish or subscribe on the topic.
/// To join the swarm for a topic, you have to know the [`PublicKey`] of at least one peer that also joined the topic.
///
/// Messages published on the swarm will be delivered to all peers that joined the swarm for that
/// topic. You will also be relaying (gossiping) messages published by other peers.
///
/// With the default settings, the protocol will maintain up to 5 peer connections per topic.
///
/// Even though the [`Gossip`] is created from a [`Endpoint`], it does not accept connections
/// itself. You should run an accept loop on the [`Endpoint`] yourself, check the ALPN protocol of incoming
/// connections, and if the ALPN protocol equals [`GOSSIP_ALPN`], forward the connection to the
/// gossip actor through [Self::handle_connection].
///
/// The gossip actor will, however, initiate new connections to other peers by itself.
#[derive(Debug, Clone)]
pub struct Gossip {
    pub(crate) inner: Arc<Inner>,
}

impl std::ops::Deref for Gossip {
    type Target = GossipApi;
    fn deref(&self) -> &Self::Target {
        &self.inner.api
    }
}

#[derive(Debug)]
enum LocalActorMessage {
    HandleConnection {
        conn: AuthenticatedConnection,
        origin: ConnOrigin,
    },
    ReserveExternalConnection {
        peer_id: EndpointId,
        reservation_id: ReservationId,
        terminal: oneshot::Receiver<ExternalConnectionHandoff>,
        reply: oneshot::Sender<()>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta, from_sources)]
#[non_exhaustive]
pub enum Error {
    Authentication {
        source: AcceptError,
    },
    Dial {
        source: iroh::endpoint::ConnectError,
    },
    ActorDropped {},
    UnexpectedPeer {},
    ConnectionRejected {},
}

impl<T> From<mpsc::error::SendError<T>> for Error {
    fn from(_value: mpsc::error::SendError<T>) -> Self {
        e!(Error::ActorDropped)
    }
}
impl From<oneshot::error::RecvError> for Error {
    fn from(_value: oneshot::error::RecvError) -> Self {
        e!(Error::ActorDropped)
    }
}

/// An external dial operation's cancellation-safe ownership of one peer reservation.
/// Dropping it closes its terminal channel; handing off transfers connection ownership
/// to the actor before waiting for admission. It holds no shared mailbox capacity.
#[derive(Debug)]
pub struct ExternalConnectionReservation {
    peer_id: EndpointId,
    terminal: oneshot::Sender<ExternalConnectionHandoff>,
    connections: ConnectionRegistry,
    authenticator: Option<Arc<dyn ConnectionAuthenticator>>,
}

impl ExternalConnectionReservation {
    /// Transfer an authenticated outgoing connection to gossip. Returns the live
    /// connection selected by the actor, including an already preferred connection.
    pub async fn handoff(self, conn: Connection) -> Result<Connection, Error> {
        if conn.remote_id() != self.peer_id {
            conn.close(0u32.into(), b"unexpected gossip endpoint");
            return Err(e!(Error::UnexpectedPeer));
        }
        let conn = self
            .connections
            .authenticate(conn, self.authenticator.as_deref())
            .await?;
        let (reply, reply_rx) = oneshot::channel();
        self.terminal
            .send(ExternalConnectionHandoff { conn, reply })
            .map_err(|_| e!(Error::ActorDropped))?;
        reply_rx.await?
    }
}

#[derive(Debug)]
struct ExternalConnectionHandoff {
    conn: AuthenticatedConnection,
    reply: oneshot::Sender<Result<Connection, Error>>,
}

struct ExternalConnectionCompletion {
    peer_id: EndpointId,
    reservation_id: ReservationId,
    terminal: oneshot::Receiver<ExternalConnectionHandoff>,
}

impl std::future::Future for ExternalConnectionCompletion {
    type Output = (
        EndpointId,
        ReservationId,
        Result<ExternalConnectionHandoff, oneshot::error::RecvError>,
    );

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.terminal)
            .poll(cx)
            .map(|result| (self.peer_id, self.reservation_id, result))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ReservationId(u64);

#[derive(derive_more::Debug)]
pub(crate) struct Inner {
    api: GossipApi,
    local_tx: mpsc::Sender<LocalActorMessage>,
    next_reservation_id: AtomicU64,
    shutdown: Mutex<GossipShutdown>,
    // Keep the actor available for cleanup even if its task is cancelled or panics.
    #[debug(skip)]
    actor: Arc<Mutex<Option<Actor>>>,
    max_message_size: usize,
    metrics: Arc<Metrics>,
    authenticator: Option<Arc<dyn ConnectionAuthenticator>>,
    connections: ConnectionRegistry,
}

impl ProtocolHandler for Gossip {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        self.handle_connection(connection)
            .await
            .map_err(AcceptError::from_err)?;
        Ok(())
    }

    async fn shutdown(&self) {
        if let Err(err) = self.shutdown().await {
            warn!("error while shutting down gossip: {err:#}");
        }
    }
}

/// Builder to configure and construct [`Gossip`].
#[derive(Debug, Clone)]
pub struct Builder {
    config: proto::Config,
    alpn: Option<Bytes>,
    authenticator: Option<Arc<dyn ConnectionAuthenticator>>,
}

impl Builder {
    /// Authenticate incoming, external and actor-dialed connections before they
    /// affect membership. Without a hook, the TLS endpoint key is the principal.
    pub fn connection_authenticator(
        mut self,
        authenticator: Arc<dyn ConnectionAuthenticator>,
    ) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Sets the maximum message size in bytes.
    /// By default this is `4096` bytes.
    pub fn max_message_size(mut self, size: usize) -> Self {
        self.config.max_message_size = size;
        self
    }

    /// Set the membership configuration.
    pub fn membership_config(mut self, config: HyparviewConfig) -> Self {
        self.config.membership = config;
        self
    }

    /// Set the broadcast configuration.
    pub fn broadcast_config(mut self, config: PlumtreeConfig) -> Self {
        self.config.broadcast = config;
        self
    }

    /// Set the ALPN this gossip instance uses.
    ///
    /// It has to be the same for all peers in the network. If you set a custom ALPN,
    /// you have to use the same ALPN when registering the [`Gossip`] in on a iroh
    /// router with [`RouterBuilder::accept`].
    ///
    /// [`RouterBuilder::accept`]: iroh::protocol::RouterBuilder::accept
    pub fn alpn(mut self, alpn: impl AsRef<[u8]>) -> Self {
        self.alpn = Some(alpn.as_ref().to_vec().into());
        self
    }

    /// Spawn a gossip actor and get a handle for it
    pub fn spawn(self, endpoint: Endpoint) -> Gossip {
        let metrics = Arc::new(Metrics::default());
        let address_lookup = GossipAddressLookup::default();

        // `Endpoint::address_lookup` returns `Err` when the endpoint is closed.
        // In that case, the gossip actor will close too very soon for other reasons,
        // so it's fine if we only add our `GossipAddressLookup` for the non-closed
        // case. The alternative would be to return a `Result` from `spawn`,
        // but as long as this is the only direct error case, it seem unwarranted.
        if let Ok(endpoint_addr_lookup) = endpoint.address_lookup().as_ref() {
            endpoint_addr_lookup.add(address_lookup.clone());
        }
        let (actor, rpc_tx, local_tx) = Actor::new(
            endpoint,
            self.config,
            metrics.clone(),
            self.alpn,
            address_lookup,
            self.authenticator.clone(),
        );
        let me = actor.endpoint.id().fmt_short();
        let max_message_size = actor.state.max_message_size();
        let connections = actor.connections.clone();

        let actor = Arc::new(Mutex::new(Some(actor)));
        let actor_handle =
            task::spawn(Actor::run(actor.clone()).instrument(error_span!("gossip", %me)));

        let api = GossipApi::local(rpc_tx);

        Gossip {
            inner: Inner {
                api,
                local_tx,
                next_reservation_id: AtomicU64::new(0),
                shutdown: Mutex::new(GossipShutdown::Running(AbortOnDropHandle::new(
                    actor_handle,
                ))),
                actor,
                max_message_size,
                metrics,
                authenticator: self.authenticator,
                connections,
            }
            .into(),
        }
    }
}

impl Gossip {
    /// Creates a default `Builder`, with the endpoint set.
    pub fn builder() -> Builder {
        Builder {
            config: Default::default(),
            alpn: None,
            authenticator: None,
        }
    }

    /// Listen on a noq endpoint for incoming RPC connections.
    #[cfg(feature = "rpc")]
    pub async fn listen(self, endpoint: noq::Endpoint) {
        self.inner.api.listen(endpoint).await
    }

    /// Get the maximum message size configured for this gossip actor.
    pub fn max_message_size(&self) -> usize {
        self.inner.max_message_size
    }

    /// The principal authenticated and admitted for this exact connection.
    /// Pending authentication or an endpoint match alone is not evidence.
    pub fn authenticated_principal(&self, connection: &Connection) -> Option<PublicKey> {
        self.inner.connections.principal(connection)
    }

    /// Handle an incoming [`Connection`].
    ///
    /// Make sure to check the ALPN protocol yourself before passing the connection.
    pub async fn handle_connection(&self, conn: Connection) -> Result<(), Error> {
        let conn = self
            .inner
            .connections
            .authenticate(conn, self.inner.authenticator.as_deref())
            .await?;
        self.inner
            .local_tx
            .send(LocalActorMessage::HandleConnection {
                conn,
                origin: ConnOrigin::Accept,
            })
            .await?;
        Ok(())
    }

    /// Reserve actor-independent dialing until the returned guard is handed a
    /// connection or dropped. Cancellation and session reuse close the terminal
    /// channel, releasing only this operation's reservation.
    pub async fn reserve_external_connection(
        &self,
        peer_id: EndpointId,
    ) -> Result<ExternalConnectionReservation, Error> {
        let (terminal, terminal_rx) = oneshot::channel();
        let reservation = ExternalConnectionReservation {
            peer_id,
            terminal,
            authenticator: self.inner.authenticator.clone(),
            connections: self.inner.connections.clone(),
        };
        let reservation_id = ReservationId(
            self.inner
                .next_reservation_id
                .fetch_add(1, Ordering::Relaxed),
        );
        let (reply, reply_rx) = oneshot::channel();
        self.inner
            .local_tx
            .send(LocalActorMessage::ReserveExternalConnection {
                peer_id,
                reservation_id,
                terminal: terminal_rx,
                reply,
            })
            .await?;
        reply_rx.await?;
        Ok(reservation)
    }

    /// Shutdown the gossip instance.
    ///
    /// This leaves all topics, sending `Disconnect` messages to peers, and then
    /// stops the gossip actor loop and drops all state and connections.
    /// On native platforms, the actor and its connection, forwarding, and dial
    /// tasks are joined before this returns, including when the request fails.
    /// Repeated and concurrent calls observe the same operation and its result.
    pub async fn shutdown(&self) -> Result<(), Error> {
        self.inner
            .shutdown
            .lock()
            .await
            .finish(&self.inner.local_tx, &self.inner.actor)
            .await
    }

    /// Returns the metrics tracked for this gossip instance.
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.inner.metrics
    }
}

/// Actor that sends and handles messages between the connection and main state loops
struct Actor {
    alpn: Bytes,
    /// Protocol state
    state: proto::State<PublicKey, StdRng>,
    /// The endpoint through which we dial peers
    endpoint: Endpoint,
    /// Dial machine to connect to peers
    dialer: Dialer,
    /// Input messages to the actor
    rpc_rx: mpsc::Receiver<RpcMessage>,
    local_rx: mpsc::Receiver<LocalActorMessage>,
    shutdown_reply: Option<oneshot::Sender<()>>,
    /// Sender for the state input (cloned into the connection loops)
    in_event_tx: mpsc::Sender<ConnectionMessage>,
    /// Input events to the state (emitted from the connection loops)
    in_event_rx: mpsc::Receiver<ConnectionMessage>,
    /// Queued timers
    timers: Timers<Timer>,
    /// Map of topics to their state.
    topics: HashMap<TopicId, TopicState>,
    /// Map of peers to their state.
    peers: HashMap<EndpointId, PeerState>,
    // Live handles registered with connection_tasks; peer state refers to stable ids.
    connections: ConnectionRegistry,
    external_connections: FuturesUnordered<ExternalConnectionCompletion>,
    /// Stream of commands from topic handles.
    command_rx: stream_group::Keyed<TopicCommandStream>,
    /// Internal queue of topic to close because all handles were dropped.
    quit_queue: VecDeque<TopicId>,
    /// Tasks for the connection loops, to keep track of panics.
    connection_tasks: JoinSet<(EndpointId, Connection, Result<(), ConnectionLoopError>)>,
    metrics: Arc<Metrics>,
    topic_event_forwarders: JoinSet<TopicId>,
    address_lookup: GossipAddressLookup,
}

impl Actor {
    fn new(
        endpoint: Endpoint,
        config: proto::Config,
        metrics: Arc<Metrics>,
        alpn: Option<Bytes>,
        address_lookup: GossipAddressLookup,
        authenticator: Option<Arc<dyn ConnectionAuthenticator>>,
    ) -> (
        Self,
        mpsc::Sender<RpcMessage>,
        mpsc::Sender<LocalActorMessage>,
    ) {
        let peer_id = endpoint.id();
        let connections = ConnectionRegistry::default();
        let dialer = Dialer::new(endpoint.clone(), authenticator, connections.clone());
        let state = proto::State::new(
            peer_id,
            Default::default(),
            config,
            rand::rngs::StdRng::from_rng(&mut rand::rng()),
        );
        let (rpc_tx, rpc_rx) = mpsc::channel(TO_ACTOR_CAP);
        let (local_tx, local_rx) = mpsc::channel(16);
        let (in_event_tx, in_event_rx) = mpsc::channel(IN_EVENT_CAP);

        let actor = Actor {
            alpn: alpn.unwrap_or_else(|| GOSSIP_ALPN.to_vec().into()),
            endpoint,
            state,
            dialer,
            rpc_rx,
            in_event_rx,
            in_event_tx,
            timers: Timers::new(),
            command_rx: StreamGroup::new().keyed(),
            peers: Default::default(),
            connections,
            external_connections: Default::default(),
            topics: Default::default(),
            quit_queue: Default::default(),
            connection_tasks: Default::default(),
            metrics,
            local_rx,
            shutdown_reply: None,
            topic_event_forwarders: Default::default(),
            address_lookup,
        };

        (actor, rpc_tx, local_tx)
    }

    async fn run(owner: Arc<Mutex<Option<Self>>>) {
        let mut owner = owner.lock().await;
        let actor = owner
            .as_mut()
            .expect("actor is present until its task exits");
        // The future only borrows the actor. Unwinding the loop must leave all
        // three task sets available so they can be cancelled and joined.
        let result = AssertUnwindSafe(async {
            let mut addr_update_stream = actor.setup();
            let mut i = 0;
            while actor.event_loop(&mut addr_update_stream, i).await {
                i += 1;
            }
        })
        .catch_unwind()
        .await;

        actor.shutdown_tasks().await;
        let reply = actor.shutdown_reply.take();
        drop(owner.take());
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
        if let Some(reply) = reply {
            reply.send(()).ok();
        }
    }

    async fn shutdown_tasks(&mut self) {
        self.connections.seal_and_close();
        // Cancel every group before waiting for any one of them. Joining errors
        // in one group must not prevent cleanup of the remaining groups.
        self.connection_tasks.abort_all();
        self.topic_event_forwarders.abort_all();
        self.dialer.pending.abort_all();
        self.connection_tasks.shutdown().await;
        self.topic_event_forwarders.shutdown().await;
        self.dialer.pending.shutdown().await;
        self.external_connections = FuturesUnordered::new();
    }

    /// Performs the initial actor setup to run the [`Actor::event_loop`].
    ///
    /// This updates our current address and return it. It also returns the home relay stream and
    /// direct addr stream.
    fn setup(&mut self) -> impl Stream<Item = EndpointAddr> + Send + Unpin + use<> {
        let addr_update_stream = self.endpoint.watch_addr().stream();
        let initial_addr = self.endpoint.addr();
        self.handle_addr_update(initial_addr);
        addr_update_stream
    }

    /// One event loop processing step.
    ///
    /// None is returned when no further processing should be performed.
    async fn event_loop(
        &mut self,
        addr_updates: &mut (impl Stream<Item = EndpointAddr> + Send + Unpin),
        i: usize,
    ) -> bool {
        self.metrics.actor_tick_main.inc();
        tokio::select! {
            biased;
            conn = self.local_rx.recv() => {
                match conn {
                    Some(LocalActorMessage::Shutdown { reply }) => {
                        self.shutdown_reply = Some(reply);
                        debug!("received shutdown message, quit all topics");
                        self.quit_queue.extend(self.topics.keys().copied());
                        self.process_quit_queue();
                        debug!("all topics quit, stop gossip actor");
                        return false;
                    },
                    Some(LocalActorMessage::HandleConnection { conn, origin }) => {
                        let peer_id = conn.connection().remote_id();
                        if connection_supersedes_actor_dial(self.endpoint.id(), peer_id, origin) {
                            self.dialer.cancel_dial(peer_id);
                        }
                        let _ = self.handle_connection(peer_id, origin, conn);
                    }
                    Some(LocalActorMessage::ReserveExternalConnection { peer_id, reservation_id, terminal, reply }) => {
                        self.dialer.cancel_dial(peer_id);
                        self.peers
                            .entry(peer_id)
                            .or_default()
                            .reserve_external_connection(reservation_id);
                        self.external_connections.push(ExternalConnectionCompletion { peer_id, reservation_id, terminal });
                        reply.send(()).ok();
                    }
                    None => {
                        debug!("all gossip handles dropped, stop gossip actor");
                        return false;
                    }
                }
            }
            Some((peer_id, reservation_id, terminal)) = self.external_connections.next(), if !self.external_connections.is_empty() => {
                if let Ok(ExternalConnectionHandoff { conn, reply }) = terminal {
                    self.dialer.cancel_dial(peer_id);
                    let admitted = self.handle_connection(peer_id, ConnOrigin::Dial, conn);
                    self.release_external_connection(peer_id, reservation_id);
                    reply.send(admitted).ok();
                } else {
                    self.release_external_connection(peer_id, reservation_id);
                }
            }
            msg = self.rpc_rx.recv() => {
                trace!(?i, "tick: to_actor_rx");
                self.metrics.actor_tick_rx.inc();
                match msg {
                    Some(msg) => {
                        self.handle_rpc_msg(msg, Instant::now()).await;
                    }
                    None => {
                        debug!("all gossip handles dropped, stop gossip actor");
                        return false;
                    }
                }
            },
            Some((key, (topic, command))) = self.command_rx.next(), if !self.command_rx.is_empty() => {
                trace!(?i, "tick: command_rx");
                self.handle_command(topic, key, command);
            },
            Some(new_address) = addr_updates.next() => {
                trace!(?i, "tick: new_address");
                self.metrics.actor_tick_endpoint.inc();
                self.handle_addr_update(new_address);
            }
            (peer_id, res) = self.dialer.next_conn() => {
                trace!(?i, "tick: dialer");
                self.metrics.actor_tick_dialer.inc();
                match res {
                    Some(Ok(conn)) => {
                        debug!(peer = %peer_id.fmt_short(), "dial successful");
                        self.metrics.actor_tick_dialer_success.inc();
                        let _ = self.handle_connection(peer_id, ConnOrigin::Dial, conn);
                    }
                    Some(Err(err)) => {
                        warn!(peer = %peer_id.fmt_short(), "dial failed: {err}");
                        self.metrics.actor_tick_dialer_failure.inc();
                        let should_notify = self
                            .peers
                            .get_mut(&peer_id)
                            .is_some_and(PeerState::dial_failed);
                        if should_notify {
                            self.handle_in_event(InEvent::PeerDisconnected(peer_id), Instant::now());
                        }
                    }
                    None => {
                        debug!(
                            peer = %peer_id.fmt_short(),
                            "dial cancelled after external connection supplied"
                        );
                         // Release can arrive before the cancelled task is reaped.
                        // Only now is the old dialer's slot free for that pending intent.
                        if self.peers.get(&peer_id).is_some_and(|state| {
                            state.external_reservations.is_empty()
                                && matches!(state.connection, PeerConnectionState::Pending {
                                    dial_ownership: DialOwnership::Actor, ..
                                })
                        }) {
                            self.dialer.queue_dial(peer_id, self.alpn.clone());
                        }
                    }                }
            }
            event = self.in_event_rx.recv() => {
                trace!(?i, "tick: in_event_rx");
                self.metrics.actor_tick_in_event_rx.inc();
                let ConnectionMessage { peer_id, conn_id, message } =
                    event.expect("unreachable: in_event_tx is never dropped before receiver");
                // Sender handoff can leave valid input (such as a Neighbor reply)
                // on another registered connection. Keep accepting those frames
                // while the peer is live; retirement removes its connection ids.
                if matches!(self.peers.get(&peer_id).map(|state| &state.connection), Some(PeerConnectionState::Active {
                    active_conn_id, active_send_tx, other_conns, ..
                }) if !active_send_tx.is_closed()
                    && (*active_conn_id == conn_id || other_conns.contains(&conn_id))) {
                    self.handle_in_event(InEvent::RecvMessage(peer_id, message), Instant::now());
                } else {
                    debug!(peer = %peer_id.fmt_short(), conn_id, "drop frame from retired gossip connection");
                }
            }
            _ = self.timers.wait_next() => {
                trace!(?i, "tick: timers");
                self.metrics.actor_tick_timers.inc();
                let now = Instant::now();
                while let Some((_instant, timer)) = self.timers.pop_before(now) {
                    self.handle_in_event(InEvent::TimerExpired(timer), now);
                }
            }
            Some(res) = self.connection_tasks.join_next(), if !self.connection_tasks.is_empty() => {
                trace!(?i, "tick: connection_tasks");
                let (peer_id, conn, result) = res.expect("connection task panicked");
                self.handle_connection_task_finished(peer_id, conn, result);
            }
            Some(res) = self.topic_event_forwarders.join_next(), if !self.topic_event_forwarders.is_empty() => {
                let topic_id = res.expect("topic event forwarder panicked");
                if let Some(state) = self.topics.get_mut(&topic_id) {
                    if !state.still_needed() {
                        self.quit_queue.push_back(topic_id);
                        self.process_quit_queue();
                    }
                }
            }
        }

        true
    }

    fn handle_addr_update(&mut self, endpoint_addr: EndpointAddr) {
        // let peer_data = our_peer_data(&self.endpoint, current_addresses);
        let peer_data = encode_peer_data(&endpoint_addr.into());
        self.handle_in_event(InEvent::UpdatePeerData(peer_data), Instant::now())
    }

    fn handle_command(&mut self, topic: TopicId, key: stream_group::Key, command: Option<Command>) {
        debug!(?topic, ?key, ?command, "handle command");
        let Some(state) = self.topics.get_mut(&topic) else {
            // TODO: unreachable?
            warn!("received command for unknown topic");
            return;
        };
        match command {
            Some(command) => {
                let command = match command {
                    Command::Broadcast(message) => ProtoCommand::Broadcast(message, Scope::Swarm),
                    Command::BroadcastNeighbors(message) => {
                        ProtoCommand::Broadcast(message, Scope::Neighbors)
                    }
                    Command::JoinPeers(peers) => ProtoCommand::Join(peers),
                };
                self.handle_in_event(proto::InEvent::Command(topic, command), Instant::now());
            }
            None => {
                state.command_rx_keys.remove(&key);
                if !state.still_needed() {
                    self.quit_queue.push_back(topic);
                    self.process_quit_queue();
                }
            }
        }
    }

    fn active_connection(&self, peer_id: EndpointId) -> Option<Connection> {
        let state = self.peers.get(&peer_id)?;
        let PeerConnectionState::Active {
            active_conn_id,
            active_send_tx,
            ..
        } = &state.connection
        else {
            return None;
        };
        if active_send_tx.is_closed() {
            return None;
        }
        self.connections
            .get(active_conn_id)
            .filter(|connection| connection.close_reason().is_none())
    }

    fn handle_connection(
        &mut self,
        peer_id: EndpointId,
        origin: ConnOrigin,
        conn: AuthenticatedConnection,
    ) -> Result<Connection, Error> {
        let admission = conn.claim()?;
        let principal = match &admission {
            Admission::Owned(principal) | Admission::Resolved(principal) => *principal,
        };
        // Compare before both closed-candidate fallback and duplicate reuse.
        let conflicting = matches!(self.peers.get(&peer_id),
            Some(PeerState { connection: PeerConnectionState::Active { principal: existing, .. }, .. })
            if *existing != principal)
            || self.topics.values().any(|topic| {
                topic
                    .neighbors
                    .get(&peer_id)
                    .is_some_and(|neighbor| neighbor.principal != principal)
            });
        let result = if conflicting {
            conn.connection()
                .close(0u32.into(), b"gossip endpoint principal changed");
            Err(e!(Error::UnexpectedPeer))
        } else if matches!(admission, Admission::Resolved(_)) {
            self.active_connection(peer_id)
                .ok_or_else(|| e!(Error::ConnectionRejected))
        } else {
            self.admit_verified_connection(peer_id, origin, conn.connection().clone(), principal)
        };
        self.connections.finish(&conn, &result);
        result
    }

    fn admit_verified_connection(
        &mut self,
        peer_id: EndpointId,
        origin: ConnOrigin,
        conn: Connection,
        principal: PublicKey,
    ) -> Result<Connection, Error> {
        if conn.close_reason().is_some() {
            return self
                .active_connection(peer_id)
                .ok_or_else(|| e!(Error::ConnectionRejected));
        }
        let (send_tx, send_rx) = mpsc::channel(SEND_QUEUE_CAP);
        let conn_id = conn.stable_id();
        let admission = match self.peers.entry(peer_id) {
            Entry::Occupied(mut entry) => {
                entry
                    .get_mut()
                    .admit_conn(send_tx, conn_id, principal)
            }
            Entry::Vacant(entry) => {
                entry.insert(PeerState {
                    external_reservations: HashSet::new(),
                    pending_join_topics: BTreeSet::new(),
                    connection: PeerConnectionState::Active {
                        principal,
                        active_send_tx: send_tx,
                        active_conn_id: conn_id,
                        other_conns: Vec::new(),
                    },
                });
                PeerConnectionAdmission::Activate { queue: Vec::new() }
            }
        };
        let queue = match admission {
            PeerConnectionAdmission::Activate { queue } => queue,
            PeerConnectionAdmission::AlreadyActive => {
                debug!(
                    ?origin,
                    conn_id,
                    peer = %peer_id.fmt_short(),
                    "ignore duplicate handoff of active gossip connection"
                );
                return Ok(conn);
            }
        };

        // A retired connection may have written a Join that never reached the
        // remote actor. Retain only existing membership intents, excluding Joins
        // already queued for this connection. This also covers a reservation
        // whose old connection closed before the replacement was admitted.
        let queued_joins = queue
            .iter()
            .filter_map(|message| message.message.is_join().then_some(message.topic))
            .collect::<BTreeSet<_>>();
        let rejoin_topics = self
            .topics
            .iter()
            .filter_map(|(topic, state)| {
                let pending = self.peers[&peer_id].pending_join_topics.contains(topic);
                (state.still_needed()
                    && !queued_joins.contains(topic)
                    && (pending || state.neighbors.contains_key(&peer_id)))
                .then_some(*topic)
            })
            .collect::<Vec<_>>();
        let max_message_size = self.state.max_message_size();
        let in_event_tx = self.in_event_tx.clone();

        let activated = conn.clone();
        // Spawn a task for this connection
        self.connection_tasks.spawn(
            async move {
                let res = connection_loop(
                    peer_id,
                    conn.clone(),
                    origin,
                    send_rx,
                    in_event_tx,
                    max_message_size,
                    queue,
                )
                .await;
                (peer_id, conn, res)
            }
            .instrument(error_span!("conn", peer = %peer_id.fmt_short())),
        );
        for topic in rejoin_topics {
            debug!(%topic, peer = %peer_id.fmt_short(), conn_id, "rejoin after gossip connection handoff");
            self.handle_in_event(
                InEvent::Command(topic, ProtoCommand::Join(vec![peer_id])),
                Instant::now(),
            );
        }
        // Rejoining may retire an overloaded peer synchronously, before its
        // admission record is published. Never acknowledge that closed handoff.
        if activated.close_reason().is_none()
            && matches!(self.peers.get(&peer_id).map(|state| &state.connection),
                Some(PeerConnectionState::Active { active_conn_id, .. })
                if *active_conn_id == conn_id)
        {
            Ok(activated)
        } else {
            Err(e!(Error::ConnectionRejected))
        }
    }

    #[tracing::instrument(name = "conn", skip_all, fields(peer = %peer_id.fmt_short()))]
    fn handle_connection_task_finished(
        &mut self,
        peer_id: EndpointId,
        conn: Connection,
        task_result: Result<(), ConnectionLoopError>,
    ) {
        self.connections.remove(&conn.stable_id());
        if conn.close_reason().is_none() {
            conn.close(0u32.into(), b"close from disconnect");
        }
        let reason = conn.close_reason().expect("just closed");
        let error = task_result.err();
        debug!(%reason, ?error, "connection closed");
        let close = self
            .peers
            .get_mut(&peer_id)
            .map(|state| state.connection_closed(conn.stable_id()))
            .unwrap_or(PeerConnectionClose::AlreadyDisconnected);
        match close {
            PeerConnectionClose::Active => {
                // The network actor owns the sender lifecycle. Remove the matching
                // generation here even if the protocol state already observed an
                // earlier disconnect and therefore emits no second DisconnectPeer.
                self.close_peer_connections(peer_id);
                let preserve_reservation = self
                    .peers
                    .get_mut(&peer_id)
                    .is_some_and(PeerState::preserve_external_reservation_after_disconnect);
                if preserve_reservation {
                    // The peer may close its old sender after authenticating its
                    // side of our replacement, before our handoff reaches this
                    // actor. The existing operation owns that transition. Only
                    // its terminal failure may retire the logical membership.
                    debug!("old connection closed during external handoff");
                    return;
                }
                let pending_joins = self
                    .peers
                    .remove(&peer_id)
                    .map(|state| state.pending_join_topics)
                    .unwrap_or_default();
                debug!("active send connection closed, mark peer as disconnected");
                self.handle_in_event(InEvent::PeerDisconnected(peer_id), Instant::now());
                // Retry only an unacknowledged Join, not historical neighbors or
                // old payloads. A failed dial stays idle until another intent.
                self.rejoin_topics(peer_id, pending_joins);
            }
            PeerConnectionClose::Other {
                remaining_connections,
            } => debug!("remaining {remaining_connections} other connections"),
            PeerConnectionClose::AlreadyDisconnected => {
                debug!("peer already marked as disconnected");
            }
        }
    }

    fn close_peer_connections(&self, peer_id: EndpointId) {
        if let Some(PeerState {
            connection: PeerConnectionState::Active { active_conn_id, other_conns, .. },
            ..
        }) = self.peers.get(&peer_id) {
            for conn_id in std::iter::once(active_conn_id).chain(other_conns) {
                self.connections.remove(conn_id);
            }
        }
    }

    fn rejoin_topics(&mut self, peer_id: EndpointId, topics: BTreeSet<TopicId>) {
        let now = Instant::now();
        for topic in topics {
            if self.topics.get(&topic).is_some_and(TopicState::still_needed) {
                self.handle_in_event(
                    InEvent::Command(topic, ProtoCommand::Join(vec![peer_id])),
                    now,
                );
            }
        }
    }

    async fn handle_rpc_msg(&mut self, msg: RpcMessage, now: Instant) {
        trace!("handle to_actor  {msg:?}");
        match msg {
            RpcMessage::Join(msg) => {
                let WithChannels {
                    inner,
                    rx,
                    tx,
                    // TODO(frando): make use of span?
                    span: _,
                } = msg;
                let api::JoinRequest {
                    topic_id,
                    bootstrap,
                } = inner;
                let TopicState {
                    neighbors,
                    event_sender,
                    command_rx_keys,
                } = self.topics.entry(topic_id).or_default();
                let mut sender_dead = false;
                if !neighbors.is_empty() {
                    for neighbor in neighbors.values() {
                        if let Err(_err) = tx.try_send(Event::NeighborUp(*neighbor)).await {
                            sender_dead = true;
                            break;
                        }
                    }
                }

                if !sender_dead {
                    let subscriber_fut = topic_subscriber_loop(tx, event_sender.subscribe());
                    let fut = async move {
                        subscriber_fut.await;
                        topic_id
                    };
                    self.topic_event_forwarders
                        .spawn(fut.instrument(tracing::Span::current()));
                }
                let command_rx = TopicCommandStream::new(topic_id, Box::pin(rx.into_stream()));
                let key = self.command_rx.insert(command_rx);
                command_rx_keys.insert(key);

                self.handle_in_event(
                    InEvent::Command(
                        topic_id,
                        ProtoCommand::Join(bootstrap.into_iter().collect()),
                    ),
                    now,
                );
            }
        }
    }

    fn handle_in_event(&mut self, event: InEvent, now: Instant) {
        self.handle_in_event_inner(event, now);
        self.process_quit_queue();
    }

    fn process_quit_queue(&mut self) {
        while let Some(topic_id) = self.quit_queue.pop_front() {
            self.handle_in_event_inner(
                InEvent::Command(topic_id, ProtoCommand::Quit),
                Instant::now(),
            );
            if self.topics.remove(&topic_id).is_some() {
                for peer in self.peers.values_mut() {
                    peer.pending_join_topics.remove(&topic_id);
                }
                tracing::debug!(%topic_id, "publishers and subscribers gone; unsubscribing");
            }
        }
    }

    fn handle_in_event_inner(&mut self, event: InEvent, now: Instant) {
        if matches!(event, InEvent::TimerExpired(_)) {
            trace!(?event, "handle in_event");
        } else {
            debug!(?event, "handle in_event");
        };
        let mut out: VecDeque<_> = self.state.handle(event, now, Some(&self.metrics)).collect();
        let mut reconnects = HashMap::new();
        while let Some(event) = out.pop_front() {
            if matches!(event, OutEvent::ScheduleTimer(_, _)) {
                trace!(?event, "handle out_event");
            } else {
                debug!(?event, "handle out_event");
            };
            match event {
                OutEvent::SendMessage(peer_id, message) => {
                    let state = self.peers.entry(peer_id).or_default();
                    if message.message.is_join()
                        && self
                            .topics
                            .get(&message.topic)
                            .is_some_and(|topic| !topic.neighbors.contains_key(&peer_id))
                    {
                        state.pending_join_topics.insert(message.topic);
                    }
                    match state.send_or_queue(message) {
                        PeerSendOutcome::Sent | PeerSendOutcome::Queued => {}
                        PeerSendOutcome::DroppedData => {
                            // Plumtree repairs lost data through IHave and Graft.
                            debug!(peer = %peer_id.fmt_short(), "send queue full, drop data message");
                        }
                        PeerSendOutcome::BackpressuredControl => {
                            warn!(peer = %peer_id.fmt_short(), "send queue full with a control message, retire peer");
                            // Dropping a sender alone cannot interrupt open_uni or
                            // a partial frame write. Close the owned connections;
                            // their task completion still reaps each stable id.
                            if let PeerConnectionState::Active {
                                active_conn_id,
                                other_conns,
                                ..
                            } = &state.connection
                            {
                                for conn_id in std::iter::once(active_conn_id).chain(other_conns) {
                                    self.connections.remove(conn_id);
                                }
                            }
                            if !state.preserve_external_reservation_after_disconnect() {
                                self.peers.remove(&peer_id);
                            }
                            out.retain(|event| {
                                !matches!(event,
                                OutEvent::SendMessage(peer, _) if *peer == peer_id)
                            });
                            out.extend(self.state.handle(
                                InEvent::PeerDisconnected(peer_id),
                                now,
                                Some(&self.metrics),
                            ));
                        }
                        PeerSendOutcome::DialQueued => {
                            debug!(peer = %peer_id.fmt_short(), "start to dial");
                            self.dialer.queue_dial(peer_id, self.alpn.clone());
                        }
                        PeerSendOutcome::ReconnectQueued { retired_connections } => {
                            // try_send observes closure atomically with its
                            // Active -> Pending transition; retain every reader
                            // id until the owner has closed it.
                            for conn_id in retired_connections {
                                self.connections.remove(&conn_id);
                            }
                            if !state.external_reservations.is_empty() {
                                // This is the same physical closure observed by
                                // connection_tasks. The outstanding handoff still
                                // owns the logical neighbor and this queued frame.
                                debug!(peer = %peer_id.fmt_short(), "sender closed during external handoff");
                                continue;
                            }
                            warn!(
                                peer = %peer_id.fmt_short(),
                                "connection send loop terminated; retire protocol connection",
                            );
                            reconnects.insert(peer_id, state.pending_join_topics.clone());
                            // The remaining outputs were produced before the
                            // disconnect. They must not repopulate the old queue.
                            out.retain(|event| {
                                !matches!(event,
                                OutEvent::SendMessage(peer, _) if *peer == peer_id)
                            });
                            out.extend(self.state.handle(
                                InEvent::PeerDisconnected(peer_id),
                                now,
                                Some(&self.metrics),
                            ));
                        }
                    }
                }
                OutEvent::EmitEvent(topic_id, event) => {
                    let Some(state) = self.topics.get_mut(&topic_id) else {
                        // TODO: unreachable?
                        warn!(?topic_id, "gossip state emitted event for unknown topic");
                        continue;
                    };
                    let TopicState {
                        neighbors,
                        event_sender,
                        ..
                    } = state;
                    let event = match event {
                        ProtoEvent::NeighborUp(endpoint_id) => {
                            let Some(PeerState {
                                connection: PeerConnectionState::Active { principal, .. },
                                pending_join_topics,
                                ..
                            }) = self.peers.get_mut(&endpoint_id)
                            else {
                                warn!(%endpoint_id, "membership has no admitted connection");
                                out.extend(self.state.handle(
                                    InEvent::PeerDisconnected(endpoint_id),
                                    now,
                                    Some(&self.metrics),
                                ));
                                continue;
                            };
                            let neighbor = Neighbor {
                                endpoint_id,
                                principal: *principal,
                            };
                            pending_join_topics.remove(&topic_id);
                            neighbors.insert(endpoint_id, neighbor);
                            Event::NeighborUp(neighbor)
                        }
                        ProtoEvent::NeighborDown(endpoint_id) => {
                            let Some(neighbor) = neighbors.remove(&endpoint_id) else {
                                continue;
                            };
                            Event::NeighborDown(neighbor)
                        }
                        ProtoEvent::Received(message) => Event::Received(api::Message {
                            content: message.content,
                            scope: message.scope,
                            delivered_from: message.delivered_from,
                        }),
                    };
                    event_sender.send(event).ok();
                    if !state.still_needed() {
                        self.quit_queue.push_back(topic_id);
                    }
                }
                OutEvent::ScheduleTimer(delay, timer) => {
                    self.timers.insert(now + delay, timer);
                }
                OutEvent::DisconnectPeer(peer_id) => {
                    // Writer handoff retains readers. Only retiring the logical
                    // peer closes every registered physical connection.
                    debug!(peer=%peer_id.fmt_short(), "gossip state indicates disconnect: drop peer");
                    self.close_peer_connections(peer_id);
                    let preserve_reservation = self
                        .peers
                        .get_mut(&peer_id)
                        .is_some_and(PeerState::preserve_external_reservation_after_disconnect);
                    if !preserve_reservation {
                        self.peers.remove(&peer_id);
                    }
                }
                OutEvent::PeerData(endpoint_id, data) => match decode_peer_data(&data) {
                    Err(err) => warn!("Failed to decode {data:?} from {endpoint_id}: {err}"),
                    Ok(info) => {
                        debug!(peer = ?endpoint_id, "add known addrs: {info:?}");
                        let mut endpoint_addr = EndpointAddr::new(endpoint_id);
                        for addr in info.direct_addresses {
                            endpoint_addr = endpoint_addr.with_ip_addr(addr);
                        }
                        if let Some(relay_url) = info.relay_url {
                            endpoint_addr = endpoint_addr.with_relay_url(relay_url);
                        }

                        self.address_lookup.add(endpoint_addr);
                    }
                },
            }
        }
        for (peer_id, pending_joins) in reconnects {
            // An established peer is removed by DisconnectPeer above. A failed
            // first Join has no membership to retire: retain that pending intent
            // and its original dial ownership until it can establish a link.
            if matches!(
                self.peers.get(&peer_id).map(|state| &state.connection),
                Some(PeerConnectionState::Pending {
                    dial_ownership: DialOwnership::Actor,
                    ..
                })
            ) {
                self.dialer.queue_dial(peer_id, self.alpn.clone());
            } else if !self.peers.contains_key(&peer_id) {
                self.rejoin_topics(peer_id, pending_joins);
            }
        }
    }

    fn release_external_connection(&mut self, peer_id: EndpointId, reservation_id: ReservationId) {
        let release = self
            .peers
            .get_mut(&peer_id)
            .map(|state| state.release_external_connection(reservation_id))
            .unwrap_or(ExternalConnectionRelease::None);
        match release {
            ExternalConnectionRelease::Retry => {
                debug!(peer = %peer_id.fmt_short(), "external dial failed; resume actor-owned dial");
                let mut topics = self
                    .topics
                    .iter()
                    .filter_map(|(topic, state)| {
                        state.neighbors.contains_key(&peer_id).then_some(*topic)
                    })
                    .collect::<BTreeSet<_>>();
                if topics.is_empty() {
                    // An initial Join already owns its queued protocol intent.
                    self.dialer.queue_dial(peer_id, self.alpn.clone());
                } else {
                    // Another topic may have its first explicit Join queued on
                    // this same physical connection. Retiring the old neighbor
                    // must not erase that independent application intent.
                    if let Some(PeerState {
                        pending_join_topics,
                        connection: PeerConnectionState::Pending { queue, .. },
                        ..
                    }) = self.peers.get(&peer_id)
                    {
                        topics.extend(pending_join_topics.iter().copied());
                        topics.extend(queue.iter().filter_map(|message| {
                            message.message.is_join().then_some(message.topic)
                        }));
                    }
                    // The old neighbor was retained only for the handoff. Its
                    // failure ends that generation: raw data alone cannot rebuild
                    // the remote membership. Reuse the protocol's Join operation.
                    self.close_peer_connections(peer_id);
                    self.peers.remove(&peer_id);
                    let now = Instant::now();
                    self.handle_in_event(InEvent::PeerDisconnected(peer_id), now);
                    self.rejoin_topics(peer_id, topics);
                }
            }
            ExternalConnectionRelease::Remove => {
                self.close_peer_connections(peer_id);
                self.peers.remove(&peer_id);
                self.handle_in_event(InEvent::PeerDisconnected(peer_id), Instant::now());
            }
            ExternalConnectionRelease::None => {}
        }
    }
}

type ConnId = usize;

#[derive(Debug, Default)]
struct PeerState {
    // Reservations belong to operations, independently of the live connection.
    // Another probe may still be waiting when an active connection is replaced.
    external_reservations: HashSet<ReservationId>,
    // Initial Join intents until NeighborUp, scoped to the live topic and peer.
    // A successful physical handoff must not lose an unacknowledged handshake.
    pending_join_topics: BTreeSet<TopicId>,
    connection: PeerConnectionState,
}

#[derive(Debug)]
enum PeerConnectionState {
    Pending {
        queue: Vec<ProtoMessage>,
        dial_ownership: DialOwnership,
    },
    Active {
        principal: PublicKey,
        active_send_tx: mpsc::Sender<ProtoMessage>,
        active_conn_id: ConnId,
        // Registered readers retained until physical closure or peer retirement.
        other_conns: Vec<ConnId>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialOwnership {
    Idle,
    Actor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PeerSendOutcome {
    Sent,
    DroppedData,
    BackpressuredControl,
    Queued,
    DialQueued,
    ReconnectQueued { retired_connections: Vec<ConnId> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerConnectionClose {
    Active,
    Other { remaining_connections: usize },
    AlreadyDisconnected,
}

#[derive(Debug)]
enum PeerConnectionAdmission {
    Activate { queue: Vec<ProtoMessage> },
    AlreadyActive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExternalConnectionRelease {
    Retry,
    Remove,
    None,
}

impl PeerState {
    fn send_or_queue(&mut self, message: ProtoMessage) -> PeerSendOutcome {
        match &mut self.connection {
            PeerConnectionState::Active { active_send_tx, active_conn_id, other_conns, .. } => {
                match active_send_tx.try_send(message) {
                    Ok(()) => PeerSendOutcome::Sent,
                    Err(mpsc::error::TrySendError::Full(message)) => match message.kind() {
                        MessageKind::Data => PeerSendOutcome::DroppedData,
                        MessageKind::Control => PeerSendOutcome::BackpressuredControl,
                    },
                    Err(mpsc::error::TrySendError::Closed(message)) => {
                        let mut retired_connections = std::mem::take(other_conns);
                        retired_connections.push(*active_conn_id);
                        self.connection = PeerConnectionState::Pending {
                            queue: vec![message],
                            dial_ownership: if self.external_reservations.is_empty() {
                                DialOwnership::Actor
                            } else {
                                DialOwnership::Idle
                            },
                        };
                        PeerSendOutcome::ReconnectQueued { retired_connections }
                    }
                }
            }
            PeerConnectionState::Pending {
                queue,
                dial_ownership,
            } => {
                let outcome = if *dial_ownership == DialOwnership::Idle
                    && self.external_reservations.is_empty()
                {
                    *dial_ownership = DialOwnership::Actor;
                    PeerSendOutcome::DialQueued
                } else {
                    PeerSendOutcome::Queued
                };
                queue.push(message);
                outcome
            }
        }
    }

    fn dial_failed(&mut self) -> bool {
        match &mut self.connection {
            PeerConnectionState::Pending { dial_ownership, .. }
                if *dial_ownership == DialOwnership::Actor =>
            {
                *dial_ownership = DialOwnership::Idle;
                true
            }
            _ => false,
        }
    }

    fn reserve_external_connection(&mut self, reservation_id: ReservationId) {
        self.external_reservations.insert(reservation_id);
        if let PeerConnectionState::Pending { dial_ownership, .. } = &mut self.connection {
            *dial_ownership = DialOwnership::Idle;
        }
    }

    fn release_external_connection(
        &mut self,
        reservation_id: ReservationId,
    ) -> ExternalConnectionRelease {
        if !self.external_reservations.remove(&reservation_id)
            || !self.external_reservations.is_empty()
        {
            return ExternalConnectionRelease::None;
        }
        match &mut self.connection {
            PeerConnectionState::Pending { queue, .. }
                if queue.is_empty() && self.pending_join_topics.is_empty() =>
            {
                ExternalConnectionRelease::Remove
            }
            PeerConnectionState::Pending { dial_ownership, .. } => {
                *dial_ownership = DialOwnership::Actor;
                ExternalConnectionRelease::Retry
            }
            PeerConnectionState::Active { .. } => ExternalConnectionRelease::None,
        }
    }

    fn preserve_external_reservation_after_disconnect(&mut self) -> bool {
        if self.external_reservations.is_empty() {
            return false;
        }
        self.connection = PeerConnectionState::default();
        true
    }

    fn connection_closed(&mut self, conn_id: ConnId) -> PeerConnectionClose {
        match &mut self.connection {
            PeerConnectionState::Active { active_conn_id, .. } if *active_conn_id == conn_id => {
                PeerConnectionClose::Active
            }
            PeerConnectionState::Active { other_conns, .. } => {
                other_conns.retain(|other| *other != conn_id);
                PeerConnectionClose::Other {
                    remaining_connections: other_conns.len() + 1,
                }
            }
            PeerConnectionState::Pending { .. } => PeerConnectionClose::AlreadyDisconnected,
        }
    }

    fn admit_conn(
        &mut self,
        send_tx: mpsc::Sender<ProtoMessage>,
        conn_id: ConnId,
        principal: PublicKey,
    ) -> PeerConnectionAdmission {
        match &mut self.connection {
            PeerConnectionState::Pending { queue, .. } => {
                let queue = std::mem::take(queue);
                self.connection = PeerConnectionState::Active {
                    principal,
                    active_send_tx: send_tx,
                    active_conn_id: conn_id,
                    other_conns: Vec::new(),
                };
                PeerConnectionAdmission::Activate { queue }
            }
            PeerConnectionState::Active {
                active_send_tx,
                active_conn_id,
                other_conns,
                ..
            } => {
                if *active_conn_id == conn_id {
                    return PeerConnectionAdmission::AlreadyActive;
                }
                // A fully authenticated replacement must not wait for a stale
                // connection to time out after the remote process restarts.
                // Its predecessor may still carry the remote writer's frames.
                other_conns.push(*active_conn_id);
                *active_send_tx = send_tx;
                *active_conn_id = conn_id;
                PeerConnectionAdmission::Activate { queue: Vec::new() }
            }
        }
    }
}

impl Default for PeerConnectionState {
    fn default() -> Self {
        Self::Pending {
            queue: Vec::new(),
            dial_ownership: DialOwnership::Idle,
        }
    }
}

#[derive(Debug)]
struct TopicState {
    neighbors: BTreeMap<EndpointId, Neighbor>,
    event_sender: broadcast::Sender<Event>,
    /// Keys identifying command receivers in [`Actor::command_rx`].
    ///
    /// This represents the receiver side of gossip's publish public API.
    command_rx_keys: HashSet<stream_group::Key>,
}

impl Default for TopicState {
    fn default() -> Self {
        let (event_sender, _) = broadcast::channel(TOPIC_EVENT_CAP);
        Self {
            neighbors: Default::default(),
            command_rx_keys: Default::default(),
            event_sender,
        }
    }
}

impl TopicState {
    /// Check if the topic still has any publisher or subscriber.
    fn still_needed(&self) -> bool {
        // Keep topic alive if either senders or receivers exist.
        // Using || prevents topic closure when senders are dropped while receivers listen.
        !self.command_rx_keys.is_empty() || self.event_sender.receiver_count() > 0
    }

    #[cfg(test)]
    fn joined(&self) -> bool {
        !self.neighbors.is_empty()
    }
}

/// Whether a connection is initiated by us (Dial) or by the remote peer (Accept)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnOrigin {
    Accept,
    Dial,
}

fn preferred_connection_origin(local_id: EndpointId, peer_id: EndpointId) -> ConnOrigin {
    if local_id < peer_id {
        ConnOrigin::Dial
    } else {
        ConnOrigin::Accept
    }
}

fn connection_supersedes_actor_dial(
    local_id: EndpointId,
    peer_id: EndpointId,
    origin: ConnOrigin,
) -> bool {
    origin == ConnOrigin::Dial || preferred_connection_origin(local_id, peer_id) == origin
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta, from_sources, std_sources)]
#[non_exhaustive]
enum ConnectionLoopError {
    #[error(transparent)]
    Write {
        source: self::util::WriteError,
    },
    #[error(transparent)]
    Read {
        source: self::util::ReadError,
    },
    #[error(transparent)]
    Connection {
        #[error(std_err)]
        source: iroh::endpoint::ConnectionError,
    },
    ActorDropped {},
}

impl<T> From<mpsc::error::SendError<T>> for ConnectionLoopError {
    fn from(_value: mpsc::error::SendError<T>) -> Self {
        e!(ConnectionLoopError::ActorDropped)
    }
}

async fn connection_loop(
    from: PublicKey,
    conn: Connection,
    origin: ConnOrigin,
    send_rx: mpsc::Receiver<ProtoMessage>,
    in_event_tx: mpsc::Sender<ConnectionMessage>,
    max_message_size: usize,
    queue: Vec<ProtoMessage>,
) -> Result<(), ConnectionLoopError> {
    debug!(?origin, "connection established");

    let mut send_loop = SendLoop::new(conn.clone(), send_rx, max_message_size);
    let mut recv_loop = RecvLoop::new(from, conn, in_event_tx, max_message_size);

    let send_fut = send_loop.run(queue).instrument(error_span!("send"));
    let recv_fut = recv_loop.run().instrument(error_span!("recv"));
    tokio::pin!(recv_fut);

    tokio::select! {
        biased;
        res = send_fut => {
            res?;
            // Replacing our writer does not retire the peer's writer. Keep
            // receiving until a physical failure or explicit peer retirement.
            recv_fut.await?;
        }
        res = &mut recv_fut => {
            res?;
        }
    }
    Ok(())
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
struct AddrInfo {
    relay_url: Option<RelayUrl>,
    direct_addresses: BTreeSet<SocketAddr>,
}

impl From<EndpointAddr> for AddrInfo {
    fn from(endpoint_addr: EndpointAddr) -> Self {
        Self {
            relay_url: endpoint_addr.relay_urls().next().cloned(),
            direct_addresses: endpoint_addr.ip_addrs().cloned().collect(),
        }
    }
}

fn encode_peer_data(info: &AddrInfo) -> PeerData {
    let bytes = postcard::to_stdvec(info).expect("serializing AddrInfo may not fail");
    PeerData::new(bytes)
}

fn decode_peer_data(peer_data: &PeerData) -> Result<AddrInfo, postcard::Error> {
    let bytes = peer_data.as_bytes();
    if bytes.is_empty() {
        return Ok(AddrInfo::default());
    }
    let info = postcard::from_bytes(bytes)?;
    Ok(info)
}

async fn topic_subscriber_loop(
    sender: irpc::channel::mpsc::Sender<Event>,
    mut topic_events: broadcast::Receiver<Event>,
) {
    loop {
        tokio::select! {
           biased;
           msg = topic_events.recv() => {
               let event = match msg {
                   Err(broadcast::error::RecvError::Closed) => break,
                   Err(broadcast::error::RecvError::Lagged(_)) => Event::Lagged,
                   Ok(event) => event,
               };
               if sender.send(event).await.is_err() {
                   break;
               }
           }
           _ = sender.closed() => break,
        }
    }
}

/// A stream of commands for a gossip subscription.
type BoxedCommandReceiver =
    n0_future::stream::Boxed<Result<Command, irpc::channel::mpsc::RecvError>>;

#[derive(derive_more::Debug)]
struct TopicCommandStream {
    topic_id: TopicId,
    #[debug("CommandStream")]
    stream: BoxedCommandReceiver,
    closed: bool,
}

impl TopicCommandStream {
    fn new(topic_id: TopicId, stream: BoxedCommandReceiver) -> Self {
        Self {
            topic_id,
            stream,
            closed: false,
        }
    }
}

impl Stream for TopicCommandStream {
    type Item = (TopicId, Option<Command>);
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.closed {
            return Poll::Ready(None);
        }
        match Pin::new(&mut self.stream).poll_next(cx) {
            Poll::Ready(Some(Ok(item))) => Poll::Ready(Some((self.topic_id, Some(item)))),
            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                self.closed = true;
                Poll::Ready(Some((self.topic_id, None)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug)]
struct Dialer {
    endpoint: Endpoint,
    pending: JoinSet<(EndpointId, Option<Result<AuthenticatedConnection, Error>>)>,
    authenticator: Option<Arc<dyn ConnectionAuthenticator>>,
    pending_dials: HashMap<EndpointId, CancellationToken>,
    connections: ConnectionRegistry,
}

impl Dialer {
    /// Create a new dialer for a [`Endpoint`]
    fn new(
        endpoint: Endpoint,
        authenticator: Option<Arc<dyn ConnectionAuthenticator>>,
        connections: ConnectionRegistry,
    ) -> Self {
        Self {
            endpoint,
            authenticator,
            connections,
            pending: Default::default(),
            pending_dials: Default::default(),
        }
    }

    /// Starts to dial a endpoint by [`EndpointId`].
    fn queue_dial(&mut self, endpoint_id: EndpointId, alpn: Bytes) {
        if self.is_pending(endpoint_id) {
            return;
        }
        let cancel = CancellationToken::new();
        self.pending_dials.insert(endpoint_id, cancel.clone());
        let endpoint = self.endpoint.clone();
        let authenticator = self.authenticator.clone();
        let connections = self.connections.clone();
        self.pending.spawn(
            async move {
                let res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    res = async {
                        let conn = endpoint.connect(endpoint_id, &alpn).await?;
                        connections.authenticate(conn, authenticator.as_deref()).await
                    } => Some(res),
                };
                (endpoint_id, res)
            }
            .instrument(tracing::Span::current()),
        );
    }

    /// Checks if a endpoint is currently being dialed.
    fn is_pending(&self, endpoint: EndpointId) -> bool {
        self.pending_dials.contains_key(&endpoint)
    }

    /// Cancels an actor-owned dial when a connection for the same peer is supplied externally.
    ///
    /// Keep the token in `pending_dials` until `next_conn` reaps the task. This both keeps the
    /// dialer branch enabled and lets cancellation override a completed-but-unconsumed result.
    fn cancel_dial(&mut self, endpoint_id: EndpointId) {
        if let Some(cancel) = self.pending_dials.get(&endpoint_id) {
            cancel.cancel();
        }
    }

    /// Waits for the next dial operation to complete.
    /// `None` means the actor-owned dial was cancelled by an external reservation.
    async fn next_conn(&mut self) -> (EndpointId, Option<Result<AuthenticatedConnection, Error>>) {
        match self.pending_dials.is_empty() {
            false => {
                let (endpoint_id, res) = loop {
                    match self.pending.join_next().await {
                        Some(Ok((endpoint_id, res))) => {
                            let was_cancelled = self
                                .pending_dials
                                .remove(&endpoint_id)
                                .is_some_and(|cancel| cancel.is_cancelled());
                            let res = if was_cancelled { None } else { res };
                            break (endpoint_id, res);
                        }
                        Some(Err(e)) => {
                            error!("next conn error: {:?}", e);
                        }
                        None => {
                            error!("no more pending conns available");
                            std::future::pending().await
                        }
                    }
                };

                (endpoint_id, res)
            }
            true => std::future::pending().await,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use futures_concurrency::future::TryJoin;
    use iroh::{
        address_lookup::memory::MemoryLookup,
        endpoint::{presets, BindError},
        protocol::Router,
        tls::CaTlsConfig,
        RelayMap, RelayMode, SecretKey,
    };
    use n0_error::{AnyError, Result, StdResultExt};
    use n0_tracing_test::traced_test;
    use rand::{CryptoRng, RngExt};
    use tokio::{spawn, time::timeout};
    use tokio_util::sync::CancellationToken;
    use tracing::{info, instrument};

    use super::*;
    use crate::api::{ApiError, GossipReceiver, GossipSender};

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    mod shutdown;

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    mod disconnect;

    fn tls_neighbor(endpoint_id: EndpointId) -> Neighbor {
        Neighbor {
            endpoint_id,
            principal: endpoint_id,
        }
    }

    fn test_proto_message() -> ProtoMessage {
        let me = SecretKey::from_bytes(&[1u8; 32]).public();
        let peer = SecretKey::from_bytes(&[2u8; 32]).public();
        let topic = TopicId::from_bytes([3u8; 32]);
        let mut state = proto::State::new(
            me,
            PeerData::default(),
            proto::Config::default(),
            rand::rngs::ChaCha12Rng::seed_from_u64(4),
        );

        let message = state
            .handle(
                InEvent::Command(topic, ProtoCommand::Join(vec![peer])),
                Instant::now(),
                None,
            )
            .find_map(|event| match event {
                OutEvent::SendMessage(target, message) if target == peer => Some(message),
                _ => None,
            })
            .expect("joining a bootstrap peer should emit a protocol message");
        message
    }

    #[tokio::test]
    async fn peer_state_requeues_message_after_active_sender_closes() {
        let (active_send_tx, active_send_rx) = mpsc::channel(1);
        drop(active_send_rx);
        let mut state = PeerState {
            external_reservations: HashSet::new(),
            pending_join_topics: BTreeSet::new(),
            connection: PeerConnectionState::Active {
                principal: SecretKey::from_bytes(&[2u8; 32]).public(),
                active_send_tx,
                active_conn_id: 7,
                other_conns: Vec::new(),
            },
        };

        let outcome = state.send_or_queue(test_proto_message());

        assert_eq!(outcome, PeerSendOutcome::ReconnectQueued { retired_connections: vec![7] });
        let PeerConnectionState::Pending { queue, .. } = state.connection else {
            panic!("a closed active sender must transition back to pending");
        };
        assert_eq!(
            queue.len(),
            1,
            "the failed protocol message must be retained"
        );
    }

    #[tokio::test]
    async fn peer_state_retries_after_dial_failure_without_losing_queue() {
        let mut state = PeerState::default();

        assert_eq!(
            state.send_or_queue(test_proto_message()),
            PeerSendOutcome::DialQueued,
        );
        assert!(state.dial_failed(), "pending dial failure must be handled");
        assert_eq!(
            state.send_or_queue(test_proto_message()),
            PeerSendOutcome::DialQueued,
            "the next protocol intent must retry after addressing becomes available",
        );

        let PeerConnectionState::Pending {
            queue,
            dial_ownership,
        } = state.connection
        else {
            panic!("a failed dial must remain pending until a connection succeeds");
        };
        assert_eq!(
            queue.len(),
            2,
            "dial failure must not discard queued messages"
        );
        assert_eq!(
            dial_ownership,
            DialOwnership::Actor,
            "the retry must own the new dial attempt"
        );
    }

    #[tokio::test]
    async fn peer_state_releases_unconsumed_external_reservation_to_actor_dial() {
        let mut state = PeerState::default();
        assert_eq!(
            state.send_or_queue(test_proto_message()),
            PeerSendOutcome::DialQueued
        );

        state.reserve_external_connection(ReservationId(0));
        assert!(matches!(
            state.release_external_connection(ReservationId(0)),
            ExternalConnectionRelease::Retry
        ));
        let PeerConnectionState::Pending {
            queue,
            dial_ownership,
        } = state.connection
        else {
            panic!("an unconsumed reservation must restore the pending actor dial");
        };
        assert_eq!(queue.len(), 1);
        assert_eq!(dial_ownership, DialOwnership::Actor);
    }

    #[test]
    fn preferred_connection_origin_selects_the_same_physical_dial_on_both_peers() {
        let first = SecretKey::from_bytes(&[11u8; 32]).public();
        let second = SecretKey::from_bytes(&[12u8; 32]).public();
        let (lower, higher) = if first < second {
            (first, second)
        } else {
            (second, first)
        };

        assert_eq!(preferred_connection_origin(lower, higher), ConnOrigin::Dial);
        assert_eq!(
            preferred_connection_origin(higher, lower),
            ConnOrigin::Accept
        );
    }

    #[test]
    fn non_preferred_incoming_connection_keeps_preferred_actor_dial_alive() {
        let first = SecretKey::from_bytes(&[11u8; 32]).public();
        let second = SecretKey::from_bytes(&[12u8; 32]).public();
        let (lower, higher) = if first < second {
            (first, second)
        } else {
            (second, first)
        };

        assert!(!connection_supersedes_actor_dial(
            lower,
            higher,
            ConnOrigin::Accept
        ));
        assert!(connection_supersedes_actor_dial(
            higher,
            lower,
            ConnOrigin::Accept
        ));
        assert!(connection_supersedes_actor_dial(
            higher,
            lower,
            ConnOrigin::Dial
        ));
    }

    #[test]
    fn peer_state_accepts_new_generation_and_retains_previous_readers() {
        let (active_send_tx, _active_send_rx) = mpsc::channel(1);
        let principal = SecretKey::from_bytes(&[2u8; 32]).public();
        let mut state = PeerState {
            external_reservations: HashSet::new(),
            pending_join_topics: BTreeSet::new(),
            connection: PeerConnectionState::Active {
                principal,
                active_send_tx,
                active_conn_id: 7,
                other_conns: Vec::new(),
            },
        };
        for conn_id in [8, 9, 10] {
            let (send_tx, _send_rx) = mpsc::channel(1);
            assert!(matches!(
                state.admit_conn(send_tx, conn_id, principal),
                PeerConnectionAdmission::Activate { queue } if queue.is_empty()
            ));
            let (duplicate_send_tx, _duplicate_send_rx) = mpsc::channel(1);
            assert!(matches!(
                state.admit_conn(duplicate_send_tx, conn_id, principal),
                PeerConnectionAdmission::AlreadyActive
            ));
        }
        let PeerConnectionState::Active { active_conn_id, other_conns, .. } = state.connection else {
            panic!("the newest authenticated connection must remain active");
        };
        assert_eq!(active_conn_id, 10);
        assert_eq!(other_conns, [7, 8, 9]);
    }

    #[tokio::test]
    #[traced_test]
    async fn connection_loop_retains_reader_until_physical_retirement() -> Result {
        let rng = &mut rand::rngs::ChaCha12Rng::seed_from_u64(1);
        let (relay_map, relay_url, _guard) = iroh::test_utils::run_relay_server().await.unwrap();
        let ep1 = create_endpoint(rng, relay_map.clone(), None).await?;
        let ep2 = create_endpoint(rng, relay_map, None).await?;
        let ep2_id = ep2.id();

        let memory_lookup = MemoryLookup::new();
        memory_lookup.add_endpoint_info(EndpointAddr::new(ep2_id).with_relay_url(relay_url));
        ep1.address_lookup()?.add(memory_lookup);

        let accept_task = task::spawn(async move {
            let Some(incoming) = ep2.accept().await else {
                return;
            };
            let Ok(connecting) = incoming.accept() else {
                return;
            };
            let Ok(connection) = connecting.await else {
                return;
            };
            connection.closed().await;
        });

        let conn = ep1.connect(ep2_id, GOSSIP_ALPN).await?;
        let (send_tx, send_rx) = mpsc::channel::<ProtoMessage>(1);
        drop(send_tx);
        let (in_event_tx, _in_event_rx) = mpsc::channel(IN_EVENT_CAP);

        let mut connection_task = task::spawn(connection_loop(
            ep2_id,
            conn.clone(),
            ConnOrigin::Dial,
            send_rx,
            in_event_tx,
            1024,
            Vec::new(),
        ));
        assert!(
            timeout(Duration::from_millis(100), &mut connection_task).await.is_err(),
            "retiring only our writer must retain the remote writer's reader"
        );
        conn.close(0u32.into(), b"peer retired");
        timeout(Duration::from_secs(5), connection_task)
            .await
            .expect("physical retirement must reap the retained reader")
            .expect("connection task must not panic")?;
        accept_task.await.expect("remote connection should close");
        Ok(())
    }

    #[test]
    fn peer_state_connection_close_is_fenced_by_active_connection_id() {
        let (active_send_tx, _active_send_rx) = mpsc::channel(1);
        let mut state = PeerState {
            external_reservations: HashSet::new(),
            pending_join_topics: BTreeSet::new(),
            connection: PeerConnectionState::Active {
                principal: SecretKey::from_bytes(&[2u8; 32]).public(),
                active_send_tx,
                active_conn_id: 7,
                other_conns: vec![5],
            },
        };

        assert_eq!(
            state.connection_closed(5),
            PeerConnectionClose::Other {
                remaining_connections: 1,
            }
        );
        assert_eq!(
            state.connection_closed(7),
            PeerConnectionClose::Active,
            "only the current sender generation may clear active peer state"
        );
    }

    struct ManualActorLoop {
        actor: Actor,
        step: usize,
    }

    impl std::ops::Deref for ManualActorLoop {
        type Target = Actor;

        fn deref(&self) -> &Self::Target {
            &self.actor
        }
    }

    impl std::ops::DerefMut for ManualActorLoop {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.actor
        }
    }

    type EndpointHandle = tokio::task::JoinHandle<Result<()>>;

    impl ManualActorLoop {
        #[instrument(skip_all, fields(me = %actor.endpoint.id().fmt_short()))]
        async fn new(mut actor: Actor) -> Self {
            let _ = actor.setup();
            Self { actor, step: 0 }
        }

        #[instrument(skip_all, fields(me = %self.endpoint.id().fmt_short()))]
        async fn step(&mut self) -> bool {
            let ManualActorLoop { actor, step } = self;
            *step += 1;
            // ignore updates that change our published address. This gives us better control over
            // events since the endpoint it no longer emitting changes
            let addr_update_stream = &mut n0_future::stream::pending();
            actor.event_loop(addr_update_stream, *step).await
        }

        async fn steps(&mut self, n: usize) {
            for _ in 0..n {
                self.step().await;
            }
        }

        async fn finish(mut self) {
            while self.step().await {}
            self.actor.shutdown_tasks().await;
        }
    }

    impl Gossip {
        /// Creates a testing gossip instance and its actor without spawning it.
        ///
        /// This creates the endpoint and spawns the endpoint loop as well. The handle for the
        /// endpoing task is returned along the gossip instance and actor. Since the actor is not
        /// actually spawned as [`Builder::spawn`] would, its caller owns and drives the
        /// actor until [`ManualActorLoop::finish`]; no dummy task is spawned.
        async fn t_new_with_actor(
            rng: &mut rand::rngs::ChaCha12Rng,
            config: proto::Config,
            relay_map: RelayMap,
            cancel: &CancellationToken,
        ) -> Result<(Self, Actor, EndpointHandle), BindError> {
            let endpoint = create_endpoint(rng, relay_map, None).await?;
            let metrics = Arc::new(Metrics::default());
            let address_lookup = GossipAddressLookup::default();
            endpoint
                .address_lookup()
                .expect("endpoint is not closed")
                .add(address_lookup.clone());

            let (actor, to_actor_tx, conn_tx) = Actor::new(
                endpoint,
                config,
                metrics.clone(),
                None,
                address_lookup,
                None,
            );
            let max_message_size = actor.state.max_message_size();

            let gossip = Self {
                inner: Inner {
                    api: GossipApi::local(to_actor_tx),
                    local_tx: conn_tx,
                    authenticator: None,
                    connections: actor.connections.clone(),
                    next_reservation_id: AtomicU64::new(0),
                    shutdown: Mutex::new(GossipShutdown::Complete(
                        super::shutdown::ShutdownOutcome::ActorDropped,
                    )),
                    actor: Arc::new(Mutex::new(None)),
                    max_message_size,
                    metrics,
                }
                .into(),
            };

            let endpoint_task = task::spawn(endpoint_loop(
                actor.endpoint.clone(),
                gossip.clone(),
                cancel.child_token(),
            ));

            Ok((gossip, actor, endpoint_task))
        }

        /// Crates a new testing gossip instance with the normal actor loop.
        async fn t_new(
            rng: &mut rand::rngs::ChaCha12Rng,
            config: proto::Config,
            relay_map: RelayMap,
            cancel: &CancellationToken,
        ) -> Result<(Self, Endpoint, EndpointHandle), BindError> {
            let (g, actor, ep_handle) =
                Gossip::t_new_with_actor(rng, config, relay_map, cancel).await?;
            let ep = actor.endpoint.clone();
            let me = ep.id().fmt_short();
            *g.inner.actor.lock().await = Some(actor);
            let actor_handle = task::spawn(
                Actor::run(g.inner.actor.clone()).instrument(tracing::error_span!("gossip", %me)),
            );
            *g.inner.shutdown.lock().await =
                GossipShutdown::Running(AbortOnDropHandle::new(actor_handle));
            Ok((g, ep, ep_handle))
        }
    }

    pub(crate) async fn create_endpoint(
        rng: &mut rand::rngs::ChaCha12Rng,
        relay_map: RelayMap,
        memory_lookup: Option<MemoryLookup>,
    ) -> Result<Endpoint, BindError> {
        let ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map))
            .secret_key(SecretKey::from_bytes(&rng.random()))
            .alpns(vec![GOSSIP_ALPN.to_vec()])
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await?;

        if let Some(memory_lookup) = memory_lookup {
            ep.address_lookup()
                .expect("endpoint is not closed")
                .add(memory_lookup);
        }
        ep.online().await;
        Ok(ep)
    }

    async fn endpoint_loop(
        endpoint: Endpoint,
        gossip: Gossip,
        cancel: CancellationToken,
    ) -> Result<()> {
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                incoming = endpoint.accept() => match incoming {
                    None => break,
                    Some(incoming) => {
                        let connecting = match incoming.accept() {
                            Ok(connecting) => connecting,
                            Err(err) => {
                                warn!("incoming connection failed: {err:#}");
                                // we can carry on in these cases:
                                // this can be caused by retransmitted datagrams
                                continue;
                            }
                        };
                        let connection = connecting
                            .await
                            .std_context("await incoming connection")?;
                        gossip.handle_connection(connection).await?
                    }
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn gossip_net_smoke() {
        let mut rng = rand::rngs::ChaCha12Rng::seed_from_u64(1);
        let (relay_map, relay_url, _guard) = iroh::test_utils::run_relay_server().await.unwrap();

        let memory_lookup = MemoryLookup::new();

        let ep1 = create_endpoint(&mut rng, relay_map.clone(), Some(memory_lookup.clone()))
            .await
            .unwrap();
        let ep2 = create_endpoint(&mut rng, relay_map.clone(), Some(memory_lookup.clone()))
            .await
            .unwrap();
        let ep3 = create_endpoint(&mut rng, relay_map.clone(), Some(memory_lookup.clone()))
            .await
            .unwrap();

        let go1 = Gossip::builder().spawn(ep1.clone());
        let go2 = Gossip::builder().spawn(ep2.clone());
        let go3 = Gossip::builder().spawn(ep3.clone());
        debug!("peer1 {:?}", ep1.id());
        debug!("peer2 {:?}", ep2.id());
        debug!("peer3 {:?}", ep3.id());
        let pi1 = ep1.id();
        let pi2 = ep2.id();

        let cancel = CancellationToken::new();
        let tasks = [
            spawn(endpoint_loop(ep1.clone(), go1.clone(), cancel.clone())),
            spawn(endpoint_loop(ep2.clone(), go2.clone(), cancel.clone())),
            spawn(endpoint_loop(ep3.clone(), go3.clone(), cancel.clone())),
        ];

        debug!("----- adding peers  ----- ");
        let topic: TopicId = blake3::hash(b"foobar").into();

        let addr1 = EndpointAddr::new(pi1).with_relay_url(relay_url.clone());
        let addr2 = EndpointAddr::new(pi2).with_relay_url(relay_url);
        memory_lookup.add_endpoint_info(addr1.clone());
        memory_lookup.add_endpoint_info(addr2.clone());

        debug!("----- joining  ----- ");
        // join the topics and wait for the connection to succeed
        let [sub1, mut sub2, mut sub3] = [
            go1.subscribe_and_join(topic, vec![]),
            go2.subscribe_and_join(topic, vec![pi1]),
            go3.subscribe_and_join(topic, vec![pi2]),
        ]
        .try_join()
        .await
        .unwrap();

        let (sink1, _stream1) = sub1.split();

        let len = 2;

        // publish messages on endpoint1
        let pub1 = spawn(async move {
            for i in 0..len {
                let message = format!("hi{i}");
                info!("go1 broadcast: {message:?}");
                sink1.broadcast(message.into_bytes().into()).await.unwrap();
                tokio::time::sleep(Duration::from_micros(1)).await;
            }
        });

        // wait for messages on endpoint2
        let sub2 = spawn(async move {
            let mut recv = vec![];
            loop {
                let ev = sub2.next().await.unwrap().unwrap();
                info!("go2 event: {ev:?}");
                if let Event::Received(msg) = ev {
                    recv.push(msg.content);
                }
                if recv.len() == len {
                    return recv;
                }
            }
        });

        // wait for messages on endpoint3
        let sub3 = spawn(async move {
            let mut recv = vec![];
            loop {
                let ev = sub3.next().await.unwrap().unwrap();
                info!("go3 event: {ev:?}");
                if let Event::Received(msg) = ev {
                    recv.push(msg.content);
                }
                if recv.len() == len {
                    return recv;
                }
            }
        });

        timeout(Duration::from_secs(10), pub1)
            .await
            .unwrap()
            .unwrap();
        let recv2 = timeout(Duration::from_secs(10), sub2)
            .await
            .unwrap()
            .unwrap();
        let recv3 = timeout(Duration::from_secs(10), sub3)
            .await
            .unwrap()
            .unwrap();

        // We assert the received messages, but not their order.
        // While commonly they will be received in-order, for go3 it may happen
        // that the second message arrives before the first one, because it managed to
        // forward-join go1 before the second message is published.
        let expected: HashSet<Bytes> = (0..len)
            .map(|i| Bytes::from(format!("hi{i}").into_bytes()))
            .collect();
        assert_eq!(HashSet::from_iter(recv2), expected);
        assert_eq!(HashSet::from_iter(recv3), expected);

        cancel.cancel();
        for t in tasks {
            timeout(Duration::from_secs(10), t)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    /// Test that when a gossip topic is no longer needed it's actually unsubscribed.
    ///
    /// This test will:
    /// - Create two endpoints, the first using manual event loop.
    /// - Subscribe both endpoints to the same topic. The first endpoint will subscribe twice and connect
    ///   to the second endpoint. The second endpoint will subscribe without bootstrap.
    /// - Ensure that the first endpoint removes the subscription iff all topic handles have been
    ///   dropped
    // NOTE: this is a regression test.
    #[tokio::test]
    #[traced_test]
    async fn subscription_cleanup() -> Result {
        let rng = &mut rand::rngs::ChaCha12Rng::seed_from_u64(1);
        let ct = CancellationToken::new();
        let (relay_map, relay_url, _guard) = iroh::test_utils::run_relay_server().await.unwrap();

        // create the first endpoint with a manual actor loop
        let (go1, actor, ep1_handle) =
            Gossip::t_new_with_actor(rng, Default::default(), relay_map.clone(), &ct).await?;
        let mut actor = ManualActorLoop::new(actor).await;

        // create the second endpoint with the usual actor loop
        let (go2, ep2, ep2_handle) = Gossip::t_new(rng, Default::default(), relay_map, &ct).await?;

        let endpoint_id1 = actor.endpoint.id();
        let endpoint_id2 = ep2.id();
        tracing::info!(
            endpoint_1 = %endpoint_id1.fmt_short(),
            endpoint_2 = %endpoint_id2.fmt_short(),
            "endpoints ready"
        );

        let topic: TopicId = blake3::hash(b"subscription_cleanup").into();
        tracing::info!(%topic, "joining");

        // create the tasks for each gossip instance:
        // - second endpoint subscribes once without bootstrap and listens to events
        // - first endpoint subscribes twice with the second endpoint as bootstrap. This is done on command
        //   from the main task (this)

        // second endpoint
        let ct2 = ct.clone();
        let go2_task = async move {
            let (_pub_tx, mut sub_rx) = go2.subscribe_and_join(topic, vec![]).await?.split();

            let subscribe_fut = async {
                while let Some(ev) = sub_rx.try_next().await? {
                    match ev {
                        Event::Lagged => tracing::debug!("missed some messages :("),
                        Event::Received(_) => unreachable!("test does not send messages"),
                        other => tracing::debug!(?other, "gs event"),
                    }
                }

                tracing::debug!("subscribe stream ended");
                Ok::<_, AnyError>(())
            };

            tokio::select! {
                _ = ct2.cancelled() => Ok(()),
                res = subscribe_fut => res,
            }
        }
        .instrument(tracing::debug_span!("endpoint_2", %endpoint_id2));
        let go2_handle = task::spawn(go2_task);

        // first endpoint
        let addr2 = EndpointAddr::new(endpoint_id2).with_relay_url(relay_url);
        let memory_lookup = MemoryLookup::new();
        memory_lookup.add_endpoint_info(addr2);
        actor.endpoint.address_lookup()?.add(memory_lookup);
        // we use a channel to signal advancing steps to the task
        let (tx, mut rx) = mpsc::channel::<()>(1);
        let ct1 = ct.clone();
        let go1_task = async move {
            // first subscribe is done immediately
            tracing::info!("subscribing the first time");
            let sub_1a = go1.subscribe_and_join(topic, vec![endpoint_id2]).await?;

            // wait for signal to subscribe a second time
            rx.recv().await.expect("signal for second subscribe");
            tracing::info!("subscribing a second time");
            let sub_1b = go1.subscribe_and_join(topic, vec![endpoint_id2]).await?;
            drop(sub_1a);

            // wait for signal to drop the second handle as well
            rx.recv().await.expect("signal for second subscribe");
            tracing::info!("dropping all handles");
            drop(sub_1b);

            // wait for cancellation
            ct1.cancelled().await;
            drop(go1);

            Ok::<_, AnyError>(())
        }
        .instrument(tracing::debug_span!("endpoint_1", %endpoint_id1));
        let go1_handle = task::spawn(go1_task);

        // advance and check that the topic is now subscribed
        actor.steps(3).await; // handle our subscribe;
                              // get peer connection;
                              // receive the other peer's information for a NeighborUp
        let state = actor.topics.get(&topic).expect("get registered topic");
        assert!(state.joined());

        // signal the second subscribe, we should remain subscribed
        tx.send(())
            .await
            .std_context("signal additional subscribe")?;
        actor.steps(3).await; // subscribe; first receiver gone; first sender gone
        let state = actor.topics.get(&topic).expect("get registered topic");
        assert!(state.joined());

        // signal to drop the second handle, the topic should no longer be subscribed
        tx.send(()).await.std_context("signal drop handles")?;
        actor.steps(2).await; // second receiver gone; second sender gone
        assert!(!actor.topics.contains_key(&topic));

        // cleanup and ensure everything went as expected
        ct.cancel();
        let wait = Duration::from_secs(2);
        timeout(wait, ep1_handle)
            .await
            .std_context("wait endpoint1 task")?
            .std_context("join endpoint1 task")??;
        timeout(wait, ep2_handle)
            .await
            .std_context("wait endpoint2 task")?
            .std_context("join endpoint2 task")??;
        timeout(wait, go1_handle)
            .await
            .std_context("wait gossip1 task")?
            .std_context("join gossip1 task")??;
        timeout(wait, go2_handle)
            .await
            .std_context("wait gossip2 task")?
            .std_context("join gossip2 task")??;
        timeout(wait, actor.finish())
            .await
            .std_context("wait actor finish")?;

        Ok(())
    }

    /// Test that endpoints can reconnect to each other.
    ///
    /// This test will create two endpoints subscribed to the same topic. The second endpoint will
    /// unsubscribe and then resubscribe and connection between the endpoints should succeed both
    /// times.
    // NOTE: This is a regression test
    #[tokio::test]
    #[traced_test]
    async fn can_reconnect() -> Result {
        let rng = &mut rand::rngs::ChaCha12Rng::seed_from_u64(1);
        let ct = CancellationToken::new();
        let (relay_map, relay_url, _guard) = iroh::test_utils::run_relay_server().await.unwrap();

        let (go1, ep1, ep1_handle) =
            Gossip::t_new(rng, Default::default(), relay_map.clone(), &ct).await?;

        let (go2, ep2, ep2_handle) = Gossip::t_new(rng, Default::default(), relay_map, &ct).await?;

        let endpoint_id1 = ep1.id();
        let endpoint_id2 = ep2.id();
        tracing::info!(
            endpoint_1 = %endpoint_id1.fmt_short(),
            endpoint_2 = %endpoint_id2.fmt_short(),
            "endpoints ready"
        );

        let topic: TopicId = blake3::hash(b"can_reconnect").into();
        tracing::info!(%topic, "joining");

        let ct2 = ct.child_token();
        // channel used to signal the second gossip instance to advance the test
        let (tx, mut rx) = mpsc::channel::<()>(1);
        let addr1 = EndpointAddr::new(endpoint_id1).with_relay_url(relay_url.clone());
        let memory_lookup = MemoryLookup::new();
        memory_lookup.add_endpoint_info(addr1);
        ep2.address_lookup()?.add(memory_lookup.clone());
        let go2_task = async move {
            let mut sub = go2.subscribe(topic, Vec::new()).await?;
            sub.joined().await?;

            rx.recv().await.expect("signal to unsubscribe");
            tracing::info!("unsubscribing");
            drop(sub);

            rx.recv().await.expect("signal to subscribe again");
            tracing::info!("resubscribing");
            let mut sub = go2.subscribe(topic, vec![endpoint_id1]).await?;

            sub.joined().await?;
            tracing::info!("subscription successful!");

            ct2.cancelled().await;

            Ok::<_, ApiError>(())
        }
        .instrument(tracing::debug_span!("endpoint_2", %endpoint_id2));
        let go2_handle = task::spawn(go2_task);

        let addr2 = EndpointAddr::new(endpoint_id2).with_relay_url(relay_url);
        memory_lookup.add_endpoint_info(addr2);
        ep1.address_lookup()?.add(memory_lookup);

        let mut sub = go1.subscribe(topic, vec![endpoint_id2]).await?;
        // wait for subscribed notification
        sub.joined().await?;

        // signal endpoint_2 to unsubscribe
        tx.send(()).await.std_context("signal unsubscribe")?;

        // we should receive a Neighbor down event
        let conn_timeout = Duration::from_millis(500);
        let ev = timeout(conn_timeout, sub.try_next())
            .await
            .std_context("wait neighbor down")??;
        assert_eq!(ev, Some(Event::NeighborDown(tls_neighbor(endpoint_id2))));
        tracing::info!("endpoint 2 left");

        // signal endpoint_2 to subscribe again
        tx.send(()).await.std_context("signal resubscribe")?;

        let conn_timeout = Duration::from_millis(500);
        let ev = timeout(conn_timeout, sub.try_next())
            .await
            .std_context("wait neighbor up")??;
        assert_eq!(ev, Some(Event::NeighborUp(tls_neighbor(endpoint_id2))));
        tracing::info!("endpoint 2 rejoined!");

        // cleanup and ensure everything went as expected
        ct.cancel();
        let wait = Duration::from_secs(2);
        timeout(wait, ep1_handle)
            .await
            .std_context("wait endpoint1 task")?
            .std_context("join endpoint1 task")??;
        timeout(wait, ep2_handle)
            .await
            .std_context("wait endpoint2 task")?
            .std_context("join endpoint2 task")??;
        timeout(wait, go2_handle)
            .await
            .std_context("wait gossip2 task")?
            .std_context("join gossip2 task")??;

        Result::Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn can_die_and_reconnect() -> Result {
        /// Runs a future in a separate runtime on a separate thread, cancelling everything
        /// abruptly once `cancel` is invoked.
        fn run_in_thread<T: Send + 'static>(
            cancel: CancellationToken,
            fut: impl std::future::Future<Output = T> + Send + 'static,
        ) -> std::thread::JoinHandle<Option<T>> {
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move { cancel.run_until_cancelled(fut).await })
            })
        }

        /// Spawns a new endpoint and gossip instance.
        async fn spawn_gossip(
            secret_key: SecretKey,
            relay_map: RelayMap,
        ) -> Result<(Router, Gossip), BindError> {
            let ep = Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Custom(relay_map))
                .secret_key(secret_key)
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .bind()
                .await?;
            let gossip = Gossip::builder().spawn(ep.clone());
            let router = Router::builder(ep)
                .accept(GOSSIP_ALPN, gossip.clone())
                .spawn();
            Ok((router, gossip))
        }

        /// Spawns a gossip endpoint, and broadcasts a single message, then sleep until cancelled externally.
        async fn broadcast_once(
            secret_key: SecretKey,
            relay_map: RelayMap,
            bootstrap_addr: EndpointAddr,
            topic_id: TopicId,
            message: String,
        ) -> Result {
            let (router, gossip) = spawn_gossip(secret_key, relay_map).await?;
            info!(endpoint_id = %router.endpoint().id().fmt_short(), "broadcast endpoint spawned");
            let bootstrap = vec![bootstrap_addr.id];
            let memory_lookup = MemoryLookup::new();
            memory_lookup.add_endpoint_info(bootstrap_addr);
            router.endpoint().address_lookup()?.add(memory_lookup);
            let mut topic = gossip.subscribe_and_join(topic_id, bootstrap).await?;
            topic.broadcast(message.as_bytes().to_vec().into()).await?;
            std::future::pending::<()>().await;
            Ok(())
        }

        let (relay_map, _relay_url, _guard) = iroh::test_utils::run_relay_server().await.unwrap();
        let rng = &mut rand::rngs::ChaCha12Rng::seed_from_u64(1);
        let topic_id = TopicId::from_bytes(rng.random());

        // spawn a gossip endpoint, send the endpoint's address on addr_tx,
        // then wait to receive `count` messages, and terminate.
        let (addr_tx, addr_rx) = tokio::sync::oneshot::channel();
        let (msgs_recv_tx, mut msgs_recv_rx) = tokio::sync::mpsc::channel(3);
        let recv_task = tokio::task::spawn({
            let relay_map = relay_map.clone();
            let secret_key = SecretKey::from_bytes(&rng.random());
            async move {
                let (router, gossip) = spawn_gossip(secret_key, relay_map).await?;
                // wait for the relay to be set. iroh currently has issues when trying
                // to immediately reconnect with changed direct addresses, but when the
                // relay path is available it works.
                // See https://github.com/n0-computer/iroh/pull/3372
                router.endpoint().online().await;
                let addr = router.endpoint().addr();
                info!(endpoint_id = %addr.id.fmt_short(), "recv endpoint spawned");
                addr_tx.send(addr).unwrap();
                let mut topic = gossip.subscribe_and_join(topic_id, vec![]).await?;
                while let Some(event) = topic.try_next().await.unwrap() {
                    if let Event::Received(message) = event {
                        let message = std::str::from_utf8(&message.content)
                            .std_context("decode broadcast message")?
                            .to_string();
                        msgs_recv_tx
                            .send(message)
                            .await
                            .std_context("forward received message")?;
                    }
                }
                Ok::<_, AnyError>(())
            }
        });

        let endpoint0_addr = addr_rx.await.std_context("receive endpoint address")?;
        let max_wait = Duration::from_secs(5);

        // spawn a endpoint, send a message, and then abruptly terminate the endpoint ungracefully
        // after the message was received on our receiver endpoint.
        let cancel = CancellationToken::new();
        let secret = SecretKey::from_bytes(&rng.random());
        let join_handle_1 = run_in_thread(
            cancel.clone(),
            broadcast_once(
                secret.clone(),
                relay_map.clone(),
                endpoint0_addr.clone(),
                topic_id,
                "msg1".to_string(),
            ),
        );
        // assert that we received the message on the receiver endpoint.
        let msg = timeout(max_wait, msgs_recv_rx.recv())
            .await
            .std_context("wait for first broadcast")?
            .std_context("receiver dropped channel")?;
        assert_eq!(&msg, "msg1");
        info!("kill broadcast endpoint");
        cancel.cancel();

        // spawns the endpoint again with the same endpoint id, and send another message
        let cancel = CancellationToken::new();
        let join_handle_2 = run_in_thread(
            cancel.clone(),
            broadcast_once(
                secret.clone(),
                relay_map.clone(),
                endpoint0_addr.clone(),
                topic_id,
                "msg2".to_string(),
            ),
        );
        // assert that we received the message on the receiver endpoint.
        // this means that the reconnect with the same endpoint id worked.
        let msg = timeout(max_wait, msgs_recv_rx.recv())
            .await
            .std_context("wait for second broadcast")?
            .std_context("receiver dropped channel")?;
        assert_eq!(&msg, "msg2");
        info!("kill broadcast endpoint");
        cancel.cancel();

        info!("kill recv endpoint");
        recv_task.abort();
        assert!(join_handle_1.join().unwrap().is_none());
        assert!(join_handle_2.join().unwrap().is_none());

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn gossip_change_alpn() -> n0_error::Result<()> {
        let alpn = b"my-gossip-alpn";
        let topic_id = TopicId::from([0u8; 32]);

        let ep1 = Endpoint::bind(presets::Minimal).await?;
        let ep2 = Endpoint::bind(presets::Minimal).await?;
        let gossip1 = Gossip::builder().alpn(alpn).spawn(ep1.clone());
        let gossip2 = Gossip::builder().alpn(alpn).spawn(ep2.clone());
        let router1 = Router::builder(ep1).accept(alpn, gossip1.clone()).spawn();
        let router2 = Router::builder(ep2).accept(alpn, gossip2.clone()).spawn();

        let addr1 = router1.endpoint().addr();
        let id1 = addr1.id;
        let memory_lookup = MemoryLookup::new();
        memory_lookup.add_endpoint_info(addr1);
        router2.endpoint().address_lookup()?.add(memory_lookup);

        let mut topic1 = gossip1.subscribe(topic_id, vec![]).await?;
        let mut topic2 = gossip2.subscribe(topic_id, vec![id1]).await?;

        timeout(Duration::from_secs(3), topic1.joined())
            .await
            .std_context("wait topic1 join")??;
        timeout(Duration::from_secs(3), topic2.joined())
            .await
            .std_context("wait topic2 join")??;
        router1.shutdown().await.std_context("shutdown router1")?;
        router2.shutdown().await.std_context("shutdown router2")?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn gossip_rely_on_gossip_address_lookup() -> n0_error::Result<()> {
        let rng = &mut rand::rngs::ChaCha12Rng::seed_from_u64(1);

        async fn spawn(
            rng: &mut impl CryptoRng,
        ) -> n0_error::Result<(EndpointId, Router, Gossip, GossipSender, GossipReceiver)> {
            let topic_id = TopicId::from([0u8; 32]);
            let ep = Endpoint::builder(presets::Minimal)
                .secret_key(SecretKey::from_bytes(&rng.random()))
                .bind()
                .await?;
            let endpoint_id = ep.id();
            let gossip = Gossip::builder().spawn(ep.clone());
            let router = Router::builder(ep)
                .accept(GOSSIP_ALPN, gossip.clone())
                .spawn();
            let topic = gossip.subscribe(topic_id, vec![]).await?;
            let (sender, receiver) = topic.split();
            Ok((endpoint_id, router, gossip, sender, receiver))
        }

        // spawn 3 endpoints without relay or address lookup
        let (n1, r1, _g1, _tx1, mut rx1) = spawn(rng).await?;
        let (n2, r2, _g2, tx2, mut rx2) = spawn(rng).await?;
        let (n3, r3, _g3, tx3, mut rx3) = spawn(rng).await?;

        println!("endpoints {:?}", [n1, n2, n3]);

        // create a mem lookup that has only endpoint 1 addr info set
        let addr1 = r1.endpoint().addr();
        let lookup = MemoryLookup::new();
        lookup.add_endpoint_info(addr1);

        // add addr info of endpoint1 to endpoint2 and join endpoint1
        r2.endpoint().address_lookup()?.add(lookup.clone());
        tx2.join_peers(vec![n1]).await?;

        // await join endpoint2 -> nodde1
        timeout(Duration::from_secs(3), rx1.joined())
            .await
            .std_context("wait rx1 join")??;
        timeout(Duration::from_secs(3), rx2.joined())
            .await
            .std_context("wait rx2 join")??;

        // add addr info of endpoint1 to endpoint3 and join endpoint1
        r3.endpoint().address_lookup()?.add(lookup.clone());
        tx3.join_peers(vec![n1]).await?;

        // await join at endpoint3: n1 and n2
        // n2 only works because because we use gossip address lookup!
        let ev = timeout(Duration::from_secs(3), rx3.next())
            .await
            .std_context("wait rx3 first neighbor")?;
        assert!(matches!(ev, Some(Ok(Event::NeighborUp(_)))));
        let ev = timeout(Duration::from_secs(3), rx3.next())
            .await
            .std_context("wait rx3 second neighbor")?;
        assert!(matches!(ev, Some(Ok(Event::NeighborUp(_)))));

        assert_eq!(sorted(rx3.neighbors()), sorted([n1, n2]));

        let ev = timeout(Duration::from_secs(3), rx2.next())
            .await
            .std_context("wait rx2 neighbor")?;
        assert!(matches!(ev, Some(Ok(Event::NeighborUp(n))) if n.endpoint_id == n3));

        let ev = timeout(Duration::from_secs(3), rx1.next())
            .await
            .std_context("wait rx1 neighbor")?;
        assert!(matches!(ev, Some(Ok(Event::NeighborUp(n))) if n.endpoint_id == n3));

        tokio::try_join!(r1.shutdown(), r2.shutdown(), r3.shutdown())
            .std_context("shutdown routers")?;
        Ok(())
    }

    fn sorted<T: Ord>(input: impl IntoIterator<Item = T>) -> Vec<T> {
        let mut out: Vec<_> = input.into_iter().collect();
        out.sort();
        out
    }

    /// Test that dropping sender doesn't close topic while receiver is still listening.
    ///
    /// This is a common footgun: users split a GossipTopic, drop the sender early,
    /// and expect the receiver to keep working. With the bug (using && in still_needed),
    /// the topic closes immediately when sender is dropped.
    #[tokio::test]
    #[traced_test]
    async fn topic_stays_alive_after_sender_drop() -> n0_error::Result<()> {
        let topic_id = TopicId::from([99u8; 32]);

        let ep1 = Endpoint::bind(presets::Minimal).await?;
        let ep2 = Endpoint::bind(presets::Minimal).await?;
        let gossip1 = Gossip::builder().spawn(ep1.clone());
        let gossip2 = Gossip::builder().spawn(ep2.clone());
        let router1 = Router::builder(ep1)
            .accept(crate::ALPN, gossip1.clone())
            .spawn();
        let router2 = Router::builder(ep2)
            .accept(crate::ALPN, gossip2.clone())
            .spawn();

        let addr1 = router1.endpoint().addr();
        let id1 = addr1.id;
        let mem_lookup = MemoryLookup::new();
        mem_lookup.add_endpoint_info(addr1);
        router2.endpoint().address_lookup()?.add(mem_lookup);

        let topic1 = gossip1.subscribe(topic_id, vec![]).await?;
        let topic2 = gossip2.subscribe(topic_id, vec![id1]).await?;

        let (tx1, mut rx1) = topic1.split();
        let (tx2, mut rx2) = topic2.split();

        // Wait for mesh to form
        timeout(Duration::from_secs(3), rx1.joined())
            .await
            .std_context("wait rx1 join")??;
        timeout(Duration::from_secs(3), rx2.joined())
            .await
            .std_context("wait rx2 join")??;

        // Node 1 drops its sender - simulating the footgun where user drops sender early
        drop(tx1);

        // Node 2 sends a message - receiver on node 1 should still get it
        tx2.broadcast(b"hello from node2".to_vec().into()).await?;

        // Node 1's receiver should still work and receive the message
        let event = timeout(Duration::from_secs(3), rx1.next())
            .await
            .std_context("wait for message on rx1")?;

        match event {
            Some(Ok(Event::Received(msg))) => {
                assert_eq!(&msg.content[..], b"hello from node2");
            }
            other => panic!("expected Received event, got {:?}", other),
        }

        drop(tx2);
        drop(rx1);
        drop(rx2);
        router1.shutdown().await.std_context("shutdown router1")?;
        router2.shutdown().await.std_context("shutdown router2")?;
        Ok(())
    }
}
