//! DNS packet forwarder for remote resolvers
//!
//! This module provides a layer for forwarding DNS queries to upstream resolvers.
//! Multiple queries can be in flight concurrently.
//!
//! A list of Nord resolvers is shuffled when it changes.
//! Each query walks the list in order.
//! If sending fails or no response is received after the set timeout,
//! the next upstream resolver is tried.
//! A truncated response is retried over TCP against the same upstream.

use crate::{
    bind_tun::bind_to_tun,
    error::ForwardError,
    tcp_fallback::tcp_fallback,
    upstream::{UpstreamCursor, UpstreamList},
};
use pnet_packet::{
    dns::{DnsPacket, DnsQuery, MutableDnsPacket, Retcodes},
    FromPacket, Packet,
};
use rand::RngExt;
use std::{
    collections::{hash_map::Entry, HashMap},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use telio_utils::{sleep_until, telio_log_debug, telio_log_warn, Instant};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot, Mutex},
};

/// Maximum buffer size for response packet
const FORWARDER_BUFFER_SIZE: usize = 4096;
/// Channel size for forward messages
const CHANNEL_SIZE: usize = 256;

/// Send a result through the response channel
macro_rules! send_channel_response {
    ($tx:expr, $result:expr) => {
        if $tx.send($result).is_err() {
            telio_log_debug!("Response channel dropped");
        }
    };
}

/// DNS query forwarder bound to the tunnel interface
///
/// Forwards raw DNS queries to upstream resolvers.
/// Next upstream resolver is tried if sending fails or no response is received after `upstream_timeout`.
/// The query is given up after `query_timeout`.
#[derive(Clone, Debug)]
pub(crate) struct UdpForwarder {
    tx: mpsc::Sender<ForwardQuery>,
}

/// Upstream reply delivered by the forwarder loop to the caller
enum UpstreamReply {
    /// Response to return to the client as is
    Answer(Vec<u8>),
    /// Response with TC set, to be retried over TCP by the caller
    Truncated {
        /// Truncated response with the original ID restored
        reply: Vec<u8>,
        /// Upstream that sent the truncated response
        upstream: SocketAddr,
        /// Deadline of the TCP retry
        deadline: Instant,
    },
}

/// Internal message for forwarding a DNS query
struct ForwardQuery {
    /// Raw DNS packet bytes to forward
    query_bytes: Vec<u8>,
    /// Channel to send the response back to the caller
    respond_to: oneshot::Sender<Result<UpstreamReply, ForwardError>>,
}

/// In progress DNS query awaiting an upstream response
struct PendingQuery {
    /// Original request ID
    original_id: u16,
    /// Raw DNS packet bytes
    query_bytes: Vec<u8>,
    /// Failover cursor over the upstream list
    upstream_cursor: UpstreamCursor,
    /// Upstreams the query was sent to
    sent_to: Vec<SocketAddr>,
    /// Channel to send the response back to the caller
    respond_to: oneshot::Sender<Result<UpstreamReply, ForwardError>>,
    /// Instant when the current upstream times out
    upstream_deadline: Instant,
    /// Instant when the query is given up
    query_deadline: Instant,
}

/// Extract the 16-bit transaction ID of a DNS packet
pub(crate) fn get_dns_id(packet: &[u8]) -> Result<u16, ForwardError> {
    DnsPacket::new(packet)
        .map(|p| p.get_id())
        .ok_or(ForwardError::PacketTooShort)
}

/// True if the TC flag is set in the DNS header
pub(crate) fn is_truncated(packet: &[u8]) -> bool {
    DnsPacket::new(packet).is_some_and(|p| p.get_is_truncated() == 1)
}

fn first_question(packet: &DnsPacket) -> Option<DnsQuery> {
    packet.get_queries_iter().next().map(|q| q.from_packet())
}

/// True if `reply` can be an answer to the question of `query`
fn question_matches(query: &[u8], reply: &DnsPacket) -> bool {
    let asked = DnsPacket::new(query).and_then(|q| first_question(&q));
    match (asked, first_question(reply)) {
        (Some(asked), Some(echoed)) => {
            echoed.qname.eq_ignore_ascii_case(&asked.qname)
                && echoed.qtype == asked.qtype
                && echoed.qclass == asked.qclass
        }
        // Some servers leave the question out of truncated and error replies
        (Some(_), None) => {
            reply.get_is_truncated() == 1
                || !matches!(
                    reply.get_rcode(),
                    Retcodes::NoError | Retcodes::RecordNotExists
                )
        }
        // The client sent no readable question
        (None, _) => true,
    }
}

/// Overwrite the 16-bit transaction ID of a DNS packet
fn set_dns_id(packet: &mut [u8], id: u16) -> Result<(), ForwardError> {
    MutableDnsPacket::new(packet)
        .ok_or(ForwardError::PacketTooShort)?
        .set_id(id);
    Ok(())
}

/// Allocate a random unused internal DNS transaction ID, returns `None` if all IDs are in use
fn allocate_id(pending: &HashMap<u16, PendingQuery>) -> Option<u16> {
    let start: u16 = rand::rng().random();
    (0..=u16::MAX)
        .map(|offset| start.wrapping_add(offset))
        .find(|id| !pending.contains_key(id))
}

fn upstream_deadline(upstream_timeout: Duration, query_deadline: Instant) -> Instant {
    (Instant::now() + upstream_timeout).min(query_deadline)
}

impl UdpForwarder {
    /// Create a new DNS forwarder
    pub(crate) async fn new(
        upstreams: Arc<Mutex<UpstreamList>>,
        upstream_timeout: Duration,
        query_timeout: Duration,
    ) -> Result<Self, ForwardError> {
        let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);

        bind_to_tun(&socket)?;

        let (tx, rx) = mpsc::channel(CHANNEL_SIZE);

        tokio::spawn(Self::run(
            socket,
            rx,
            upstreams,
            upstream_timeout,
            query_timeout,
        ));

        Ok(UdpForwarder { tx })
    }

    /// Forward a DNS query to the configured upstream resolver
    pub(crate) async fn query(&self, request: &[u8]) -> Result<Vec<u8>, ForwardError> {
        let (respond_to, recv) = oneshot::channel();
        let msg = ForwardQuery {
            query_bytes: request.to_vec(),
            respond_to,
        };

        self.tx
            .send(msg)
            .await
            .map_err(|_| ForwardError::ChannelClosed)?;

        match recv.await.map_err(|_| ForwardError::ChannelClosed)?? {
            UpstreamReply::Answer(response) => Ok(response),
            UpstreamReply::Truncated {
                reply,
                upstream,
                deadline,
            } => Ok(tcp_fallback(upstream, request, deadline)
                .await
                .unwrap_or_else(|e| {
                    telio_log_debug!("TCP fallback to {upstream} failed: {e}");
                    reply
                })),
        }
    }

    /// Main async loop that forwards incoming requests
    async fn run(
        socket: Arc<UdpSocket>,
        mut rx: mpsc::Receiver<ForwardQuery>,
        upstreams: Arc<Mutex<UpstreamList>>,
        upstream_timeout: Duration,
        query_timeout: Duration,
    ) {
        telio_log_debug!("Forwarder starting");
        let mut recv_buf = vec![0u8; FORWARDER_BUFFER_SIZE];
        let mut pending: HashMap<u16, PendingQuery> = HashMap::new();

        loop {
            let deadline = Self::next_deadline(&pending);

            tokio::select! {
                // handle query to forward
                msg = rx.recv() => {
                    match msg {
                        Some(forward_msg) => {
                            Self::handle_new_query(
                                &socket,
                                forward_msg,
                                &upstreams,
                                upstream_timeout,
                                query_timeout,
                                &mut pending,
                            ).await;
                        }
                        None => {
                            telio_log_debug!("Forwarder channel dropped");
                            break;
                        },
                    }
                }
                // handle response from upstream
                result = socket.recv_from(&mut recv_buf) => {
                    match result {
                        Ok((n, src)) => {
                            // validate the src address
                            if !upstreams.lock().await.addrs().contains(&src) {
                                telio_log_debug!("Received DNS response from unknown source: {src}, ignoring");
                                continue;
                            }

                            match recv_buf.get_mut(..n) {
                                Some(response_bytes) => {
                                    Self::handle_response(response_bytes, src, upstream_timeout, &mut pending);
                                }
                                None =>  {
                                    telio_log_debug!("Failed to receive from upstream resolver, size overflow: {n}");
                                }
                            }
                        }
                        Err(e) => {
                            telio_log_warn!("Failed to receive from upstream resolver: {e}");
                        }
                    }
                }
                // handle timeouts
                _ = async {
                    match deadline {
                        Some(dl) => sleep_until(dl).await,
                        None => std::future::pending().await,
                    }
                } => {
                    Self::handle_timeouts(
                        &socket,
                        &upstreams,
                        upstream_timeout,
                        &mut pending,
                    ).await;
                }
            }
        }

        for (_, entry) in pending.drain() {
            send_channel_response!(entry.respond_to, Err(ForwardError::ChannelClosed));
        }

        telio_log_debug!("Forwarder exiting");
    }

    /// Return the earliest deadline
    fn next_deadline(pending: &HashMap<u16, PendingQuery>) -> Option<Instant> {
        pending.values().map(|e| e.upstream_deadline).min()
    }

    /// Handle new query
    async fn handle_new_query(
        socket: &UdpSocket,
        msg: ForwardQuery,
        upstreams: &Arc<Mutex<UpstreamList>>,
        upstream_timeout: Duration,
        query_timeout: Duration,
        pending: &mut HashMap<u16, PendingQuery>,
    ) {
        let (original_id, internal_id, rewritten_bytes) =
            match Self::prepare_new_query(&msg.query_bytes, pending).await {
                Ok(r) => r,
                Err(e) => {
                    send_channel_response!(msg.respond_to, Err(e));
                    return;
                }
            };

        let mut upstream_cursor = upstreams.lock().await.new_cursor();
        let upstream_addr = match Self::send_to_next_upstream(
            socket,
            upstreams,
            &mut upstream_cursor,
            &rewritten_bytes,
        )
        .await
        {
            Ok(addr) => addr,
            Err(e) => {
                send_channel_response!(msg.respond_to, Err(e));
                return;
            }
        };

        let query_deadline = Instant::now() + query_timeout;
        pending.insert(
            internal_id,
            PendingQuery {
                original_id,
                query_bytes: rewritten_bytes,
                upstream_cursor,
                sent_to: vec![upstream_addr],
                respond_to: msg.respond_to,
                upstream_deadline: upstream_deadline(upstream_timeout, query_deadline),
                query_deadline,
            },
        );
    }

    /// Helper to handle new query
    async fn prepare_new_query(
        bytes: &[u8],
        pending: &HashMap<u16, PendingQuery>,
    ) -> Result<(u16, u16, Vec<u8>), ForwardError> {
        let original_id = get_dns_id(bytes)?;
        let internal_id = allocate_id(pending).ok_or(ForwardError::TooManyRequests)?;

        let mut rewritten = bytes.to_owned();
        set_dns_id(&mut rewritten, internal_id)?;

        Ok((original_id, internal_id, rewritten))
    }

    /// Match an upstream response to a pending query and deliver the result
    fn handle_response(
        response_bytes: &mut [u8],
        src: SocketAddr,
        upstream_timeout: Duration,
        pending: &mut HashMap<u16, PendingQuery>,
    ) {
        let Some(mut response) = MutableDnsPacket::new(response_bytes) else {
            telio_log_debug!("Dropping short response from {src}");
            return;
        };
        let internal_id = response.get_id();

        if response.get_is_response() == 0 {
            telio_log_debug!("Dropping non response for request: {internal_id} from {src}");
            return;
        }

        let Entry::Occupied(slot) = pending.entry(internal_id) else {
            telio_log_debug!("Received response for unknown ID: {internal_id}");
            return;
        };

        if !slot.get().sent_to.contains(&src) {
            telio_log_debug!(
                "Dropping response for request: {internal_id} from {src}, sent to {:?}",
                slot.get().sent_to
            );
            return;
        }

        if !question_matches(&slot.get().query_bytes, &response.to_immutable()) {
            telio_log_debug!(
                "Dropping response for request: {internal_id} from {src}, question differs"
            );
            return;
        }

        let entry = slot.remove();

        if entry.respond_to.is_closed() {
            telio_log_debug!("Caller dropped for request: {internal_id}");
            return;
        }

        response.set_id(entry.original_id);
        let reply = response.packet().to_vec();

        let reply = if response.get_is_truncated() == 1 {
            telio_log_debug!("Truncated response for request: {internal_id}, retrying over TCP");
            UpstreamReply::Truncated {
                reply,
                upstream: src,
                deadline: upstream_deadline(upstream_timeout, entry.query_deadline),
            }
        } else {
            UpstreamReply::Answer(reply)
        };
        send_channel_response!(entry.respond_to, Ok(reply));
    }

    /// Handle expired queries
    async fn handle_timeouts(
        socket: &UdpSocket,
        upstreams: &Arc<Mutex<UpstreamList>>,
        upstream_timeout: Duration,
        pending: &mut HashMap<u16, PendingQuery>,
    ) {
        let now = Instant::now();
        let expired_ids: Vec<(u16, bool)> = pending
            .iter()
            .filter_map(|(&id, entry)| {
                let closed = entry.respond_to.is_closed();
                (entry.upstream_deadline <= now || closed).then_some((id, closed))
            })
            .collect();

        if expired_ids.is_empty() {
            return;
        }

        for (internal_id, is_closed) in expired_ids {
            let mut entry = match pending.remove(&internal_id) {
                Some(e) => e,
                None => continue,
            };

            if is_closed {
                telio_log_debug!("Caller dropped for: {internal_id}");
                continue;
            }

            if entry.query_deadline <= now {
                telio_log_debug!("Query timed out for request: {internal_id}");
                send_channel_response!(entry.respond_to, Err(ForwardError::Timeout));
                continue;
            }

            match Self::send_to_next_upstream(
                socket,
                upstreams,
                &mut entry.upstream_cursor,
                &entry.query_bytes,
            )
            .await
            {
                Ok(next_upstream) => {
                    telio_log_debug!(
                        "Upstream timed out for request: {internal_id}, trying next: {next_upstream}"
                    );
                    entry.upstream_deadline =
                        upstream_deadline(upstream_timeout, entry.query_deadline);
                    entry.sent_to.push(next_upstream);
                    pending.insert(internal_id, entry);
                }
                Err(e) => {
                    telio_log_warn!("All upstreams exhausted for request: {internal_id}, {e}");
                    send_channel_response!(entry.respond_to, Err(ForwardError::Timeout));
                }
            }
        }
    }

    /// Send to the next upstream from `cursor`
    async fn send_to_next_upstream(
        socket: &UdpSocket,
        upstreams: &Mutex<UpstreamList>,
        cursor: &mut UpstreamCursor,
        query: &[u8],
    ) -> Result<SocketAddr, ForwardError> {
        let mut last_err = None;
        loop {
            let advance = {
                let state = upstreams.lock().await;
                cursor.advance(&state)
            };

            if advance.restarted {
                telio_log_debug!("Upstreams changed, restarting");
            }

            let Some(upstream) = advance.next else {
                return Err(match last_err {
                    Some(e) => ForwardError::SendFailed(e),
                    None => ForwardError::NoUpstreams,
                });
            };

            match socket.send_to(query, upstream).await {
                Ok(_) => return Ok(upstream),
                Err(e) => {
                    telio_log_debug!("Failed to send query to {upstream}, trying next: {e}");
                    last_err = Some(e);
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        nameserver::{TOTAL_QUERY_TIMEOUT, UPSTREAM_TIMEOUT},
        packet_encoder::DNS_HEADER_OFFSET,
        tcp_fallback::tests::{frame, read_frame, spawn_tcp_stub, TcpStubBehavior},
        upstream::tests::upstream_addr,
    };
    use dns_parser::{Builder, QueryClass, QueryType};
    use std::collections::HashSet;
    use std::net::Ipv4Addr;
    use telio_model::constants::DNS_PORT;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    pub(crate) const TEST_PACKET_ID: u16 = 0x1234;
    pub(crate) const TEST_DNS_PAYLOAD: &[u8; 13] = b"query-payload";
    // Timeout value used for BlackHole tests
    pub(crate) const BLACKHOLE_QUERY_TIMEOUT: Duration = Duration::from_millis(50);
    /// IPv6 destination on the IPv4-only forwarder socket fails `send_to` on every OS.
    const UNSENDABLE_UPSTREAM: &str = "[::1]:53";
    const INTERNAL_ID: u16 = 0x0bad;

    pub(crate) fn make_dns_packet(id: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = id.to_be_bytes().to_vec();
        packet.extend_from_slice(payload);
        packet
    }

    pub(crate) fn set_tc(packet: &mut [u8]) {
        MutableDnsPacket::new(packet)
            .expect("packet shorter than DNS header")
            .set_is_truncated(1);
    }

    fn as_response(query: &[u8]) -> Vec<u8> {
        let mut response = query.to_vec();
        MutableDnsPacket::new(&mut response)
            .expect("packet shorter than DNS header")
            .set_is_response(1);
        response
    }

    enum StubBehavior {
        Echo,
        /// Echo with the TC flag set
        EchoTruncated,
        /// Echo after a delay
        EchoAfter(Duration),
        BlackHole,
    }

    async fn spawn_stub(behavior: StubBehavior) -> (SocketAddr, JoinHandle<Vec<u8>>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        (addr, spawn_stub_on(socket, behavior))
    }

    fn spawn_stub_on(socket: UdpSocket, behavior: StubBehavior) -> JoinHandle<Vec<u8>> {
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, src) = socket.recv_from(&mut buf).await.unwrap();
            let received = buf[..n].to_vec();

            match behavior {
                StubBehavior::Echo => {
                    socket.send_to(&as_response(&received), src).await.unwrap();
                }
                StubBehavior::EchoAfter(delay) => {
                    tokio::time::sleep(delay).await;
                    socket.send_to(&as_response(&received), src).await.unwrap();
                }
                StubBehavior::EchoTruncated => {
                    let mut reply = as_response(&received);
                    set_tc(&mut reply);
                    socket.send_to(&reply, src).await.unwrap();
                }
                StubBehavior::BlackHole => {}
            }
            received
        })
    }

    /// UDP socket and TCP listener bound to the same 127.0.0.1 port
    async fn bind_udp_tcp_pair() -> (UdpSocket, TcpListener) {
        const BIND_ATTEMPTS: usize = 16;
        for _ in 0..BIND_ATTEMPTS {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            if let Ok(listener) = TcpListener::bind(socket.local_addr().unwrap()).await {
                return (socket, listener);
            }
        }
        panic!(
            "No port free for both UDP and TCP after {} attempts",
            BIND_ATTEMPTS
        );
    }

    /// UDP and TCP stubs sharing one 127.0.0.1 port
    async fn spawn_udp_tcp_stub(
        udp: StubBehavior,
        tcp: TcpStubBehavior,
    ) -> (SocketAddr, JoinHandle<Vec<u8>>, JoinHandle<Vec<u8>>) {
        let (socket, listener) = bind_udp_tcp_pair().await;
        let addr = socket.local_addr().unwrap();
        (
            addr,
            spawn_stub_on(socket, udp),
            spawn_tcp_stub(listener, tcp),
        )
    }

    /// UDP answers `count` queries with TC set, TCP echoes `count` frames unchanged
    async fn spawn_multi_udp_tcp_stub(count: usize) -> SocketAddr {
        let (socket, listener) = bind_udp_tcp_pair().await;
        let addr = socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            for _ in 0..count {
                let (n, src) = socket.recv_from(&mut buf).await.unwrap();
                let mut reply = as_response(&buf[..n]);
                set_tc(&mut reply);
                socket.send_to(&reply, src).await.unwrap();
            }
        });
        tokio::spawn(async move {
            for _ in 0..count {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let query = read_frame(&mut stream).await;
                    stream.write_all(&frame(&query)).await.unwrap();
                });
            }
        });
        addr
    }

    async fn spawn_multi_stub(count: usize) -> (SocketAddr, JoinHandle<Vec<Vec<u8>>>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut received = Vec::new();
            for _ in 0..count {
                let (n, src) = socket.recv_from(&mut buf).await.unwrap();
                let data = buf[..n].to_vec();
                socket.send_to(&as_response(&data), src).await.unwrap();
                received.push(data);
            }
            received
        });

        (addr, handle)
    }

    /// Forwarder with default UPSTREAM_TIMEOUT preloaded with `addrs`
    async fn new_forwarder(addrs: Vec<SocketAddr>) -> (UdpForwarder, Arc<Mutex<UpstreamList>>) {
        new_forwarder_with_timeout(addrs, UPSTREAM_TIMEOUT).await
    }

    async fn new_forwarder_with_timeout(
        addrs: Vec<SocketAddr>,
        upstream_timeout: Duration,
    ) -> (UdpForwarder, Arc<Mutex<UpstreamList>>) {
        new_forwarder_with_query_timeout(addrs, upstream_timeout, TOTAL_QUERY_TIMEOUT).await
    }

    async fn new_forwarder_with_query_timeout(
        addrs: Vec<SocketAddr>,
        upstream_timeout: Duration,
        query_timeout: Duration,
    ) -> (UdpForwarder, Arc<Mutex<UpstreamList>>) {
        let upstreams = Arc::new(Mutex::new(UpstreamList::default()));
        upstreams.lock().await.set(addrs);
        let forwarder = UdpForwarder::new(upstreams.clone(), upstream_timeout, query_timeout)
            .await
            .unwrap();
        (forwarder, upstreams)
    }

    /// Run one test query, return its result and how long it took
    async fn timed_query(forwarder: &UdpForwarder) -> (Result<Vec<u8>, ForwardError>, Duration) {
        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let start = Instant::now();
        let result = forwarder.query(&request).await;
        (result, start.elapsed())
    }

    fn dummy_pending() -> PendingQuery {
        PendingQuery {
            original_id: 0,
            query_bytes: vec![],
            upstream_cursor: UpstreamList::default().new_cursor(),
            sent_to: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, DNS_PORT))],
            respond_to: oneshot::channel().0,
            upstream_deadline: Instant::now(),
            query_deadline: Instant::now(),
        }
    }

    fn dns_query(qname: &str, qtype: QueryType, qclass: QueryClass) -> Vec<u8> {
        let mut builder = Builder::new_query(INTERNAL_ID, true);
        builder.add_question(qname, false, qtype, qclass);
        builder.build().unwrap()
    }

    /// Feed `datagram` from `src` to a query for example.com, A, IN sent to `upstream_addr(1)`
    ///
    /// True if the caller got it, otherwise the query is still pending.
    fn is_delivered(src: SocketAddr, mut datagram: Vec<u8>) -> bool {
        let (respond_to, mut caller) = oneshot::channel();
        let entry = PendingQuery {
            query_bytes: dns_query("example.com", QueryType::A, QueryClass::IN),
            sent_to: vec![upstream_addr(1)],
            respond_to,
            ..dummy_pending()
        };
        let mut pending = HashMap::from([(INTERNAL_ID, entry)]);

        UdpForwarder::handle_response(&mut datagram, src, UPSTREAM_TIMEOUT, &mut pending);

        let delivered = matches!(caller.try_recv(), Ok(Ok(_)));
        assert_eq!(delivered, pending.is_empty());
        delivered
    }

    #[test]
    fn is_truncated_detects_tc_flag() {
        let mut packet = vec![0u8; DNS_HEADER_OFFSET];
        assert!(!is_truncated(&packet));
        set_tc(&mut packet);
        assert!(is_truncated(&packet));
        packet.fill(0xFF);
        MutableDnsPacket::new(&mut packet)
            .unwrap()
            .set_is_truncated(0);
        assert!(!is_truncated(&packet), "every bit but TC");
    }

    #[test]
    fn is_truncated_short_packet_is_not_truncated() {
        assert!(!is_truncated(&[]));
        assert!(!is_truncated(&[0x12, 0x34]));
        assert!(
            !is_truncated(&[0x12, 0x34, 0x02]),
            "TC bit set but no full header"
        );
    }

    #[test]
    fn get_dns_id_returns_correct_id() {
        let mut packet = vec![0x12, 0x34];
        packet.resize(12, 0);

        assert_eq!(get_dns_id(&packet).unwrap(), TEST_PACKET_ID);
    }

    #[test]
    fn get_dns_id_short_packet() {
        assert!(get_dns_id(&[]).is_err());
        assert!(get_dns_id(&[0x12]).is_err());
    }

    #[test]
    fn set_dns_id_rewrites_first_two_bytes() {
        let mut packet = vec![0x00, 0x00, 0xAA, 0xBB];
        packet.resize(12, 0);

        assert!(set_dns_id(&mut packet, 0xCAFE).is_ok());
        assert_eq!(packet[..4], [0xCA, 0xFE, 0xAA, 0xBB]);
    }

    #[test]
    fn set_dns_id_for_short_packet() {
        let mut empty: [u8; 0] = [];
        assert!(set_dns_id(&mut empty, TEST_PACKET_ID).is_err());
        let mut one = [0x12];
        assert!(set_dns_id(&mut one, TEST_PACKET_ID).is_err());
    }

    #[test]
    fn allocate_id_is_not_sequential() {
        let ids = [(); 5].map(|_| allocate_id(&HashMap::new()).unwrap());
        let steps: HashSet<u16> = ids.windows(2).map(|w| w[1].wrapping_sub(w[0])).collect();
        assert!(steps.len() > 1, "{:04x?}", ids);
    }

    #[test]
    fn allocate_id_skips_ids_in_use() {
        let pending = (1..=u16::MAX).map(|id| (id, dummy_pending())).collect();
        assert_eq!(allocate_id(&pending), Some(0));
    }

    #[test]
    fn allocate_id_returns_none_when_exhausted() {
        let mut pending = HashMap::new();
        for i in 0..=u16::MAX {
            pending.insert(i, dummy_pending());
        }
        assert_eq!(allocate_id(&pending), None);
    }

    #[test]
    fn non_response_is_ignored() {
        let query = dns_query("example.com", QueryType::A, QueryClass::IN);
        assert!(!is_delivered(upstream_addr(1), query));
    }

    #[test]
    fn reply_from_address_not_sent_to_is_ignored() {
        let u1 = upstream_addr(1);
        let other_port = SocketAddr::new(u1.ip(), u1.port() + 1);
        let reply = as_response(&dns_query("example.com", QueryType::A, QueryClass::IN));
        for src in [other_port, upstream_addr(2)] {
            assert!(!is_delivered(src, reply.clone()), "{}", src);
        }
    }

    #[test]
    fn reply_must_match_the_question() {
        for (qname, qtype, qclass, expected) in [
            ("EXAMPLE.com", QueryType::A, QueryClass::IN, true),
            ("example.org", QueryType::A, QueryClass::IN, false),
            ("example.com", QueryType::AAAA, QueryClass::IN, false),
            ("example.com", QueryType::A, QueryClass::CH, false),
        ] {
            let reply = as_response(&dns_query(qname, qtype, qclass));
            assert_eq!(
                is_delivered(upstream_addr(1), reply),
                expected,
                "{} {:?} {:?}",
                qname,
                qtype,
                qclass
            );
        }
    }

    #[test]
    fn reply_without_question_must_be_truncated_or_an_error() {
        for (rcode, truncated, expected) in [
            (Retcodes::NoError, 1, true),
            (Retcodes::FormatError, 0, true),
            (Retcodes::NoError, 0, false),
            (Retcodes::RecordNotExists, 0, false),
        ] {
            let mut reply = vec![0; DNS_HEADER_OFFSET];
            let mut header = MutableDnsPacket::new(&mut reply).unwrap();
            header.set_id(INTERNAL_ID);
            header.set_is_response(1);
            header.set_is_truncated(truncated);
            header.set_rcode(rcode);
            assert_eq!(
                is_delivered(upstream_addr(1), reply),
                expected,
                "{} TC={}",
                rcode,
                truncated
            );
        }
    }

    #[tokio::test]
    async fn query_returns_no_upstreams_when_empty() {
        let (forwarder, _upstreams) = new_forwarder(vec![]).await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await;

        match result {
            Err(ForwardError::NoUpstreams) => {}
            other => panic!("Expected NoUpstreams, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn forward_query_timeout() {
        let (blackhole_addr1, _bh1) = spawn_stub(StubBehavior::BlackHole).await;
        let (blackhole_addr2, _bh2) = spawn_stub(StubBehavior::BlackHole).await;

        let (forwarder, _upstreams) = new_forwarder_with_timeout(
            vec![blackhole_addr1, blackhole_addr2],
            BLACKHOLE_QUERY_TIMEOUT,
        )
        .await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await;

        match result {
            Err(ForwardError::Timeout) => {}
            other => panic!(
                "Expected Timeout after all upstreams failed, got: {:?}",
                other
            ),
        }
    }

    #[tokio::test]
    async fn forward_query_returns_response_from_upstream() {
        let (addr, _handle) = spawn_stub(StubBehavior::Echo).await;

        let (forwarder, _upstreams) = new_forwarder(vec![addr]).await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await.unwrap();

        assert_eq!(result, as_response(&request));
    }

    #[tokio::test]
    async fn forward_query_falls_back_to_second_upstream() {
        let (blackhole_addr, bh_handle) = spawn_stub(StubBehavior::BlackHole).await;
        let (reply_addr, _reply_handle) = spawn_stub(StubBehavior::Echo).await;

        let (forwarder, _upstreams) =
            new_forwarder_with_timeout(vec![blackhole_addr, reply_addr], BLACKHOLE_QUERY_TIMEOUT)
                .await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await.unwrap();

        assert!(bh_handle.is_finished(), "blackhole tried first");
        assert_eq!(result, as_response(&request));
    }

    #[tokio::test]
    async fn late_reply_from_earlier_upstream_is_used() {
        const TIMEOUT: Duration = Duration::from_millis(200);
        let (slow_addr, _slow) =
            spawn_stub(StubBehavior::EchoAfter(Duration::from_millis(300))).await;
        let (blackhole_addr, bh_handle) = spawn_stub(StubBehavior::BlackHole).await;
        let (forwarder, _upstreams) =
            new_forwarder_with_timeout(vec![slow_addr, blackhole_addr], TIMEOUT).await;

        let (result, _) = timed_query(&forwarder).await;

        assert!(bh_handle.is_finished(), "failed over before the reply");
        assert!(result.is_ok(), "{:?}", result);
    }

    #[tokio::test]
    async fn send_failure_falls_back_to_next_upstream() {
        let (reply_addr, _reply_handle) = spawn_stub(StubBehavior::Echo).await;
        let (forwarder, _upstreams) =
            new_forwarder(vec![UNSENDABLE_UPSTREAM.parse().unwrap(), reply_addr]).await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await.unwrap();

        assert_eq!(result, as_response(&request));
    }

    #[tokio::test]
    async fn send_failure_after_timeout_falls_back_to_next_upstream() {
        let (blackhole_addr, bh_handle) = spawn_stub(StubBehavior::BlackHole).await;
        let (reply_addr, _reply_handle) = spawn_stub(StubBehavior::Echo).await;
        let (forwarder, _upstreams) = new_forwarder_with_timeout(
            vec![
                blackhole_addr,
                UNSENDABLE_UPSTREAM.parse().unwrap(),
                reply_addr,
            ],
            BLACKHOLE_QUERY_TIMEOUT,
        )
        .await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await.unwrap();

        assert!(bh_handle.is_finished(), "blackhole tried first");
        assert_eq!(result, as_response(&request));
    }

    #[tokio::test]
    async fn send_failure_on_all_upstreams_returns_send_failed() {
        let unsendable: SocketAddr = UNSENDABLE_UPSTREAM.parse().unwrap();
        let (forwarder, _upstreams) = new_forwarder(vec![unsendable, unsendable]).await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await;

        match result {
            Err(ForwardError::SendFailed(_)) => {}
            other => panic!("Expected SendFailed, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn send_failure_after_timeout() {
        let (blackhole_addr, _bh_handle) = spawn_stub(StubBehavior::BlackHole).await;
        let (forwarder, _upstreams) = new_forwarder_with_timeout(
            vec![blackhole_addr, UNSENDABLE_UPSTREAM.parse().unwrap()],
            BLACKHOLE_QUERY_TIMEOUT,
        )
        .await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await;

        match result {
            Err(ForwardError::Timeout) => {}
            other => panic!("Expected Timeout, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn forward_query_passes_through_large_response() {
        // Arbitrary response bytes with TC set to 0
        let large_payload = vec![0xA9; FORWARDER_BUFFER_SIZE - 3];
        let (addr, _handle) = spawn_stub(StubBehavior::Echo).await;

        let (forwarder, _upstreams) = new_forwarder(vec![addr]).await;

        let request = make_dns_packet(TEST_PACKET_ID, &large_payload);
        let result = forwarder.query(&request).await.unwrap();

        assert_eq!(result, as_response(&request));
    }

    #[tokio::test]
    async fn truncated_udp_reply_is_retried_over_tcp() {
        let (addr, _udp, _tcp) = spawn_udp_tcp_stub(
            StubBehavior::EchoTruncated,
            TcpStubBehavior::Echo { pad_to: 1500 },
        )
        .await;
        let (forwarder, _upstreams) = new_forwarder(vec![addr]).await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await.unwrap();

        assert_eq!(result.len(), 1500);
        assert_eq!(get_dns_id(&result).unwrap(), TEST_PACKET_ID);
        assert!(!is_truncated(&result));
    }

    #[tokio::test]
    async fn truncated_udp_reply_returned_when_tcp_unavailable() {
        // Bound then dropped, so nothing listens on TCP at the upstream port
        let (socket, listener) = bind_udp_tcp_pair().await;
        drop(listener);
        let addr = socket.local_addr().unwrap();
        let _udp = spawn_stub_on(socket, StubBehavior::EchoTruncated);
        let (forwarder, _upstreams) = new_forwarder(vec![addr]).await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await.unwrap();

        let mut expected = as_response(&request);
        set_tc(&mut expected);
        assert_eq!(result, expected);
    }

    #[tokio::test]
    async fn tcp_fallback_stall_returns_truncated_reply_at_timeout() {
        let (addr, _udp, _tcp) =
            spawn_udp_tcp_stub(StubBehavior::EchoTruncated, TcpStubBehavior::Stall).await;
        let (forwarder, _upstreams) =
            new_forwarder_with_timeout(vec![addr], BLACKHOLE_QUERY_TIMEOUT).await;
        let start = Instant::now();

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await.unwrap();

        let elapsed = Instant::now().duration_since(start);
        assert!(is_truncated(&result));
        assert!(elapsed >= BLACKHOLE_QUERY_TIMEOUT, "{:?}", elapsed);
        assert!(
            elapsed < 2 * BLACKHOLE_QUERY_TIMEOUT + Duration::from_millis(500),
            "{:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn untruncated_reply_does_not_open_tcp() {
        let (socket, listener) = bind_udp_tcp_pair().await;
        let addr = socket.local_addr().unwrap();
        let _udp = spawn_stub_on(socket, StubBehavior::Echo);
        let (forwarder, _upstreams) = new_forwarder(vec![addr]).await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await.unwrap();

        assert_eq!(result, as_response(&request));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "no TCP connection expected"
        );
    }

    #[tokio::test]
    async fn tcp_retry_goes_to_upstream_that_truncated() {
        let (blackhole_addr, bh_handle) = spawn_stub(StubBehavior::BlackHole).await;
        let (addr, _udp, _tcp) = spawn_udp_tcp_stub(
            StubBehavior::EchoTruncated,
            TcpStubBehavior::Echo { pad_to: 1500 },
        )
        .await;
        let (forwarder, _upstreams) =
            new_forwarder_with_timeout(vec![blackhole_addr, addr], BLACKHOLE_QUERY_TIMEOUT).await;

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = forwarder.query(&request).await.unwrap();

        assert!(bh_handle.is_finished(), "blackhole tried first");
        assert_eq!(result.len(), 1500);
    }

    #[tokio::test]
    async fn concurrent_truncated_queries_each_get_tcp_answer() {
        let query_count = 5;
        let addr = spawn_multi_udp_tcp_stub(query_count).await;
        let (forwarder, _upstreams) = new_forwarder(vec![addr]).await;

        let mut handles = Vec::new();
        for i in 0..query_count {
            let f = forwarder.clone();
            let request =
                make_dns_packet(0x500 + i as u16, format!("dns-tcp-payload-{i}").as_bytes());
            handles.push(tokio::spawn(async move {
                let result = f.query(&request).await.unwrap();
                (request, result)
            }));
        }

        for handle in handles {
            let (request, result) = handle.await.unwrap();
            assert_eq!(result, request);
            assert!(!is_truncated(&result));
        }
    }

    #[tokio::test]
    async fn dropped_caller_closes_tcp_fallback_connection() {
        let (addr, _udp, tcp) =
            spawn_udp_tcp_stub(StubBehavior::EchoTruncated, TcpStubBehavior::WaitForClose).await;
        let (forwarder, _upstreams) = new_forwarder(vec![addr]).await;

        let caller = tokio::spawn(async move {
            let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
            forwarder.query(&request).await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        caller.abort();

        let closed = tokio::time::timeout(Duration::from_millis(500), tcp).await;
        assert!(
            closed.is_ok(),
            "TCP connection must close with the caller, not at the deadline"
        );
    }

    #[tokio::test]
    async fn forward_query_works_after_upstream_change() {
        let (first_addr, _h1) = spawn_stub(StubBehavior::Echo).await;
        let (second_addr, _h2) = spawn_stub(StubBehavior::Echo).await;

        let (forwarder, upstreams) = new_forwarder(vec![first_addr]).await;

        let request1 = make_dns_packet(0x1111, TEST_DNS_PAYLOAD);
        let r1 = forwarder.query(&request1).await.unwrap();
        assert_eq!(get_dns_id(&r1).unwrap(), 0x1111);

        upstreams.lock().await.set(vec![second_addr]);

        let request2 = make_dns_packet(0x2222, TEST_DNS_PAYLOAD);
        let r2 = forwarder.query(&request2).await.unwrap();
        assert_eq!(get_dns_id(&r2).unwrap(), 0x2222);
    }

    #[tokio::test]
    async fn concurrent_queries_receive_responses() {
        let query_count = 20;
        let (stub_addr, _stub_handle) = spawn_multi_stub(query_count).await;

        let (forwarder, _upstreams) = new_forwarder(vec![stub_addr]).await;

        let mut handles = Vec::new();
        for i in 0..query_count {
            let f = forwarder.clone();
            let id = (i as u16) + 1;
            let payload = format!("dns-payload-{i}");
            handles.push(tokio::spawn(async move {
                let request = make_dns_packet(id, payload.as_bytes());
                let result = f.query(&request).await.unwrap();
                (id, payload, result)
            }));
        }

        for handle in handles {
            let (original_id, payload, response) = handle.await.unwrap();
            assert_eq!(
                response,
                as_response(&make_dns_packet(original_id, payload.as_bytes()))
            );
        }
    }

    #[tokio::test]
    async fn concurrent_queries_with_different_latencies() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = socket.local_addr().unwrap();

        let _stub = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut received = Vec::new();
            for _ in 0..3 {
                let (n, src) = socket.recv_from(&mut buf).await.unwrap();
                received.push((buf[..n].to_vec(), src));
            }
            for (data, src) in received.into_iter().rev() {
                tokio::time::sleep(Duration::from_millis(10)).await;
                socket.send_to(&as_response(&data), src).await.unwrap();
            }
        });

        let (forwarder, _upstreams) = new_forwarder(vec![stub_addr]).await;

        let mut handles = Vec::new();
        for i in 0..3u16 {
            let f = forwarder.clone();
            let payload = format!("dns-latency-{i}");
            handles.push(tokio::spawn({
                let p = payload.clone();
                async move {
                    let request = make_dns_packet(100 + i, p.as_bytes());
                    let result = f.query(&request).await.unwrap();
                    (100 + i, payload, result)
                }
            }));
        }

        for handle in handles {
            let (original_id, payload, response) = handle.await.unwrap();
            assert_eq!(
                response,
                as_response(&make_dns_packet(original_id, payload.as_bytes()))
            );
        }
    }

    #[tokio::test]
    async fn id_rewrite_preserves_rest_of_packet() {
        let (addr, _handle) = spawn_stub(StubBehavior::Echo).await;

        let (forwarder, _upstreams) = new_forwarder(vec![addr]).await;

        let payload: Vec<u8> = (0..200u8).collect();
        let request = make_dns_packet(0xBEEF, &payload);
        let result = forwarder.query(&request).await.unwrap();

        assert_eq!(result, as_response(&request));
    }

    #[tokio::test]
    async fn packet_too_short_returns_error() {
        let (forwarder, _upstreams) = new_forwarder(vec![upstream_addr(1)]).await;

        let result = forwarder.query(&[0x12]).await;
        match result {
            Err(ForwardError::PacketTooShort) => {}
            other => panic!("Expected PacketTooShort, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn upstream_change_during_pending_query_retries_from_new_list() {
        let (blackhole_addr, _bh) = spawn_stub(StubBehavior::BlackHole).await;
        let (reply_addr, _reply) = spawn_stub(StubBehavior::Echo).await;

        let (forwarder, upstreams) =
            new_forwarder_with_timeout(vec![blackhole_addr], BLACKHOLE_QUERY_TIMEOUT).await;

        let f = forwarder.clone();
        let query_handle = tokio::spawn(async move {
            let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
            f.query(&request).await
        });

        tokio::time::sleep(Duration::from_millis(10)).await;
        upstreams.lock().await.set(vec![reply_addr]);

        let result = query_handle.await.unwrap().unwrap();
        assert_eq!(
            result,
            as_response(&make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD))
        );
    }

    #[tokio::test]
    async fn upstream_change_to_empty_during_pending_query_times_out() {
        let (blackhole_addr, _bh) = spawn_stub(StubBehavior::BlackHole).await;

        let (forwarder, upstreams) =
            new_forwarder_with_timeout(vec![blackhole_addr], BLACKHOLE_QUERY_TIMEOUT).await;

        let f = forwarder.clone();
        let query_handle = tokio::spawn(async move {
            let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
            f.query(&request).await
        });

        tokio::time::sleep(Duration::from_millis(10)).await;
        upstreams.lock().await.set(vec![]);

        match query_handle.await.unwrap() {
            Err(ForwardError::Timeout) => {}
            other => panic!("Expected Timeout, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn upstream_change_rescues_query_that_would_have_exhausted_old_list() {
        let (blackhole_addr, _bh) = spawn_stub(StubBehavior::BlackHole).await;
        let (reply_addr, _reply) = spawn_stub(StubBehavior::Echo).await;

        let (forwarder, upstreams) =
            new_forwarder_with_timeout(vec![blackhole_addr], Duration::from_millis(100)).await;

        let f = forwarder.clone();
        let query_handle = tokio::spawn(async move {
            let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
            f.query(&request).await
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        upstreams.lock().await.set(vec![reply_addr]);

        let result = query_handle.await.unwrap().unwrap();
        assert_eq!(
            result,
            as_response(&make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD))
        );
    }

    #[tokio::test]
    async fn reply_from_removed_upstream_is_dropped() {
        const TIMEOUT: Duration = Duration::from_millis(200);
        let (removed_addr, _removed) =
            spawn_stub(StubBehavior::EchoAfter(Duration::from_millis(100))).await;
        let (blackhole_addr, _bh) = spawn_stub(StubBehavior::BlackHole).await;
        let (forwarder, upstreams) = new_forwarder_with_timeout(vec![removed_addr], TIMEOUT).await;

        let f = forwarder.clone();
        let query_handle = tokio::spawn(async move {
            let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
            f.query(&request).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        upstreams.lock().await.set(vec![blackhole_addr]);

        match query_handle.await.unwrap() {
            Err(ForwardError::Timeout) => {}
            other => panic!("Expected Timeout, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn upstream_changes_cannot_outlast_query_timeout() {
        const PER_UPSTREAM: Duration = Duration::from_millis(50);
        const TOTAL: Duration = Duration::from_millis(200);
        const FLAP_PERIOD: Duration = Duration::from_millis(20);
        const GUARD: Duration = Duration::from_secs(1);
        // Bound and never read
        let hole_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hole_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = hole_a.local_addr().unwrap();
        let addr_b = hole_b.local_addr().unwrap();
        let (forwarder, upstreams) =
            new_forwarder_with_query_timeout(vec![addr_a], PER_UPSTREAM, TOTAL).await;
        let flapper = tokio::spawn(async move {
            for &addr in [addr_b, addr_a].iter().cycle() {
                tokio::time::sleep(FLAP_PERIOD).await;
                upstreams.lock().await.set(vec![addr]);
            }
        });

        let request = make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD);
        let result = tokio::time::timeout(GUARD, forwarder.query(&request)).await;
        flapper.abort();

        assert!(
            matches!(result, Ok(Err(ForwardError::Timeout))),
            "expected Timeout at the query deadline, got {:?}",
            result
        );
    }

    #[tokio::test]
    async fn tcp_fallback_is_cut_at_query_timeout() {
        const PER_UPSTREAM: Duration = Duration::from_millis(500);
        const TOTAL: Duration = Duration::from_millis(600);
        let (blackhole_addr, _blackhole) = spawn_stub(StubBehavior::BlackHole).await;
        let (truncating_addr, _udp, _tcp) =
            spawn_udp_tcp_stub(StubBehavior::EchoTruncated, TcpStubBehavior::Stall).await;
        let (forwarder, _upstreams) = new_forwarder_with_query_timeout(
            vec![blackhole_addr, truncating_addr],
            PER_UPSTREAM,
            TOTAL,
        )
        .await;

        let (result, elapsed) = timed_query(&forwarder).await;

        let reply = result.unwrap();
        assert!(
            is_truncated(&reply),
            "got a full reply, so the TCP fallback was not cut at the query deadline"
        );
        assert!(elapsed >= TOTAL, "{:?}", elapsed);
        assert!(
            elapsed < 2 * PER_UPSTREAM,
            "returned before the query deadline: {:?}",
            elapsed
        );
    }
}
