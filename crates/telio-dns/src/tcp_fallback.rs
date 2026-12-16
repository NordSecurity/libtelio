//! Retry of a truncated UDP answer over TCP against the same upstream

use crate::{
    bind_tun::bind_to_tun,
    nameserver::{IPV6_HEADER, MAX_PACKET, UDP_HEADER},
    udp_forwarder::{get_dns_id, is_truncated},
};
use std::{convert::TryFrom, io, net::SocketAddr};
use telio_utils::{sleep_until, Instant};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpSocket,
};

/// Length prefix of a DNS message over TCP
const TCP_LEN_PREFIX: usize = 2;
/// Size of WG packet header
const WG_DATA_OVERHEAD: usize = 32;
/// Largest TCP fallback answer returned over UDP
pub(crate) const TCP_FALLBACK_MAX_RESPONSE: usize =
    MAX_PACKET - WG_DATA_OVERHEAD - IPV6_HEADER - UDP_HEADER;

/// Reasons a TCP fallback is abandoned
#[derive(Debug, Error)]
pub(crate) enum TcpFallbackError {
    #[error("Query size wrong: {0}")]
    BadQuerySize(usize),
    #[error("Answer size wrong: {0}")]
    BadAnswerSize(usize),
    #[error("Answer ID mismatch")]
    IdMismatch,
    #[error("Answer truncated")]
    Truncated,
    #[error("Timeout reached")]
    Timeout,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Send `query` over a new tunnel bound TCP connection and read one framed reply
async fn tcp_exchange(upstream: SocketAddr, query: &[u8]) -> Result<Vec<u8>, TcpFallbackError> {
    let len =
        u16::try_from(query.len()).map_err(|_| TcpFallbackError::BadQuerySize(query.len()))?;
    let socket = match upstream {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    bind_to_tun(&socket)?;
    let mut stream = socket.connect(upstream).await?;

    let mut framed = Vec::with_capacity(TCP_LEN_PREFIX + query.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).await?;

    let mut prefix = [0u8; TCP_LEN_PREFIX];
    stream.read_exact(&mut prefix).await?;
    let reply_len = usize::from(u16::from_be_bytes(prefix));
    // Reject an oversized answer before allocating
    if reply_len > TCP_FALLBACK_MAX_RESPONSE {
        return Err(TcpFallbackError::BadAnswerSize(reply_len));
    }
    let mut reply = vec![0u8; reply_len];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

/// Check that a TCP reply answers `query_id` and can be returned over UDP
fn accept_tcp_reply(reply: Vec<u8>, query_id: u16) -> Result<Vec<u8>, TcpFallbackError> {
    let reply_id = get_dns_id(&reply).map_err(|_| TcpFallbackError::BadAnswerSize(reply.len()))?;
    if reply_id != query_id {
        return Err(TcpFallbackError::IdMismatch);
    }
    if is_truncated(&reply) {
        return Err(TcpFallbackError::Truncated);
    }
    Ok(reply)
}

/// Retry a query over TCP, giving up at `deadline`
pub(crate) async fn tcp_fallback(
    upstream: SocketAddr,
    query: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, TcpFallbackError> {
    let exchange = async {
        let query_id =
            get_dns_id(query).map_err(|_| TcpFallbackError::BadQuerySize(query.len()))?;
        let reply = tcp_exchange(upstream, query).await?;
        accept_tcp_reply(reply, query_id)
    };

    tokio::select! {
        res = exchange => res,
        _ = sleep_until(deadline) => Err(TcpFallbackError::Timeout),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        nameserver::UPSTREAM_TIMEOUT,
        packet_encoder::DNS_HEADER_OFFSET,
        udp_forwarder::tests::{
            make_dns_packet, set_tc, BLACKHOLE_QUERY_TIMEOUT, TEST_DNS_PAYLOAD, TEST_PACKET_ID,
        },
    };
    use std::time::Duration;
    use tokio::{
        net::{TcpListener, TcpStream},
        task::JoinHandle,
    };

    /// Build one length prefixed DNS over TCP frame around `body`
    pub(crate) fn frame(body: &[u8]) -> Vec<u8> {
        let mut out = u16::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    /// Read one length prefixed DNS over TCP frame, return its body
    pub(crate) async fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
        let mut prefix = [0u8; TCP_LEN_PREFIX];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut body).await.unwrap();
        body
    }

    pub(crate) enum TcpStubBehavior {
        /// Reply with the received query, zero padded to `pad_to` bytes
        Echo {
            pad_to: usize,
        },
        /// Same as Echo, but the length prefix and body are written separately with a pause
        EchoSplit {
            pad_to: usize,
        },
        EchoWrongId,
        EchoTruncated,
        /// Accept and never reply
        Stall,
        /// Accept and close
        Close,
        /// Read the query, then wait until the forwarder closes the connection
        WaitForClose,
    }

    /// Accept one connection on `listener`, return the raw bytes of the received frame
    pub(crate) fn spawn_tcp_stub(
        listener: TcpListener,
        behavior: TcpStubBehavior,
    ) -> JoinHandle<Vec<u8>> {
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();

            let query = read_frame(&mut stream).await;
            let received = frame(&query);

            let mut answer = query;
            match behavior {
                TcpStubBehavior::Echo { pad_to } | TcpStubBehavior::EchoSplit { pad_to } => {
                    if answer.len() < pad_to {
                        answer.resize(pad_to, 0);
                    }
                }
                TcpStubBehavior::EchoWrongId => answer[0] ^= 0xFF,
                TcpStubBehavior::EchoTruncated => set_tc(&mut answer),
                TcpStubBehavior::Stall => {
                    std::future::pending::<()>().await;
                }
                TcpStubBehavior::WaitForClose => {
                    let mut probe = [0u8; 1];
                    while stream.read(&mut probe).await.unwrap() != 0 {}
                    return received;
                }
                TcpStubBehavior::Close => {
                    return Vec::new();
                }
            }

            let framed = frame(&answer);
            if let TcpStubBehavior::EchoSplit { .. } = behavior {
                stream.write_all(&framed[..1]).await.unwrap();
                stream.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
                stream.write_all(&framed[1..]).await.unwrap();
            } else {
                stream.write_all(&framed).await.unwrap();
            }
            received
        })
    }

    async fn tcp_stub(behavior: TcpStubBehavior) -> (SocketAddr, JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (addr, spawn_tcp_stub(listener, behavior))
    }

    fn fallback_query() -> Vec<u8> {
        make_dns_packet(TEST_PACKET_ID, TEST_DNS_PAYLOAD)
    }

    async fn fallback_with(behavior: TcpStubBehavior) -> Result<Vec<u8>, TcpFallbackError> {
        let (addr, _stub) = tcp_stub(behavior).await;
        tcp_fallback(addr, &fallback_query(), Instant::now() + UPSTREAM_TIMEOUT).await
    }

    #[test]
    fn accept_tcp_reply_validates_size_id_and_tc() {
        let id = TEST_PACKET_ID;
        let reply = |len: usize| {
            let mut packet = make_dns_packet(id, &[]);
            packet.resize(len, 0);
            packet
        };

        assert!(matches!(
            accept_tcp_reply(reply(DNS_HEADER_OFFSET - 1), id),
            Err(TcpFallbackError::BadAnswerSize(_))
        ));
        assert!(matches!(
            accept_tcp_reply(reply(DNS_HEADER_OFFSET), id ^ 1),
            Err(TcpFallbackError::IdMismatch)
        ));
        let mut truncated = reply(DNS_HEADER_OFFSET);
        set_tc(&mut truncated);
        assert!(matches!(
            accept_tcp_reply(truncated, id),
            Err(TcpFallbackError::Truncated)
        ));

        let at_limit = reply(TCP_FALLBACK_MAX_RESPONSE);
        assert_eq!(accept_tcp_reply(at_limit.clone(), id).unwrap(), at_limit);
    }

    #[tokio::test]
    async fn tcp_exchange_rejects_oversize_prefix_without_reading_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _stub = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(&u16::MAX.to_be_bytes()).await.unwrap();
            std::future::pending::<()>().await;
        });

        let result = tokio::time::timeout(
            Duration::from_millis(500),
            tcp_exchange(addr, &fallback_query()),
        )
        .await
        .expect("must not wait for the announced body");

        assert!(matches!(
            result,
            Err(TcpFallbackError::BadAnswerSize(len)) if len == usize::from(u16::MAX)
        ));
    }

    #[tokio::test]
    async fn tcp_exchange_rejects_query_too_long() {
        let query = vec![0u8; usize::from(u16::MAX) + 1];
        let unused: SocketAddr = "127.0.0.1:1".parse().unwrap();

        assert!(matches!(
            tcp_exchange(unused, &query).await,
            Err(TcpFallbackError::BadQuerySize(len)) if len == query.len()
        ));
    }

    #[tokio::test]
    async fn tcp_fallback_returns_tcp_answer() {
        let result = fallback_with(TcpStubBehavior::Echo { pad_to: 1500 })
            .await
            .unwrap();

        assert_eq!(result.len(), 1500);
        assert_eq!(get_dns_id(&result).unwrap(), TEST_PACKET_ID);
        assert!(!is_truncated(&result));
    }

    #[tokio::test]
    async fn tcp_fallback_reads_split_frame() {
        let result = fallback_with(TcpStubBehavior::EchoSplit { pad_to: 1500 })
            .await
            .unwrap();

        assert_eq!(result.len(), 1500);
        assert_eq!(get_dns_id(&result).unwrap(), TEST_PACKET_ID);
        assert!(!is_truncated(&result));
    }

    #[tokio::test]
    async fn tcp_fallback_sends_framed_query() {
        let (addr, stub) = tcp_stub(TcpStubBehavior::Echo { pad_to: 0 }).await;

        tcp_fallback(addr, &fallback_query(), Instant::now() + UPSTREAM_TIMEOUT)
            .await
            .unwrap();

        assert_eq!(stub.await.unwrap(), frame(&fallback_query()));
    }

    #[tokio::test]
    async fn tcp_fallback_at_size_limit_returns_tcp_answer() {
        let result = fallback_with(TcpStubBehavior::Echo {
            pad_to: TCP_FALLBACK_MAX_RESPONSE,
        })
        .await
        .unwrap();

        assert_eq!(result.len(), TCP_FALLBACK_MAX_RESPONSE);
    }

    #[tokio::test]
    async fn tcp_fallback_rejects_oversize_answer() {
        let result = fallback_with(TcpStubBehavior::Echo {
            pad_to: TCP_FALLBACK_MAX_RESPONSE + 1,
        })
        .await;

        assert!(matches!(
            result,
            Err(TcpFallbackError::BadAnswerSize(len)) if len == TCP_FALLBACK_MAX_RESPONSE + 1
        ));
    }

    #[tokio::test]
    async fn tcp_fallback_rejects_wrong_id() {
        assert!(matches!(
            fallback_with(TcpStubBehavior::EchoWrongId).await,
            Err(TcpFallbackError::IdMismatch)
        ));
    }

    #[tokio::test]
    async fn tcp_fallback_rejects_truncated_answer() {
        assert!(matches!(
            fallback_with(TcpStubBehavior::EchoTruncated).await,
            Err(TcpFallbackError::Truncated)
        ));
    }

    #[tokio::test]
    async fn tcp_fallback_closed_connection_fails() {
        assert!(matches!(
            fallback_with(TcpStubBehavior::Close).await,
            Err(TcpFallbackError::Io(_))
        ));
    }

    #[tokio::test]
    async fn tcp_fallback_connect_refused_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let result = tcp_fallback(
            addr,
            &fallback_query(),
            Instant::now() + Duration::from_secs(5),
        )
        .await;

        dbg!(&result);
        assert!(
            matches!(result, Err(TcpFallbackError::Io(_))),
            "{:?}",
            result
        );
    }

    #[tokio::test]
    async fn tcp_fallback_stall_times_out_at_deadline() {
        let (addr, _stub) = tcp_stub(TcpStubBehavior::Stall).await;
        let start = Instant::now();

        let result = tcp_fallback(addr, &fallback_query(), start + BLACKHOLE_QUERY_TIMEOUT).await;

        let elapsed = Instant::now().duration_since(start);
        assert!(matches!(result, Err(TcpFallbackError::Timeout)));
        assert!(elapsed >= BLACKHOLE_QUERY_TIMEOUT, "{:?}", elapsed);
        assert!(
            elapsed < BLACKHOLE_QUERY_TIMEOUT + Duration::from_millis(500),
            "{:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn tcp_fallback_past_deadline_times_out() {
        let (addr, _stub) = tcp_stub(TcpStubBehavior::Stall).await;
        let start = Instant::now();

        let result = tcp_fallback(addr, &fallback_query(), start).await;

        assert!(matches!(result, Err(TcpFallbackError::Timeout)));
        assert!(Instant::now().duration_since(start) < Duration::from_millis(100));
    }
}
