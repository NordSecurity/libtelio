use crate::error::Result as DnsResult;
use crate::{
    packet_decoder::{find_nord_query, normalize_qname, parse_dns_query_packet, DnsParseError},
    packet_encoder::{DnsBuildError, DnsResponseBuilder},
    resolver::Resolver,
    udp_forwarder::UdpForwarder,
    upstream::UpstreamList,
    zone::{AuthoritativeZone, ClonableZones, ForwardZone, NordZone, Records, NORD_ZONE},
};
use async_trait::async_trait;
use hickory_server::{
    authority::MessageRequest,
    proto::{rr::LowerName, serialize::binary::BinDecodable},
    server::{Protocol, Request},
};
use neptun::noise::{Tunn, TunnResult};
use pnet_packet::{
    dns::{DnsPacket, DnsQuery},
    ip::{IpNextHeaderProtocol, IpNextHeaderProtocols},
    ipv4::{checksum, Ipv4Packet, MutableIpv4Packet},
    ipv6::{Ipv6Packet, MutableIpv6Packet},
    tcp::{MutableTcpPacket, TcpFlags, TcpPacket},
    udp::{ipv4_checksum, ipv6_checksum, MutableUdpPacket, UdpPacket},
    Packet,
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
};
use telio_model::constants::DNS_PORT;
use telio_model::features::TtlValue;
use tokio::sync::{RwLock, RwLockMappedWriteGuard, RwLockWriteGuard, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Duration;
use tokio::{net::UdpSocket, sync::Mutex};

use telio_utils::{format_hex, telio_log_debug, telio_log_error, telio_log_trace, telio_log_warn};

use thiserror::Error;

const IPV4_HEADER: usize = 20; // bytes
pub(crate) const IPV6_HEADER: usize = 40; // bytes
pub(crate) const MAX_PACKET: usize = 2048;
pub(crate) const UDP_HEADER: usize = 8;
const TCP_MIN_HEADER: usize = 20;
const MAX_CONCURRENT_QUERIES: usize = 256;
const IDLE_TIME: Duration = Duration::from_secs(1);

/// Timeout for one upstream DNS query attempt
pub(crate) const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
/// Time after which a forwarded DNS query is given up, across all upstreams
pub(crate) const TOTAL_QUERY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
enum PacketError {
    #[error("Empty request packet")]
    EmptyPacket,

    #[error("Invalid IP version: {0}")]
    InvalidIpVersion(u8),

    #[error("Invalid IP packet")]
    InvalidIpPacket,

    #[error("Unsupported protocol for DNS request")]
    InvalidProtocol,

    #[error("Invalid UDP checksum")]
    InvalidUdpChecksum,

    #[error("Invalid DNS port: {0}")]
    InvalidDnsPort(u16),

    #[error("Failed to build IP packet")]
    IpPacketCreationFailed,

    #[error("Failed to build UDP packet")]
    UdpPacketCreationFailed,

    #[error("Failed to build TCP packet from request packet")]
    TcpPacketCreationFailed,

    #[error("Failed to decode DNS request")]
    DecodeMessageRequestFailed,

    #[error("Missing DNS request payload")]
    MissingDnsRequest,

    #[error("DNS lookup failed: {0}")]
    LookupFailed(Box<dyn std::error::Error + Send + Sync>),

    #[error("DNS parse error: {0}")]
    DnsParseFailed(DnsParseError),

    #[error("Failed building DNS response packet: {0}")]
    DnsResponseBuildFailed(DnsBuildError),

    #[error("Out of bounds on response packet buffer")]
    ResponseBufferOverflow,

    #[error("Failed to build MutableUdpPacket for response packet")]
    MutableUdpPacketCreationFailed,

    #[error("Failed to build MutableTcpPacket for response packet")]
    MutableTcpPacketCreationFailed,

    #[error("Failed to build MutableIpv4Packet for response packet")]
    MutableIpv4PacketCreationFailed,

    #[error("Failed to build MutableIpv6Packet for response packet")]
    MutableIpv6PacketCreationFailed,
}

/// NameServer is a server that stores the DNS records.
#[async_trait]
pub trait NameServer {
    /// Start the server.
    ///
    /// Server will listen on `socket`, expect connections from `peer` and will
    /// reply to `dst_address`.
    async fn start(&self, peer: Arc<Mutex<Tunn>>, socket: Arc<UdpSocket>);
    /// Stop the server.
    async fn stop(&self);
    /// Configure list of forward DNS servers for zone '.'.
    async fn forward(&self, to: &[IpAddr]) -> DnsResult<()>;
    /// Configure list of forward DNS servers with explicit socket addresses.
    async fn forward_to_addrs(&self, to: &[SocketAddr]) -> DnsResult<()>;
    /// Insert or update zone records used by the server.
    async fn upsert(&self, zone: &str, records: &Records, ttl_value: TtlValue) -> DnsResult<()>;
    /// Drop every entry from the forward zone's resolver cache.
    async fn flush_forward_cache(&self);
}

/// Helper to update wg timers
async fn update_wg_timers(
    peer: &Arc<Mutex<Tunn>>,
    socket: &Arc<UdpSocket>,
    sender_addr: SocketAddr,
) {
    let mut sending_buffer = vec![0u8; MAX_PACKET];
    loop {
        // Drain update_timers until Done or Error is returned
        let res = peer.lock().await.update_timers(&mut sending_buffer);
        match res {
            TunnResult::WriteToNetwork(packet) => {
                if let Err(e) = socket.send_to(packet, sender_addr).await {
                    telio_log_warn!("[DNS] Failed to send timer update packet: {:?}", e)
                };
            }
            TunnResult::Err(e) => {
                telio_log_warn!("[DNS] Failed to update Tunn timers: {:?}", e);
                break;
            }
            _ => break,
        };
    }
}

/// Local name server.
#[derive(Default)]
pub struct LocalNameServer {
    /// .nord peers zone
    nord_zone: NordZone,
    zones: Arc<ClonableZones>,
    task_handle: Option<JoinHandle<()>>,
    forwarder: Option<UdpForwarder>,
    upstreams: Arc<Mutex<UpstreamList>>,
    /// Typed handle to the same forward zone that is stored, type-erased, in
    /// `zones`. Both hold the same `Arc`, so this stays in sync across the
    /// copy-on-write clones of `ClonableZones`. Kept so the resolver cache can
    /// be flushed without downcasting out of `Box<dyn AuthorityObject>`.
    forward_zone: Option<Arc<ForwardZone>>,
}

impl LocalNameServer {
    /// Create a new `LocalNameServer` with forwarding dns servers from `forward_ips`
    /// configured for zone `.`.
    pub async fn new(
        forward_ips: &[IpAddr],
        use_raw_forwarder: bool,
    ) -> DnsResult<Arc<RwLock<Self>>> {
        let upstreams = Arc::new(Mutex::new(UpstreamList::default()));
        let raw_forwarder: Option<UdpForwarder> = if use_raw_forwarder {
            Some(UdpForwarder::new(upstreams.clone(), UPSTREAM_TIMEOUT, TOTAL_QUERY_TIMEOUT).await?)
        } else {
            None
        };
        let ns = Arc::new(RwLock::new(LocalNameServer {
            nord_zone: NordZone::new(),
            zones: Arc::new(ClonableZones::new()),
            task_handle: None,
            forwarder: raw_forwarder,
            upstreams,
            forward_zone: None,
        }));
        ns.forward(forward_ips).await?;
        Ok(ns)
    }

    async fn dns_service(
        peer: Arc<Mutex<Tunn>>,
        nameserver: Arc<RwLock<LocalNameServer>>,
        socket: Arc<UdpSocket>,
    ) {
        let mut receiving_buffer = vec![0u8; MAX_PACKET];
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES));

        // Remember where to send timer packets when idle.
        let mut last_sender: Option<SocketAddr> = None;
        let mut idle_timer = telio_utils::interval(IDLE_TIME);

        loop {
            tokio::select! {
                res = socket.recv_from(&mut receiving_buffer) => {
                    let (bytes_read, sender_addr) = match res {
                        Ok((bytes, sender_addr)) => (bytes, sender_addr),
                        Err(e) => {
                            telio_log_error!("[DNS] Failed to read bytes: {:?}", e);
                            continue;
                        }
                    };

                    if sender_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST)
                    {
                        telio_log_debug!(
                            "[DNS] Received packet from unexpected address: {:?}",
                            sender_addr
                        );
                        continue;
                    }

                    last_sender = Some(sender_addr);
                    idle_timer.reset();
                    update_wg_timers(&peer, &socket, sender_addr).await;

                    let peer = peer.clone();
                    let socket = socket.clone();
                    let nameserver = nameserver.clone();
                    let semaphore = semaphore.clone();
                    let in_bytes = Vec::from(receiving_buffer.get(..bytes_read).unwrap_or_default());

                    tokio::spawn(async move {
                        let mut sending_buffer = vec![0u8; MAX_PACKET];
                        let mut task_receiving_buffer = vec![0u8; MAX_PACKET];

                        let res = peer.lock().await.decapsulate(
                            None,
                            &in_bytes,
                            &mut sending_buffer,
                        );
                        match res {
                            // Handshake packets
                            TunnResult::WriteToNetwork(packet) => {
                                if let Err(e) = socket.send_to(packet, sender_addr).await {
                                    telio_log_warn!("[DNS] Failed to send handshake packet: {:?}", e);
                                    return;
                                };
                                let mut temporary_buffer = vec![0u8; MAX_PACKET];

                                while let TunnResult::WriteToNetwork(empty) =
                                peer.lock()
                                    .await
                                    .decapsulate(None, &[], &mut temporary_buffer)
                                {
                                    if let Err(e) = socket.send_to(empty, sender_addr).await {
                                        telio_log_warn!("[DNS] Failed to send handshake packet: {:?}", e);
                                        return;
                                    };
                                }
                            }
                            // DNS packets
                            TunnResult::WriteToTunnel(packet, _) => {
                                let _lease = match semaphore.acquire().await {
                                    Ok(lease) => lease,
                                    Err(_) => {
                                        telio_log_debug!("[DNS] Error semaphore.acquire()");
                                        return;
                                    }
                                };

                                let length = match LocalNameServer::process_packet(
                                    nameserver,
                                    packet,
                                    &mut task_receiving_buffer,
                                )
                                .await
                                {
                                    Ok(length) => length,
                                    Err(e) => {
                                        telio_log_debug!(
                                            "[DNS] {}. Offending request packet: [{:?}]",
                                            e,
                                            format_hex(packet)
                                        );
                                        return;
                                    }
                                };

                                let tunn_res = peer.lock().await.encapsulate(
                                    task_receiving_buffer.get(..length).unwrap_or(&[]),
                                    &mut sending_buffer,
                                );
                                match tunn_res {
                                    TunnResult::WriteToNetwork(dns) => {
                                        if let Err(e) = socket.send_to(dns, sender_addr).await {
                                            telio_log_warn!(
                                                "[DNS] Failed to send DNS query response: {:?}",
                                                e
                                            )
                                        };
                                    }
                                    TunnResult::Err(e) => {
                                        telio_log_warn!(
                                            "[DNS] Failed to encapsulate DNS query response: {:?}",
                                            e
                                        )
                                    }
                                    _ => {}
                                }
                            }
                            _ => {}
                        }
                    });
                },
                // LLT-5597: periodic tick to drive timers when there is no traffic
                _ = idle_timer.tick() => {
                    if let Some(last_sender) = last_sender {
                        telio_log_trace!("[DNS] Peer was idle, updating WG timers");
                        update_wg_timers(&peer, &socket, last_sender).await;
                    }
                }
                else => {
                    telio_log_warn!("[DNS] all select branches disabled");
                    return;
                }
            }
        }
    }

    async fn resolve_dns_request(
        nameserver: Arc<RwLock<LocalNameServer>>,
        request_info: &mut RequestInfo,
    ) -> Result<Vec<u8>, PacketError> {
        telio_log_debug!("Preparing DNS request");
        let dns_request = match &mut request_info.payload {
            PayloadRequestInfo::Udp {
                ref mut dns_request,
                ..
            } => dns_request.take().ok_or(PacketError::MissingDnsRequest)?,
            _ => return Ok(Vec::new()),
        };

        let dns_response = match dns_request {
            PayloadDestination::Local {
                id,
                recursion_desired,
                query,
            } => {
                telio_log_debug!(
                    "Local query for: {:?} {:?}",
                    query.qtype,
                    query.get_qname_parsed()
                );
                // lookup local zone for response
                let (response_kind, ttl) = {
                    let ns = nameserver.read().await;
                    (
                        ns.nord_zone.resolve_local_response(&query),
                        ns.nord_zone.ttl(),
                    )
                };

                telio_log_debug!("Local response: {:?}", response_kind);

                // build response packet bytes
                DnsResponseBuilder::new(id, query, ttl.0, response_kind, recursion_desired)
                    .build()
                    .map_err(PacketError::DnsResponseBuildFailed)?
            }
            PayloadDestination::Forward(raw_query) => {
                let raw_forwarder = {
                    let ns = nameserver.read().await;
                    ns.forwarder.clone()
                };
                if let Some(forwarder) = raw_forwarder {
                    telio_log_debug!(
                        "Forwarding raw DNS request from port {:?}",
                        request_info.dns_source_port(),
                    );
                    // TODO: LLT-7054: Remove once migration is fully validated
                    if let Some(dns_packet) = DnsPacket::new(&raw_query) {
                        telio_log_debug!(
                            "Request: id: {} is_response: {} opcode: {:?} recursion_desired: {} query_count: {} additional_count: {} rcode: {:?}",
                            dns_packet.get_id(),
                            dns_packet.get_is_response(),
                            dns_packet.get_opcode(),
                            dns_packet.get_is_recursion_desirable(),
                            dns_packet.get_query_count(),
                            dns_packet.get_additional_rr_count(),
                            dns_packet.get_rcode(),
                        );
                        for query in dns_packet.get_queries() {
                            telio_log_debug!(
                                "  qtype: {} qclass: {} qname: {}",
                                query.qtype,
                                query.qclass,
                                query.get_qname_parsed()
                            );
                        }
                    }

                    let response = forwarder
                        .query(&raw_query)
                        .await
                        .map_err(|e| PacketError::LookupFailed(Box::new(e)))?;

                    telio_log_debug!("Forwarder responded");
                    if let Some(dns_packet) = DnsPacket::new(&response) {
                        telio_log_debug!("Response: {:#?}", dns_packet);
                    }

                    response
                } else {
                    telio_log_debug!("Forwarding DNS request (hickory-server)");
                    let resolver = Resolver::new();
                    let zones = nameserver.zones().await;

                    let forward = MessageRequest::from_bytes(&raw_query)
                        .map_err(|_| PacketError::DecodeMessageRequestFailed)?;
                    let dns_request =
                        Request::new(forward, request_info.dns_source(), Protocol::Udp);
                    telio_log_debug!("DNS request: {:?}", &dns_request);

                    zones
                        .lookup(&dns_request, resolver.clone())
                        .await
                        .map_err(|e| PacketError::LookupFailed(Box::new(e)))?;

                    let dns_response = resolver.0.lock().await;
                    telio_log_debug!("Nameserver response: {:?}", &dns_response);
                    dns_response.to_vec()
                }
            }
        };

        Ok(dns_response)
    }

    async fn process_packet(
        nameserver: Arc<RwLock<LocalNameServer>>,
        request_packet: &[u8],
        response_packet: &mut [u8],
    ) -> Result<usize, PacketError> {
        let mut request_info = request_packet
            .first()
            .ok_or(PacketError::EmptyPacket)
            .and_then(|first_byte| match first_byte >> 4 {
                4 => LocalNameServer::process_ip_packet::<Ipv4Packet>(request_packet),
                6 => LocalNameServer::process_ip_packet::<Ipv6Packet>(request_packet),
                _ => Err(PacketError::InvalidIpVersion(first_byte >> 4)),
            })?;

        let dns_response =
            LocalNameServer::resolve_dns_request(nameserver, &mut request_info).await?;

        request_info.build_response_packet(&dns_response, response_packet)
    }

    fn process_ip_packet<'a, P: IpPacket<'a>>(
        request_packet: &'a [u8],
    ) -> Result<RequestInfo, PacketError> {
        let ip = P::try_from(request_packet).ok_or(PacketError::IpPacketCreationFailed)?;

        if !ip.check_valid() {
            return Err(PacketError::InvalidIpPacket);
        }

        let payload = match ip.next_level_protocol() {
            IpNextHeaderProtocols::Udp => {
                let udp_request =
                    UdpPacket::new(ip.payload()).ok_or(PacketError::UdpPacketCreationFailed)?;
                LocalNameServer::process_udp_packet(&udp_request, |udp_packet| {
                    ip.udp_checksum(udp_packet)
                })?
            }
            IpNextHeaderProtocols::Tcp => {
                let tcp_request =
                    TcpPacket::new(ip.payload()).ok_or(PacketError::TcpPacketCreationFailed)?;
                PayloadRequestInfo::Tcp {
                    source_port: tcp_request.get_source(),
                    destination_port: tcp_request.get_destination(),
                    next_sequence: tcp_request.get_sequence().wrapping_add(1),
                }
            }
            _ => {
                return Err(PacketError::InvalidProtocol);
            }
        };

        Ok(RequestInfo {
            ip: ip.ip_request_info(),
            payload,
        })
    }

    fn process_udp_packet<F: Fn(&UdpPacket) -> u16>(
        udp_request: &UdpPacket,
        get_checksum: F,
    ) -> Result<PayloadRequestInfo, PacketError> {
        // Validate UDP checksum
        if get_checksum(udp_request) != udp_request.get_checksum() {
            return Err(PacketError::InvalidUdpChecksum);
        }

        // Validate DNS port
        if udp_request.get_destination() != DNS_PORT {
            return Err(PacketError::InvalidDnsPort(udp_request.get_destination()));
        }

        let payload = udp_request.payload();

        let dns_request = match parse_dns_query_packet(payload) {
            Ok(packet) => {
                if let Some(query) =
                    find_nord_query(&packet).map_err(PacketError::DnsParseFailed)?
                {
                    // query for local .nord domain
                    Some(PayloadDestination::Local {
                        id: packet.get_id(),
                        recursion_desired: packet.get_is_recursion_desirable() == 1,
                        query,
                    })
                } else {
                    // not .nord, forward unchanged
                    Some(PayloadDestination::Forward(payload.to_vec()))
                }
            }
            Err(e) => {
                // malformed DNS query
                return Err(PacketError::DnsParseFailed(e));
            }
        };

        Ok(PayloadRequestInfo::Udp {
            source_port: udp_request.get_source(),
            destination_port: udp_request.get_destination(),
            dns_request,
        })
    }
}

/// Fuzzing entry point: exercises the synchronous decode spine of [`LocalNameServer::process_packet`]
#[cfg(feature = "fuzzing")]
pub fn fuzz_decode_packet(request_packet: &[u8]) {
    let Some(first_byte) = request_packet.first() else {
        return;
    };
    let _ = match first_byte >> 4 {
        4 => LocalNameServer::process_ip_packet::<Ipv4Packet>(request_packet),
        6 => LocalNameServer::process_ip_packet::<Ipv6Packet>(request_packet),
        _ => return,
    };
}

enum IpRequestInfo {
    V4 {
        source_ip: Ipv4Addr,
        destination_ip: Ipv4Addr,
        dscp: u8,
        ecn: u8,
        ttl: u8,
        identification: u16,
    },
    V6 {
        source_ip: Ipv6Addr,
        destination_ip: Ipv6Addr,
    },
}

impl IpRequestInfo {
    fn source_ip(&self) -> IpAddr {
        match self {
            IpRequestInfo::V4 { source_ip, .. } => IpAddr::V4(*source_ip),
            IpRequestInfo::V6 { source_ip, .. } => IpAddr::V6(*source_ip),
        }
    }

    fn compute_udp_checksum(&self, packet: &UdpPacket) -> u16 {
        match &self {
            IpRequestInfo::V4 {
                source_ip,
                destination_ip,
                ..
            } => ipv4_checksum(packet, destination_ip, source_ip),
            IpRequestInfo::V6 {
                source_ip,
                destination_ip,
                ..
            } => ipv6_checksum(packet, destination_ip, source_ip),
        }
    }
}

enum PayloadDestination {
    Local {
        id: u16,
        recursion_desired: bool,
        query: DnsQuery,
    },
    Forward(Vec<u8>),
}

enum PayloadRequestInfo {
    Udp {
        source_port: u16,
        destination_port: u16,
        dns_request: Option<PayloadDestination>,
    },
    Tcp {
        source_port: u16,
        destination_port: u16,
        next_sequence: u32,
    },
}

struct RequestInfo {
    ip: IpRequestInfo,
    payload: PayloadRequestInfo,
}

impl RequestInfo {
    fn dns_source(&self) -> SocketAddr {
        SocketAddr::new(self.ip.source_ip(), self.dns_source_port())
    }

    fn dns_source_port(&self) -> u16 {
        match self.payload {
            PayloadRequestInfo::Udp { source_port, .. }
            | PayloadRequestInfo::Tcp { source_port, .. } => source_port,
        }
    }

    fn build_response_packet(
        &self,
        dns_response: &[u8],
        response_packet: &mut [u8],
    ) -> Result<usize, PacketError> {
        let payload_header = match self.payload {
            PayloadRequestInfo::Udp { .. } => UDP_HEADER,
            PayloadRequestInfo::Tcp { .. } => TCP_MIN_HEADER,
        };
        let ip_header_length =
            self.build_ip_header(payload_header + dns_response.len(), response_packet)?;

        self.build_payload(ip_header_length, dns_response, response_packet)
    }

    fn build_ip_header(
        &self,
        payload_length: usize,
        response_packet: &mut [u8],
    ) -> Result<usize, PacketError> {
        match &self.ip {
            IpRequestInfo::V4 {
                source_ip,
                destination_ip,
                dscp,
                ecn,
                ttl,
                identification,
            } => {
                let mut ip_response = MutableIpv4Packet::new(response_packet)
                    .ok_or(PacketError::MutableIpv4PacketCreationFailed)?;

                ip_response.set_version(4);
                ip_response.set_header_length((IPV4_HEADER / 4) as u8);
                ip_response.set_dscp(*dscp);
                ip_response.set_ecn(*ecn);
                ip_response.set_total_length((IPV4_HEADER + payload_length) as u16);
                ip_response.set_flags(2);
                ip_response.set_identification(*identification);
                match self.payload {
                    PayloadRequestInfo::Udp { .. } => {
                        ip_response.set_next_level_protocol(IpNextHeaderProtocols::Udp)
                    }
                    PayloadRequestInfo::Tcp { .. } => {
                        ip_response.set_next_level_protocol(IpNextHeaderProtocols::Tcp)
                    }
                }
                ip_response.set_ttl(*ttl);
                ip_response.set_source(*destination_ip);
                ip_response.set_destination(*source_ip);
                ip_response.set_checksum(0);
                ip_response.set_checksum(checksum(&ip_response.to_immutable()));

                telio_log_debug!("IP response: {:?}", &ip_response);
                Ok(IPV4_HEADER)
            }
            IpRequestInfo::V6 {
                source_ip,
                destination_ip,
            } => {
                let mut ip_response = MutableIpv6Packet::new(response_packet)
                    .ok_or(PacketError::MutableIpv6PacketCreationFailed)?;

                ip_response.set_version(6);
                ip_response.set_traffic_class(0);
                ip_response.set_flow_label(0);
                ip_response.set_payload_length(payload_length as u16);
                match self.payload {
                    PayloadRequestInfo::Udp { .. } => {
                        ip_response.set_next_header(IpNextHeaderProtocols::Udp)
                    }
                    PayloadRequestInfo::Tcp { .. } => {
                        ip_response.set_next_header(IpNextHeaderProtocols::Tcp)
                    }
                }
                ip_response.set_hop_limit(255);
                ip_response.set_source(*destination_ip);
                ip_response.set_destination(*source_ip);

                telio_log_debug!("IP response: {:?}", &ip_response);
                Ok(IPV6_HEADER)
            }
        }
    }

    fn build_payload(
        &self,
        ihl: usize,
        dns_response: &[u8],
        response_packet: &mut [u8],
    ) -> Result<usize, PacketError> {
        match self.payload {
            PayloadRequestInfo::Udp {
                source_port,
                destination_port,
                ..
            } => {
                let length = ihl + UDP_HEADER + dns_response.len();
                let buffer_slice = response_packet
                    .get_mut(ihl..length)
                    .ok_or(PacketError::ResponseBufferOverflow)?;

                let mut udp_response = MutableUdpPacket::new(buffer_slice)
                    .ok_or(PacketError::MutableUdpPacketCreationFailed)?;

                udp_response.set_source(destination_port);
                udp_response.set_destination(source_port);
                udp_response.set_length((UDP_HEADER + dns_response.len()) as u16);
                udp_response.set_payload(dns_response);
                udp_response.set_checksum(0);
                udp_response
                    .set_checksum(self.ip.compute_udp_checksum(&udp_response.to_immutable()));

                telio_log_debug!("UDP response: {:?}", &udp_response);
                Ok(length)
            }
            PayloadRequestInfo::Tcp {
                source_port,
                destination_port,
                next_sequence,
            } => {
                let length = ihl + TCP_MIN_HEADER;
                let buffer_slice = response_packet
                    .get_mut(ihl..length)
                    .ok_or(PacketError::ResponseBufferOverflow)?;
                let mut tcp_response = MutableTcpPacket::new(buffer_slice)
                    .ok_or(PacketError::MutableTcpPacketCreationFailed)?;

                tcp_response.set_source(destination_port);
                tcp_response.set_destination(source_port);
                tcp_response.set_sequence(next_sequence);
                tcp_response.set_flags(TcpFlags::RST);
                tcp_response.set_checksum(0);
                let checksum = match self.ip {
                    IpRequestInfo::V4 {
                        source_ip,
                        destination_ip,
                        ..
                    } => pnet_packet::tcp::ipv4_checksum(
                        &tcp_response.to_immutable(),
                        &source_ip,
                        &destination_ip,
                    ),
                    IpRequestInfo::V6 {
                        source_ip,
                        destination_ip,
                    } => pnet_packet::tcp::ipv6_checksum(
                        &tcp_response.to_immutable(),
                        &source_ip,
                        &destination_ip,
                    ),
                };
                tcp_response.set_checksum(checksum);

                telio_log_debug!("TCP response: {:?}", &tcp_response);
                Ok(length)
            }
        }
    }
}

trait IpPacket<'a>: Sized + Packet {
    fn try_from(buffer: &'a [u8]) -> Option<Self>;
    fn ip_request_info(&self) -> IpRequestInfo;
    fn udp_checksum(&self, udp_packet: &UdpPacket<'_>) -> u16;
    fn check_valid(&self) -> bool;
    fn next_level_protocol(&self) -> IpNextHeaderProtocol;
}

impl<'a> IpPacket<'a> for Ipv4Packet<'a> {
    fn try_from(buffer: &'a [u8]) -> Option<Self> {
        Self::new(buffer)
    }

    fn ip_request_info(&self) -> IpRequestInfo {
        IpRequestInfo::V4 {
            source_ip: self.get_source(),
            destination_ip: self.get_destination(),
            dscp: self.get_dscp(),
            ecn: self.get_ecn(),
            ttl: self.get_ttl(),
            identification: self.get_identification(),
        }
    }

    fn udp_checksum(&self, udp_packet: &UdpPacket<'_>) -> u16 {
        ipv4_checksum(udp_packet, &self.get_source(), &self.get_destination())
    }

    fn check_valid(&self) -> bool {
        if self.get_version() != 4 {
            return false; // Non IPv4
        }
        if self.get_header_length() < 5 {
            return false; // IPv4->IHL < 5
        }
        if checksum(self) != self.get_checksum() {
            return false; // Invalid checksum
        }
        true
    }

    fn next_level_protocol(&self) -> IpNextHeaderProtocol {
        self.get_next_level_protocol()
    }
}

impl<'a> IpPacket<'a> for Ipv6Packet<'a> {
    fn try_from(buffer: &'a [u8]) -> Option<Self> {
        Self::new(buffer)
    }

    fn ip_request_info(&self) -> IpRequestInfo {
        IpRequestInfo::V6 {
            source_ip: self.get_source(),
            destination_ip: self.get_destination(),
        }
    }

    fn udp_checksum(&self, udp_packet: &UdpPacket<'_>) -> u16 {
        ipv6_checksum(udp_packet, &self.get_source(), &self.get_destination())
    }

    fn check_valid(&self) -> bool {
        if self.get_version() != 6 {
            return false; // Non IPv6
        }
        if self.get_payload_length() as usize != self.payload().len() {
            return false;
        }
        true
    }

    fn next_level_protocol(&self) -> IpNextHeaderProtocol {
        self.get_next_header()
    }
}

#[async_trait]
trait WithZones {
    async fn zones(&self) -> Arc<ClonableZones>;
    async fn zones_mut(&self) -> RwLockMappedWriteGuard<ClonableZones>;
}

#[async_trait]
impl WithZones for Arc<RwLock<LocalNameServer>> {
    async fn zones(&self) -> Arc<ClonableZones> {
        self.read().await.zones.clone()
    }

    async fn zones_mut(&self) -> RwLockMappedWriteGuard<ClonableZones> {
        RwLockWriteGuard::map(self.write().await, |this| Arc::make_mut(&mut this.zones))
    }
}

#[async_trait]
impl NameServer for Arc<RwLock<LocalNameServer>> {
    async fn upsert(&self, zone: &str, records: &Records, ttl_value: TtlValue) -> DnsResult<()> {
        if normalize_qname(zone) == NORD_ZONE {
            let mut ns = self.write().await;
            ns.nord_zone.upsert(records, ttl_value)?;
        }

        // TODO: LLT-7054: Remove AuthoritativeZone once migration is fully validated
        let azone = Arc::new(AuthoritativeZone::new(zone, records, ttl_value).await?);
        self.zones_mut()
            .await
            .upsert(LowerName::from_str(zone)?, Box::new(azone));

        Ok(())
    }

    async fn forward(&self, to: &[IpAddr]) -> DnsResult<()> {
        let forward_zone = Arc::new(ForwardZone::new(".", to).await?);
        let root = LowerName::from_str(".")?;

        // Scope each guard explicitly: `zones_mut` holds a write guard on the
        // whole LocalNameServer, so it must be released before taking `write()`
        // below, otherwise this would deadlock on itself.
        {
            self.zones_mut()
                .await
                .upsert(root, Box::new(forward_zone.clone()));
        }
        {
            // Both copies share one Arc, so flushing through this handle affects
            // the zone that actually serves queries.
            self.write().await.forward_zone = Some(forward_zone);
        }

        let upstreams: Vec<SocketAddr> =
            to.iter().map(|ip| SocketAddr::new(*ip, DNS_PORT)).collect();
        self.forward_to_addrs(&upstreams).await?;

        Ok(())
    }

    async fn flush_forward_cache(&self) {
        // Clone the handle and release the read guard before touching the
        // resolver, so the nameserver lock is never held across the cache lock.
        let forward_zone = self.read().await.forward_zone.clone();
        if let Some(forward_zone) = forward_zone {
            forward_zone.flush_cache();
            telio_log_debug!("Flushed MagicDNS forward resolver cache");
        }
    }

    async fn forward_to_addrs(&self, to: &[SocketAddr]) -> DnsResult<()> {
        let upstreams = self.read().await.upstreams.clone();
        upstreams.lock().await.set(to.to_vec());
        Ok(())
    }

    // TODO: maybe report or recover in case of thread panic
    async fn stop(&self) {
        if let Some(handle) = &self.read().await.task_handle {
            handle.abort();
        }
    }

    #[allow(clippy::unwrap_used)]
    async fn start(&self, peer: Arc<Mutex<Tunn>>, socket: Arc<UdpSocket>) {
        let nameserver = self.clone();
        self.write().await.task_handle = Some(tokio::spawn(LocalNameServer::dns_service(
            peer, nameserver, socket,
        )));
        telio_log_trace!("start_sucessfull");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet_encoder::DNS_HEADER_OFFSET;
    use crate::zone::{Records, NORD_ZONE, QCLASS_ANY};
    use hickory_server::proto::{
        op::{Message, Query},
        rr::Name,
        serialize::binary::{BinDecoder, BinEncodable},
    };
    use pnet_packet::dns::{
        DnsClass, DnsClasses, DnsTypes, MutableDnsPacket, Opcode, Opcodes, Retcode, Retcodes,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    const USE_RAW_FORWARDER: bool = true;

    fn dns_request(host: String) -> Request {
        let mut question = Message::new();
        let mut query = Query::new();
        query.set_name(Name::from_str(&host).unwrap());
        question.add_query(query);
        let message_request = MessageRequest::from_bytes(&question.to_bytes().unwrap()).unwrap();

        Request::new(
            message_request,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080),
            Protocol::Udp,
        )
    }

    /// Raw forwarder nameserver with `peer.nord` in the zone, and the socket that is its upstream
    async fn nord_nameserver() -> (Arc<RwLock<LocalNameServer>>, UdpSocket) {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns = LocalNameServer::new(&[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))], USE_RAW_FORWARDER)
            .await
            .unwrap();
        ns.forward_to_addrs(&[upstream.local_addr().unwrap()])
            .await
            .unwrap();
        let mut records = Records::new();
        records.insert(
            "peer.nord".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5))],
        );
        ns.upsert("nord", &records, TtlValue(60)).await.unwrap();
        (ns, upstream)
    }

    /// Question of type A for the name made of `labels`
    fn question(labels: &[&str], qclass: DnsClass) -> DnsQuery {
        let mut qname = Vec::new();
        for label in labels {
            qname.push(label.len() as u8);
            qname.extend_from_slice(label.as_bytes());
        }
        qname.push(0);
        DnsQuery {
            qname,
            qtype: DnsTypes::A,
            qclass,
            payload: vec![],
        }
    }

    /// DNS query with `opcode` and `questions`
    fn dns_query(opcode: Opcode, questions: &[DnsQuery]) -> Vec<u8> {
        let mut bytes = vec![0u8; DNS_HEADER_OFFSET];
        let mut header = MutableDnsPacket::new(&mut bytes).unwrap();
        header.set_id(0x1234);
        header.set_opcode(opcode);
        header.set_is_recursion_desirable(1);
        header.set_query_count(questions.len() as u16);

        for question in questions {
            bytes.extend_from_slice(&question.qname);
            bytes.extend_from_slice(&question.qtype.0.to_be_bytes());
            bytes.extend_from_slice(&question.qclass.0.to_be_bytes());
        }
        bytes
    }

    /// `dns_payload` as an IPv4 UDP packet to the DNS port
    fn dns_request_packet(dns_payload: &[u8]) -> Vec<u8> {
        let udp_seg = build_udp_segment(12345, DNS_PORT, dns_payload);
        build_ipv4_packet(IpNextHeaderProtocols::Udp, &udp_seg)
    }

    /// Rcode and answer count of the reply to `dns_payload`, which must not reach `upstream`
    async fn local_reply_to(
        ns: &Arc<RwLock<LocalNameServer>>,
        upstream: &UdpSocket,
        dns_payload: &[u8],
    ) -> (Retcode, u16) {
        let request = dns_request_packet(dns_payload);
        let mut response = vec![0u8; MAX_PACKET];
        let mut forwarded = [0u8; 512];

        let len = tokio::select! {
            result = LocalNameServer::process_packet(ns.clone(), &request, &mut response) => {
                result.unwrap()
            }
            _ = upstream.recv_from(&mut forwarded) => panic!("Query reached the upstream"),
        };

        let ip = Ipv4Packet::new(&response[..len]).unwrap();
        let udp = UdpPacket::new(ip.payload()).unwrap();
        dns_parser::Packet::parse(udp.payload()).expect("reply must parse as DNS");
        let reply = DnsPacket::new(udp.payload()).unwrap();
        (reply.get_rcode(), reply.get_response_count())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn dns_lookup() {
        let entry_name = String::from("pashka.nord.");
        let mut records = Records::new();
        records.insert(
            entry_name.clone(),
            vec![IpAddr::V4(Ipv4Addr::new(100, 69, 69, 69))],
        );
        let nameserver =
            LocalNameServer::new(&[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))], USE_RAW_FORWARDER)
                .await
                .unwrap();
        nameserver
            .upsert(NORD_ZONE, &records, TtlValue(60))
            .await
            .unwrap();
        let request = dns_request(entry_name.clone());
        let resolver = Resolver::new();
        nameserver
            .zones()
            .await
            .lookup(&request, resolver.clone())
            .await
            .unwrap();
        let buf = resolver.0.lock().await;
        let mut decoder = BinDecoder::new(&buf);
        let answers = Message::read(&mut decoder).unwrap().take_answers();
        assert_eq!(answers.len(), 1);
        assert_ne!(
            answers
                .iter()
                .find(|&answer| answer.name().to_string() == entry_name),
            None
        );
    }

    #[tokio::test]
    async fn zones_are_lazily_copied_on_write_access() {
        let name1 = "test.nord.".to_owned();
        let mut records = Records::new();
        records.insert(
            name1.clone(),
            vec![IpAddr::V4(Ipv4Addr::new(100, 69, 69, 69))],
        );
        let nameserver =
            LocalNameServer::new(&[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))], USE_RAW_FORWARDER)
                .await
                .unwrap();
        let raw_read_ptr1 = Arc::as_ptr(&nameserver.zones().await);
        nameserver
            .upsert(NORD_ZONE, &records, TtlValue(60))
            .await
            .unwrap();
        let raw_read_ptr2 = Arc::as_ptr(&nameserver.zones().await);
        assert_eq!(raw_read_ptr1, raw_read_ptr2);

        let name2 = "test.nord2.".to_owned();
        let mut records = Records::new();
        records.insert(
            name2.clone(),
            vec![IpAddr::V4(Ipv4Addr::new(100, 69, 69, 69))],
        );

        let read_ptr3 = nameserver.zones().await;
        nameserver
            .upsert("nord2.", &records, TtlValue(60))
            .await
            .unwrap();
        let raw_read_ptr4 = Arc::as_ptr(&nameserver.zones().await);
        assert_ne!(Arc::as_ptr(&read_ptr3), raw_read_ptr4);

        let zones = nameserver.zones().await;
        assert!(zones.contains(&LowerName::from_str("nord").unwrap()));
        assert!(zones.contains(&LowerName::from_str("nord2").unwrap()));
    }

    #[tokio::test]
    async fn forward_zones_are_cloned_too() {
        let name1 = "test.nord.".to_owned();
        let mut records = Records::new();
        records.insert(
            name1.clone(),
            vec![IpAddr::V4(Ipv4Addr::new(100, 69, 69, 69))],
        );
        let nameserver =
            LocalNameServer::new(&[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))], USE_RAW_FORWARDER)
                .await
                .unwrap();
        nameserver
            .upsert(NORD_ZONE, &records, TtlValue(60))
            .await
            .unwrap();

        let zones = nameserver.zones().await;
        assert!(zones.contains(&LowerName::from_str(".").unwrap()));
        assert!(zones.contains(&LowerName::from_str("nord").unwrap()));
    }

    #[tokio::test]
    async fn nameserver_creates_forwarder_when_raw_flag_set() {
        let nameserver =
            LocalNameServer::new(&[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))], USE_RAW_FORWARDER)
                .await
                .unwrap();

        let ns = nameserver.read().await;
        assert!(ns.forwarder.is_some());
    }

    #[tokio::test]
    async fn forward_updates_shared_upstreams() {
        let nameserver = LocalNameServer::new(&[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))], false)
            .await
            .unwrap();
        {
            let ns = nameserver.read().await;
            let state = ns.upstreams.lock().await;
            assert_eq!(
                state.addrs(),
                [SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                    DNS_PORT
                )]
            );
        }

        nameserver
            .forward(&[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))])
            .await
            .unwrap();

        let ns = nameserver.read().await;
        let state = ns.upstreams.lock().await;
        assert_eq!(
            state.addrs(),
            [SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                DNS_PORT
            )]
        );
    }

    #[tokio::test]
    async fn nameserver_skips_forwarder_by_default() {
        let nameserver = LocalNameServer::new(&[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))], false)
            .await
            .unwrap();

        let ns = nameserver.read().await;
        assert!(ns.forwarder.is_none());
    }

    // PacketError internal unit tests

    const SRC_IPV4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const DST_IPV4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    /// Helper: build IPv4 packet with the given next-level protocol and payload.
    fn build_ipv4_packet(protocol: IpNextHeaderProtocol, payload: &[u8]) -> Vec<u8> {
        let total_len = IPV4_HEADER + payload.len();
        let mut buf = vec![0u8; total_len];
        {
            let mut ip = MutableIpv4Packet::new(&mut buf).unwrap();
            ip.set_version(4);
            ip.set_header_length(5);
            ip.set_total_length(total_len as u16);
            ip.set_ttl(64);
            ip.set_next_level_protocol(protocol);
            ip.set_source(SRC_IPV4);
            ip.set_destination(DST_IPV4);
            ip.set_payload(payload);
            ip.set_checksum(0);
            ip.set_checksum(checksum(&ip.to_immutable()));
        }
        buf
    }

    /// Helper: build UDP segment with correct IPv4 checksum for SRC_IPV4 / DST_IPV4.
    fn build_udp_segment(src_port: u16, dst_port: u16, data: &[u8]) -> Vec<u8> {
        let len = UDP_HEADER + data.len();
        let mut buf = vec![0u8; len];
        {
            let mut udp = MutableUdpPacket::new(&mut buf).unwrap();
            udp.set_source(src_port);
            udp.set_destination(dst_port);
            udp.set_length(len as u16);
            udp.set_payload(data);
            udp.set_checksum(0);
            udp.set_checksum(ipv4_checksum(&udp.to_immutable(), &SRC_IPV4, &DST_IPV4));
        }
        buf
    }

    /// Helper to create local NameServer (used to test packet processing)
    async fn test_nameserver() -> Arc<RwLock<LocalNameServer>> {
        LocalNameServer::new(&[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))], false)
            .await
            .unwrap()
    }

    // Tests PacketError::EmptyPacket
    #[tokio::test]
    async fn packet_error_empty_packet() {
        let ns = test_nameserver().await;
        let mut response = vec![0u8; MAX_PACKET];
        let result = LocalNameServer::process_packet(ns, &[], &mut response).await;
        assert!(matches!(result, Err(PacketError::EmptyPacket)));
    }

    // Tests PacketError::InvalidIpVersion
    #[tokio::test]
    async fn packet_error_invalid_ip_version() {
        let ns = test_nameserver().await;
        let mut response = vec![0u8; MAX_PACKET];
        // Version 3: first byte 0x30, 0x30 >> 4 == 3
        let result = LocalNameServer::process_packet(ns, &[0x30], &mut response).await;
        assert!(matches!(result, Err(PacketError::InvalidIpVersion(3))));
    }

    // Tests PacketError::IpPacketCreationFailed
    #[test]
    fn packet_error_ip_packet_creation_failed() {
        // Buffer too short for a 20-byte IPv4 header
        let short = [0x45; 4];
        let result = LocalNameServer::process_ip_packet::<Ipv4Packet>(&short);
        assert!(matches!(result, Err(PacketError::IpPacketCreationFailed)));
    }

    // Tests PacketError::InvalidIpPacket
    #[test]
    fn packet_error_invalid_ip_packet() {
        let mut packet = build_ipv4_packet(IpNextHeaderProtocols::Udp, &[0; UDP_HEADER]);
        // Corrupt TTL (byte 8) so the IP checksum no longer matches
        packet[8] ^= 0xFF;
        let result = LocalNameServer::process_ip_packet::<Ipv4Packet>(&packet);
        assert!(matches!(result, Err(PacketError::InvalidIpPacket)));
    }

    // Tests PacketError::InvalidProtocol
    #[test]
    fn packet_error_invalid_protocol() {
        let packet = build_ipv4_packet(IpNextHeaderProtocols::Icmp, &[0; 8]);
        let result = LocalNameServer::process_ip_packet::<Ipv4Packet>(&packet);
        assert!(matches!(result, Err(PacketError::InvalidProtocol)));
    }

    // Tests PacketError::UdpPacketCreationFailed
    #[test]
    fn packet_error_udp_packet_creation_failed() {
        // Valid IPv4 header with UDP protocol, but only 2 bytes of payload (need 8)
        let packet = build_ipv4_packet(IpNextHeaderProtocols::Udp, &[0; 2]);
        let result = LocalNameServer::process_ip_packet::<Ipv4Packet>(&packet);
        assert!(matches!(result, Err(PacketError::UdpPacketCreationFailed)));
    }

    // Tests PacketError::TcpPacketCreationFailed
    #[test]
    fn packet_error_tcp_packet_creation_failed() {
        // Valid IPv4 header with TCP protocol, but only 2 bytes of payload (need 20)
        let packet = build_ipv4_packet(IpNextHeaderProtocols::Tcp, &[0; 2]);
        let result = LocalNameServer::process_ip_packet::<Ipv4Packet>(&packet);
        assert!(matches!(result, Err(PacketError::TcpPacketCreationFailed)));
    }

    // Tests PacketError::InvalidUdpChecksum
    #[test]
    fn packet_error_invalid_udp_checksum() {
        let mut udp_seg = build_udp_segment(12345, DNS_PORT, &[0; 4]);
        // Corrupt UDP checksum (bytes 6-7)
        udp_seg[6] ^= 0xFF;
        let packet = build_ipv4_packet(IpNextHeaderProtocols::Udp, &udp_seg);
        let result = LocalNameServer::process_ip_packet::<Ipv4Packet>(&packet);
        assert!(matches!(result, Err(PacketError::InvalidUdpChecksum)));
    }

    // Tests PacketError::InvalidDnsPort
    #[test]
    fn packet_error_invalid_dns_port() {
        let udp_seg = build_udp_segment(12345, 80, &[0; 4]);
        let packet = build_ipv4_packet(IpNextHeaderProtocols::Udp, &udp_seg);
        let result = LocalNameServer::process_ip_packet::<Ipv4Packet>(&packet);
        assert!(matches!(result, Err(PacketError::InvalidDnsPort(80))));
    }

    // Tests PacketError::DecodeMessageRequestFailed
    #[tokio::test]
    async fn packet_error_decode_message_request_failed() {
        // A DNS payload that passes parse_dns_query_packet() (pnet is lenient) but fails
        // MessageRequest::from_bytes() (hickory-dns is stricter).
        //
        // DNS header: ID=0x1234, flags=0x0100 (standard query, RD=1),
        // QDCOUNT=1, all other counts=0.
        // Question section: a valid label "a" (0x01, 0x61) followed by root (0x00),
        // but QTYPE and QCLASS are missing — pnet reads query_count from header and
        // doesn't validate the question body, but hickory requires complete QTYPE+QCLASS.
        #[rustfmt::skip]
        let dns_payload: &[u8] = &[
            0x12, 0x34, // ID
            0x01, 0x00, // flags: QR=0 (query), opcode=0 (standard), RD=1
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            // Question name: "a." (label len=1, 'a', root terminator)
            0x01, b'a', 0x00,
            // QTYPE and QCLASS intentionally missing → hickory fails to decode
        ];
        let udp_seg = build_udp_segment(12345, DNS_PORT, dns_payload);
        let packet = build_ipv4_packet(IpNextHeaderProtocols::Udp, &udp_seg);
        let ns = test_nameserver().await;
        let mut response = vec![0u8; MAX_PACKET];
        let result = LocalNameServer::process_packet(ns, &packet, &mut response).await;
        assert!(matches!(
            result,
            Err(PacketError::DecodeMessageRequestFailed)
        ));
    }

    // Tests PacketError::MutableIpv4PacketCreationFailed
    #[test]
    fn packet_error_mutable_ipv4_packet_creation_failed() {
        let info = RequestInfo {
            ip: IpRequestInfo::V4 {
                source_ip: SRC_IPV4,
                destination_ip: DST_IPV4,
                dscp: 0,
                ecn: 0,
                ttl: 64,
                identification: 0,
            },
            payload: PayloadRequestInfo::Udp {
                source_port: 12345,
                destination_port: DNS_PORT,
                dns_request: None,
            },
        };
        let mut buf = vec![0u8; 4]; // too small for 20-byte IPv4 header
        let result = info.build_ip_header(0, &mut buf);
        assert!(matches!(
            result,
            Err(PacketError::MutableIpv4PacketCreationFailed)
        ));
    }

    // Tests PacketError::MutableIpv6PacketCreationFailed
    #[test]
    fn packet_error_mutable_ipv6_packet_creation_failed() {
        let info = RequestInfo {
            ip: IpRequestInfo::V6 {
                source_ip: Ipv6Addr::LOCALHOST,
                destination_ip: Ipv6Addr::LOCALHOST,
            },
            payload: PayloadRequestInfo::Udp {
                source_port: 12345,
                destination_port: DNS_PORT,
                dns_request: None,
            },
        };
        let mut buf = vec![0u8; 4]; // too small for 40-byte IPv6 header
        let result = info.build_ip_header(0, &mut buf);
        assert!(matches!(
            result,
            Err(PacketError::MutableIpv6PacketCreationFailed)
        ));
    }

    // Tests PacketError::ResponseBufferOverflow
    #[test]
    fn packet_error_response_buffer_overflow() {
        let info = RequestInfo {
            ip: IpRequestInfo::V4 {
                source_ip: SRC_IPV4,
                destination_ip: DST_IPV4,
                dscp: 0,
                ecn: 0,
                ttl: 64,
                identification: 0,
            },
            payload: PayloadRequestInfo::Udp {
                source_port: 12345,
                destination_port: DNS_PORT,
                dns_request: None,
            },
        };
        let dns_response = vec![0u8; 100];
        // Too small buffer: here is a room for IP header but not for UDP header + 100-byte payload
        let mut buf = vec![0u8; IPV4_HEADER + 4];
        let result = info.build_payload(IPV4_HEADER, &dns_response, &mut buf);
        assert!(matches!(result, Err(PacketError::ResponseBufferOverflow)));
    }

    #[tokio::test]
    async fn nord_query_is_answered_locally() {
        let (ns, upstream) = nord_nameserver().await;
        let peer_nord = |qclass| question(&["peer", "nord"], qclass);
        let answered = (Retcodes::NoError, 1);
        let nxdomain = (Retcodes::RecordNotExists, 0);

        let cases = [
            (peer_nord(DnsClasses::IN), answered),
            // a dot inside one label
            (question(&["peer.nord"], DnsClasses::IN), answered),
            // a trailing space in the last label
            (question(&["peer", "nord "], DnsClasses::IN), answered),
            (peer_nord(QCLASS_ANY), answered),
            (peer_nord(DnsClasses::CH), nxdomain),
        ];
        for (query, expected) in cases {
            let dns_payload = dns_query(Opcodes::StandardQuery, &[query]);

            assert_eq!(
                local_reply_to(&ns, &upstream, &dns_payload).await,
                expected,
                "{:02x?}",
                dns_payload
            );
        }
    }

    #[tokio::test]
    async fn nord_query_that_is_an_error_is_dropped() {
        let (ns, _upstream) = nord_nameserver().await;
        let (l63, l57) = ("a".repeat(63), "a".repeat(57));
        // 256 bytes on the wire
        let long_name = question(&[&l63, &l63, &l63, &l57, "nord"], DnsClasses::IN);
        let request = dns_request_packet(&dns_query(Opcodes::StandardQuery, &[long_name]));

        let mut response = vec![0u8; MAX_PACKET];
        let result = LocalNameServer::process_packet(ns, &request, &mut response).await;

        assert!(matches!(
            result,
            Err(PacketError::DnsParseFailed(DnsParseError::InvalidName))
        ));
    }

    #[tokio::test]
    async fn query_that_is_not_nord_reaches_the_upstream() {
        let (ns, upstream) = nord_nameserver().await;
        let example_com = |qclass| question(&["example", "com"], qclass);
        let example_org = question(&["example", "org"], DnsClasses::IN);

        let cases = [
            dns_query(Opcodes::StandardQuery, &[example_com(DnsClasses::CH)]),
            dns_query(Opcodes::ServerStatusRequest, &[example_com(DnsClasses::IN)]),
            dns_query(
                Opcodes::StandardQuery,
                &[example_com(DnsClasses::IN), example_org],
            ),
        ];
        for dns_payload in cases {
            let request = dns_request_packet(&dns_payload);
            let mut response = vec![0u8; MAX_PACKET];
            let mut received = [0u8; 512];

            let len = tokio::select! {
                result = upstream.recv_from(&mut received) => result.unwrap().0,
                result = LocalNameServer::process_packet(ns.clone(), &request, &mut response) => {
                    panic!("Expected the query at the upstream, got: {:?}", result)
                }
            };

            // the forwarder replaces the ID, skip the first 2 bytes
            assert_eq!(&received[2..len], &dns_payload[2..]);
        }
    }
}
