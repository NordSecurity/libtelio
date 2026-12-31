use crate::{
    bind_tun,
    error::{DnsIoError, ErrorVariant, Result},
    LocalNameServer, NameServer, Records,
};
use async_trait::async_trait;
use ipnet::IpNet;
use neptun::noise::{obfuscation::Obfuscation, Tunn};
use std::net::IpAddr;
use std::{net::SocketAddr, sync::Arc};
use telio_crypto::{PublicKey, SecretKey};
use telio_wg::uapi::Peer;
use telio_wg::Tun;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, RwLock};
use x25519_dalek::{PublicKey as PublicKeyDalek, StaticSecret};

use telio_model::{
    constants::{
        DNS_VIRTUAL_PEER_IPV4, DNS_VIRTUAL_PEER_IPV6, DNS_VIRTUAL_PEER_ON_EXIT_IPV4,
        DNS_VIRTUAL_PEER_ON_EXIT_IPV6,
    },
    features::{FeatureDns, TtlValue},
};

//debug tools
use telio_utils::{telio_log_debug, telio_log_error};

/// A trait for managing dns resolver server instance.
#[cfg_attr(any(test, feature = "mockall"), mockall::automock)]
#[async_trait]
pub trait DnsResolver {
    /// Start the server.
    async fn start(&self);
    /// Stop the server.
    async fn stop(&self);
    /// Insert or update zone records used by the server.
    async fn upsert(&self, zone: &str, records: &Records, ttl_value: TtlValue) -> Result<()>;
    /// Configure list of forward DNS servers for zone '.'.
    async fn forward(&self, to: &[IpAddr]) -> Result<()>;
    /// Drop every entry from the forwarding resolver's cache.
    async fn flush_cache(&self);
    /// Get public key of this DNS server.
    fn public_key(&self) -> PublicKey;
    /// Get Peer of this DNS server with selected allowed IPs.
    fn get_peer(&self, allowed_ips: Vec<IpNet>) -> Peer;
    /// Get default allowed IPs of this DNS server.
    fn get_default_dns_allowed_ips(&self) -> Vec<IpNet>;
    /// Get allowed IPs when connected to exit node.
    fn get_exit_connected_dns_allowed_ips(&self) -> Vec<IpNet>;
    /// Get DNS server IP addresses when connected to exit node.
    fn get_remote_exit_node_dns_servers(&self) -> Vec<IpAddr>;
    /// Change DNS peer's public key
    async fn set_peer_public_key(&self, key: PublicKey);
}

/// Dns resolver server that can be run in process.
pub struct LocalDnsResolver {
    socket: Arc<UdpSocket>,
    secret_key: SecretKey,
    peer: Arc<Mutex<Tunn>>,
    socket_port: u16,
    obfuscation: Obfuscation,
    nameserver: Arc<RwLock<LocalNameServer>>,
    /// Controls if it is allowed to reconfigure DNS peer when exit node is
    /// (dis)connected.
    pub auto_switch_ips: bool,
}

impl LocalDnsResolver {
    /// Creates new instance of `LocalDnsResolver`.
    pub async fn new(
        public_key: &PublicKey,
        forward_ips: &[IpAddr],
        tun: Option<&Tun>,
        dns_features: &FeatureDns,
        obfuscation: Obfuscation,
    ) -> Result<Self> {
        let socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .map_err(DnsIoError::BindDnsSocket)?;

        let socket_port = socket
            .local_addr()
            .map_err(DnsIoError::GetSocketAddr)?
            .port();

        bind_tun::set_tun(tun).map_err(DnsIoError::ConfigureTunnel)?;

        // DNS secret key
        let dns_secret_key = SecretKey::gen();

        // Telio public key
        let telio_public_key: PublicKeyDalek = PublicKeyDalek::from(public_key.0);

        let use_raw_forwarder = dns_features.use_raw_forwarder.unwrap_or(false);

        let nameserver = LocalNameServer::new(forward_ips, use_raw_forwarder).await?;

        let auto_switch_ips = dns_features
            .exit_dns
            .as_ref()
            .is_some_and(|feature| feature.auto_switch_dns_ips.unwrap_or(true));

        Ok(LocalDnsResolver {
            socket: Arc::new(socket),
            secret_key: dns_secret_key.clone(),
            peer: Arc::new(Mutex::new(
                Tunn::new(
                    StaticSecret::from(dns_secret_key.into_bytes()),
                    telio_public_key,
                    None,
                    None,
                    0,
                    None,
                    obfuscation,
                )
                .map_err(|e| ErrorVariant::CreateTunnel(e.to_string()))?,
            )),
            socket_port,
            obfuscation,
            nameserver,
            auto_switch_ips,
        })
    }
}

#[async_trait]
impl DnsResolver for LocalDnsResolver {
    async fn start(&self) {
        self.nameserver
            .start(self.peer.clone(), self.socket.clone())
            .await;
    }

    async fn stop(&self) {
        telio_log_debug!("Dns - stop");
        self.nameserver.stop().await;
    }

    async fn upsert(&self, zone: &str, records: &Records, ttl_value: TtlValue) -> Result<()> {
        telio_log_debug!("Dns - upsert {:?} {:?}", zone, records);
        self.nameserver.upsert(zone, records, ttl_value).await
    }

    async fn forward(&self, to: &[IpAddr]) -> Result<()> {
        telio_log_debug!("Dns - forward {:?}", to);
        self.nameserver.forward(to).await
    }

    async fn flush_cache(&self) {
        telio_log_debug!("Dns - flush_cache");
        self.nameserver.flush_forward_cache().await;
    }

    fn public_key(&self) -> PublicKey {
        let static_secret = &StaticSecret::from(self.secret_key.clone().into_bytes());
        telio_log_debug!(
            "Dns - public_key: {:?}",
            PublicKeyDalek::from(static_secret)
        );
        PublicKey(PublicKeyDalek::from(static_secret).to_bytes())
    }

    fn get_peer(&self, allowed_ips: Vec<IpNet>) -> Peer {
        Peer {
            public_key: self.public_key(),
            endpoint: Some(([127, 0, 0, 1], self.socket_port).into()),
            allowed_ips,
            ..Default::default()
        }
    }

    fn get_default_dns_allowed_ips(&self) -> Vec<IpNet> {
        vec![
            IpAddr::V4(DNS_VIRTUAL_PEER_IPV4).into(),
            IpAddr::V4(DNS_VIRTUAL_PEER_ON_EXIT_IPV4).into(),
            IpAddr::V6(DNS_VIRTUAL_PEER_IPV6).into(),
            IpAddr::V6(DNS_VIRTUAL_PEER_ON_EXIT_IPV6).into(),
        ]
    }

    fn get_exit_connected_dns_allowed_ips(&self) -> Vec<IpNet> {
        vec![
            IpAddr::V4(DNS_VIRTUAL_PEER_IPV4).into(),
            IpAddr::V6(DNS_VIRTUAL_PEER_IPV6).into(),
        ]
    }

    fn get_remote_exit_node_dns_servers(&self) -> Vec<IpAddr> {
        vec![
            IpAddr::V4(DNS_VIRTUAL_PEER_ON_EXIT_IPV4),
            IpAddr::V6(DNS_VIRTUAL_PEER_ON_EXIT_IPV6),
        ]
    }

    async fn set_peer_public_key(&self, pubkey: PublicKey) {
        let peer = match Tunn::new(
            StaticSecret::from(self.secret_key.clone().into_bytes()),
            PublicKeyDalek::from(pubkey.0),
            None,
            None,
            0,
            None,
            self.obfuscation,
        ) {
            Ok(peer) => peer,
            Err(err) => {
                telio_log_error!("Failed to change public key for DNS peer: {err}");
                return;
            }
        };

        *self.peer.lock().await = peer;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telio_crypto::SecretKey;

    #[tokio::test]
    async fn test_get_default_dns_allowed_ips() {
        let resolver = LocalDnsResolver::new(
            &SecretKey::gen().public(),
            &[],
            None,
            &FeatureDns::default(),
            Obfuscation::Off,
        )
        .await
        .unwrap();
        assert_eq!(
            vec![
                "100.64.0.2/32".parse::<IpNet>().unwrap(),
                "100.64.0.3/32".parse::<IpNet>().unwrap(),
                "fd74:656c:696f::2/128".parse::<IpNet>().unwrap(),
                "fd74:656c:696f::3/128".parse::<IpNet>().unwrap(),
            ],
            resolver.get_default_dns_allowed_ips()
        );
    }

    #[tokio::test]
    async fn test_get_exit_connected_dns_allowed_ips() {
        let resolver = LocalDnsResolver::new(
            &SecretKey::gen().public(),
            &[],
            None,
            &FeatureDns::default(),
            Obfuscation::Off,
        )
        .await
        .unwrap();
        assert_eq!(
            vec![
                "100.64.0.2/32".parse::<IpNet>().unwrap(),
                "fd74:656c:696f::2/128".parse::<IpNet>().unwrap(),
            ],
            resolver.get_exit_connected_dns_allowed_ips()
        );
    }

    #[tokio::test]
    async fn test_get_remote_exit_node_dns_servers() {
        let resolver = LocalDnsResolver::new(
            &SecretKey::gen().public(),
            &[],
            None,
            &FeatureDns::default(),
            Obfuscation::Off,
        )
        .await
        .unwrap();
        assert_eq!(
            vec![
                "100.64.0.3".parse::<IpAddr>().unwrap(),
                "fd74:656c:696f::3".parse::<IpAddr>().unwrap(),
            ],
            resolver.get_remote_exit_node_dns_servers()
        );
    }
}
