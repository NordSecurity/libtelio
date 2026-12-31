mod wg_controller;

use async_trait::async_trait;
use telio_crypto::{PublicKey, SecretKey};
#[cfg(feature = "enable_firewall")]
use telio_firewall::firewall::{Firewall, StatefulFirewall};
use telio_lana::init_lana;
use telio_network_monitors::monitor::LocalInterfacesObserver;
use telio_network_monitors::{local_interfaces::SystemGetIfAddrs, monitor::NetworkMonitor};
use telio_pq::PostQuantum;
use telio_proto::{
    ConnectionError, Error as EnsError, ErrorNotificationService, HeartbeatMessage, KeepaliveConfig,
};
use telio_proxy::{Config as ProxyConfig, Io as ProxyIo, Proxy, UdpProxy};
use telio_relay::{
    derp::Config as DerpConfig, multiplexer::Multiplexer, DerpKeepaliveConfig, DerpRelay,
    SortedServers,
};
use telio_sockets::{NativeProtector, Protector, SocketPool};
use telio_starcast::{
    starcast_peer::{Config as StarcastPeerConfig, StarcastPeer},
    transport::{Config as StarcastTransportConfig, Transport},
};
use telio_task::{
    io::{chan, mc_chan, mc_chan::Tx, Chan, McChan},
    task_exec, BoxAction, Runtime as TaskRuntime, Task,
};

use telio_traversal::UpgradeSyncTrait;
use telio_traversal::{
    connectivity_check,
    cross_ping_check::{CrossPingCheck, CrossPingCheckTrait, Io as CpcIo, UpgradeController},
    endpoint_providers::{
        self,
        local::LocalInterfacesEndpointProvider,
        stun::{StunEndpointProvider, StunServer},
        upnp::UpnpEndpointProvider,
        EndpointProvider,
    },
    last_rx_time_provider::{TimeSinceLastRxProvider, WireGuardTimeSinceLastRxProvider},
    ping_pong_handler::PingPongHandler,
    SessionKeeper, SessionKeeperTrait, UpgradeRequestChangeEvent, UpgradeSync,
    WireGuardEndpointCandidateChangeEvent,
};

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
use telio_sockets::native;

use telio_nurse::{
    aggregator::ConnectivityDataAggregator, config::AggregatorConfig,
    config::Config as NurseConfig, data::MeshConfigUpdateEvent,
    MeshnetEntities as NurseMeshnetEntities, Nurse, NurseIo,
};
use telio_wg as wg;
#[cfg(target_os = "windows")]
use telio_wg::LinkDetectionObserver;

use thiserror::Error as TError;
use tokio::{
    runtime::{Builder, Runtime as AsyncRuntime},
    sync::{broadcast::error::RecvError, Mutex},
    time::Interval,
};

use telio_dns::{DnsResolver, LocalDnsResolver, Records};

use telio_dns::bind_tun;
use wg::uapi::{self, PeerState};

use std::{
    collections::{hash_map::Entry, HashMap, HashSet},
    future::Future,
    io::Error as IoError,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Once, Weak},
    time::Duration,
};

#[cfg(feature = "enable_firewall")]
use std::io;

use cfg_if::cfg_if;
use futures::FutureExt;

use telio_utils::{
    commit_sha,
    exponential_backoff::{self, ExponentialBackoff, ExponentialBackoffBounds},
    get_ip_stack, interval, telio_log_debug, telio_log_error, telio_log_info, telio_log_warn,
    tokio::{Monitor, ThreadTracker},
    version_tag, Instant,
};

use telio_model::{
    config::{Config, Peer, PeerBase, Server as DerpServer},
    constants::{VPN_EXTERNAL_IPV4, VPN_INTERNAL_IPV4},
    event::{Event, Set},
    features::{FeaturePersistentKeepalive, Features, Obfuscation, PathType},
    mesh::{ExitNode, LinkState, Node, NodeState},
    tp_lite_stats::{DnsRedirect, TpLiteStatsCallback, TpLiteStatsOptions},
    validation::validate_nickname,
    EndpointMap,
};

#[cfg(target_os = "android")]
use telio_network_monitors::monitor::PATH_CHANGE_BROADCAST;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
static NETWORK_PATH_MONITOR_START: Once = Once::new();
static CRYPTO_PROVIDER_INIT: Once = Once::new();

pub use wg::{
    uapi::Event as WGEvent, uapi::Interface, AdapterType, DynamicWg, Error as AdapterError,
    FirewallInboundCb, FirewallOutboundCb, LinkDetection, Tun, WireGuard,
};

#[cfg(test)]
use wg::tests::AdapterExpectation;

use crate::{
    connection_config::ConnectionConfig,
    hide_thread_id_in_logs,
    logging::{logs_dropped_since_last_checked, logs_dropped_until_now, LOG_CENSOR},
};

#[derive(Debug, TError)]
pub enum ErrorVariant {
    #[error("Driver already started.")]
    AlreadyStarted,
    #[error("Driver not started.")]
    NotStarted,
    #[error("Meshnet not configured.")]
    MeshnetNotConfigured,
    #[error("Adapter is misconfigured: {0}.")]
    AdapterConfig(String),
    #[error("Private key does not match meshnet config's public key.")]
    BadPrivateKey,
    #[error("Public key in requested config does not match the device's private key.")]
    BadPublicKey,
    #[error("Invalid node configuration")]
    InvalidNode,
    #[error("Configured exit node is not a meshnet node and does not have an endpoint set")]
    EndpointNotProvided,
    #[error("Deleting non-existent node")]
    #[cfg(debug_assertions)]
    InvalidDelete,
    #[error("Meshnet IP is not set for the node")]
    NoMeshnetIP,
    #[error(transparent)]
    Adapter(#[from] AdapterError),
    #[error("Failed to build async runtime {0}")]
    AsyncRuntime(#[from] IoError),
    #[error("Failed to set fwmark for WG socket")]
    #[cfg(debug_assertions)]
    WgFwmark,
    #[error("DNS resolver error: {0}")]
    DnsResolverError(#[from] telio_dns::error::Error),
    #[error("DNS module should be disabled when executing this operation")]
    DnsNotDisabled,
    #[error("Failed to reconnect to DERP server")]
    #[cfg(debug_assertions)]
    FailedToReconnect,
    #[error("Failed to recover information about NAT")]
    #[cfg(debug_assertions)]
    FailedNatInfoRecover(std::io::Error),
    #[error("Failed to initialize libmoose: {0}")]
    #[cfg(debug_assertions)]
    LibmooseError(#[from] telio_lana::moose::Error),
    #[error("Failed to parse IP network")]
    IpNetworkError(#[from] ipnet::AddrParseError),
    #[error("Controller error")]
    ControllerError(#[from] wg_controller::Error),
    #[error("Proxy error")]
    ProxyError(#[from] telio_proxy::Error),
    #[error("Connectivity check error")]
    ConnectivityCheckError(#[from] connectivity_check::Error),
    #[error("Endpoint provider error")]
    EndpointProviderError(#[from] endpoint_providers::Error),
    #[error("Multiplexer error")]
    MultiplexerError(#[from] telio_relay::multiplexer::Error),
    #[error("Task execution error")]
    TaskExecError(#[from] telio_task::ExecError),
    #[error("Session keeper error: {0}")]
    SessionKeeperError(#[from] telio_traversal::session_keeper::Error),
    #[error("Upgrade sync error: {0}")]
    UpgradeSyncError(#[from] telio_traversal::upgrade_sync::Error),
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    #[error("Socket pool error")]
    #[cfg(debug_assertions)]
    SocketPoolError(#[from] telio_sockets::protector::platform::Error),
    #[error(transparent)]
    PostQuantum(#[from] telio_pq::Error),
    #[error("Cannot setup meshnet when the post quantum VPN is set up")]
    MeshnetUnavailableWithPQ,
    #[error("Connection upgrade failed - there is no session for key {0:?}")]
    #[cfg(debug_assertions)]
    NoSessionForKey(PublicKey),
    #[error("Pinger receive timeout")]
    PingerReceiveTimeout,
    #[error("Pinger received unexpected packet")]
    PingerReceiveUnexpected,
    #[error(transparent)]
    StarcastError(#[from] telio_starcast::starcast_peer::Error),
    #[error(transparent)]
    TransportError(#[from] telio_starcast::transport::Error),
    #[error("Events processing thread failed to start: {0}")]
    EventsProcessingThreadStartError(std::io::Error),
    #[error("Polling period cannot be zero")]
    PollingPeriodZero,
    #[error("Ens failure: {0:?}")]
    EnsFailure(#[from] Box<EnsError>),
    #[error("Exponential backoff error {0}")]
    ExponentialBackoffError(#[from] exponential_backoff::Error),
    #[cfg(feature = "enable_firewall")]
    #[error("Firewall init error: {0:?}")]
    FirewallError(#[from] telio_firewall::firewall::Error),
    #[error("Firewall loading error {0}")]
    #[cfg(debug_assertions)]
    FirewallLoadingError(#[from] libloading::Error),
    #[error("FirewallDisabled")]
    FirewallDisabled,
    #[error("FirewallUnsupported")]
    FirewallUnsupported,
}

telio_utils::traced_error! {
    /// Device error, carries the backtrace of the place where it was created
    pub struct Error(ErrorVariant);
    reuse_backtrace {
        ErrorVariant::Adapter(e) => e,
        ErrorVariant::DnsResolverError(e) => e,
        ErrorVariant::PostQuantum(e) => e,
        ErrorVariant::ProxyError(e) => e,
        ErrorVariant::EndpointProviderError(e) => e,
        ErrorVariant::ConnectivityCheckError(e) => e,
        ErrorVariant::SessionKeeperError(e) => e,
        ErrorVariant::UpgradeSyncError(e) => e,
        ErrorVariant::ExponentialBackoffError(e) => e,
    }
}

pub type Result<T = ()> = std::result::Result<T, Error>;

pub trait EventCb: Fn(Box<Event>) + Send + 'static {}
impl<T> EventCb for T where T: Fn(Box<Event>) + Send + 'static {}

#[derive(Default)]
pub struct DeviceConfig {
    pub private_key: SecretKey,
    pub adapter: AdapterType,
    pub fwmark: Option<u32>,
    pub name: Option<String>,
    pub tun: Option<Tun>,
    pub ext_if_filter: Option<Vec<String>>,
    pub mtu: Option<u32>,
}

pub struct Device {
    async_runtime: Option<Box<AsyncRuntime>>,
    event: Tx<Box<Event>>,
    rt: Option<Task<Runtime>>,
    protect: Option<Arc<dyn Protector>>,
    features: Features,
}

#[derive(Default)]
pub struct RequestedDeviceConfig {
    pub private_key: SecretKey,
    pub fwmark: Option<u32>,
}

impl RequestedDeviceConfig {
    pub fn from(device_config: &DeviceConfig) -> Self {
        Self {
            private_key: device_config.private_key.clone(),
            fwmark: device_config.fwmark,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RequestedExitNode {
    pub node: ExitNode,
    pub postquantum: bool,
    pub pq_upgrader_ip: Option<Ipv4Addr>,
}

impl RequestedExitNode {
    /// Checks whether `config` describes the same exit node connection
    fn matches_config(&self, config: &ConnectionConfig) -> bool {
        // Exhaustive on purpose: a new `ConnectionConfig` field fails to compile here,
        // so it has to be decided whether it is part of the comparison
        let ConnectionConfig {
            // Randomly generated when the app does not provide one
            identifier: _,
            public_key,
            allowed_ips,
            endpoint,
            // Checked by the caller through `self.postquantum`
            post_quantum: _,
            supported_ciphers,
            pq_upgrader_ip,
        } = config;

        self.node.public_key == *public_key
            && self.node.endpoint == *endpoint
            && self.node.allowed_ips == *allowed_ips
            && self.node.supported_ciphers == *supported_ciphers
            && self.pq_upgrader_ip == *pq_upgrader_ip
    }
}

#[derive(Default)]
pub struct RequestedState {
    // WireGuard interface configuration
    pub device_config: RequestedDeviceConfig,

    // A configuration as requested by libtelio.set_config(...) call, no modifications
    pub meshnet_config: Option<Config>,

    // An old meshnet configuration
    pub old_meshnet_config: Option<Config>,

    // The latest exit node passed by libtelio.connected_to_exit(...)
    pub exit_node: Option<RequestedExitNode>,

    // Private key which allows us to recognize if the incoming node event
    // is disconnection from VPN node
    pub last_exit_node: Option<ExitNode>,

    // Local DNS resolver config, passed by libtelio.enable_magic_dns(...)
    // this is a last known list of dns forward servers, to change back to in
    // case of disconnecting from non-vpn exit peer
    pub upstream_servers: Option<Vec<IpAddr>>,

    // Wireguard stun server that should be currently used
    pub wg_stun_server: Option<StunServer>,

    // Requested keepalive periods
    pub(crate) keepalive_periods: FeaturePersistentKeepalive,

    // Tunnel source IPs supplied by the integrating app via set_tunnel_src_ip(...).
    // When non-empty, the firewall rejects outbound packets whose source IP is
    // not one of these.
    pub tunnel_ips: Vec<IpAddr>,
}

pub struct MeshnetEntities {
    // Relay Multiplexer
    multiplexer: Arc<Multiplexer>,

    // DERP Relay client
    derp: Arc<DerpRelay>,

    // UDP proxy for supporting relayed WireGuard connections
    proxy: Arc<UdpProxy>,

    // Entities for direct wireguard connections
    direct: Option<DirectEntities>,

    // Starcast components for multicast support.
    starcast: Option<StarcastEntities>,

    // Keepalive sender
    session_keeper: Option<Arc<SessionKeeper>>,
}

#[derive(Default, Debug)]
pub struct MeshnetEntitiesLastState {
    endpoint_map: EndpointMap,
}

pub enum MeshnetState {
    Entities(MeshnetEntities),
    LastState(MeshnetEntitiesLastState),
}

impl MeshnetState {
    fn left(&self) -> Option<&MeshnetEntities> {
        if let Self::Entities(entities) = self {
            Some(entities)
        } else {
            None
        }
    }

    #[cfg(test)]
    #[track_caller]
    fn expect_left(&self, msg: &str) -> &MeshnetEntities {
        self.left().expect(msg)
    }

    #[cfg(test)]
    fn is_right(&self) -> bool {
        matches!(self, Self::LastState(_))
    }
}

pub struct Entities {
    // Wireguard interface
    wireguard_interface: Arc<DynamicWg>,

    // Shared meshnet status for WireGuard callbacks
    meshnet_on: Arc<Mutex<bool>>,

    // Internal DNS server
    dns: Arc<Mutex<DNS>>,

    // Internal firewall
    #[cfg(feature = "enable_firewall")]
    firewall: Option<Arc<StatefulFirewall>>,

    // Entities for meshnet connections
    meshnet: MeshnetState,

    // A place to control the sockets used by the libtelio
    // It is handy whenever sockets needs to be bound to some interface, fwmark'ed or just
    // receive/send buffers adjusted
    socket_pool: Arc<SocketPool>,

    // Nurse
    nurse: Option<Arc<Nurse>>,

    aggregator: Arc<ConnectivityDataAggregator>,

    postquantum_wg: telio_pq::Entity,

    network_monitor: NetworkMonitor,

    error_notification_service: Option<ErrorNotificationService>,
}

impl Entities {
    pub fn cross_ping_check(&self) -> Option<&Arc<CrossPingCheck>> {
        self.meshnet
            .left()
            .and_then(|m| m.direct.as_ref().map(|d| &d.cross_ping_check))
    }

    pub fn session_keeper(&self) -> Option<&Arc<SessionKeeper>> {
        self.meshnet.left().and_then(|m| m.session_keeper.as_ref())
    }

    fn endpoint_providers(&self) -> Vec<&Arc<dyn EndpointProvider>> {
        self.meshnet
            .left()
            .and_then(|m| {
                m.direct
                    .as_ref()
                    .map(|d| d.endpoint_providers.iter().collect())
            })
            .unwrap_or_default()
    }

    pub fn upgrade_sync(&self) -> Option<&Arc<UpgradeSync>> {
        self.meshnet
            .left()
            .and_then(|m| m.direct.as_ref().map(|d| &d.upgrade_sync))
    }

    pub fn starcast_vpeer(&self) -> Option<&Arc<StarcastPeer>> {
        self.meshnet
            .left()
            .and_then(|m| m.starcast.as_ref().map(|s| &s.virtual_peer))
    }
}

pub struct StarcastEntities {
    virtual_peer: Arc<StarcastPeer>,
    transport: Arc<Transport>,
}

pub struct DirectEntities {
    // Endpoint providers
    local_interfaces_endpoint_provider: Option<Arc<LocalInterfacesEndpointProvider>>,
    stun_endpoint_provider: Option<Arc<StunEndpointProvider>>,
    upnp_endpoint_provider: Option<Arc<UpnpEndpointProvider>>,

    // dyn EndpointProvider vector for ease of use
    endpoint_providers: Vec<Arc<dyn EndpointProvider>>,

    // Cross Ping connectivity check
    cross_ping_check: Arc<CrossPingCheck>,

    // Meshnet WG Connection upgrade synchronization
    upgrade_sync: Arc<UpgradeSync>,
}

pub struct EventListeners {
    wg_endpoint_publish_event_subscriber: chan::Rx<WireGuardEndpointCandidateChangeEvent>,
    wg_event_subscriber: chan::Rx<Box<WGEvent>>,
    wg_listen_port_subscriber: chan::Rx<Option<u16>>,
    derp_event_subscriber: mc_chan::Rx<Box<DerpServer>>,
    endpoint_upgrade_event_subscriber: chan::Rx<UpgradeRequestChangeEvent>,
    stun_server_subscriber: chan::Rx<Option<StunServer>>,
    post_quantum_subscriber: chan::Rx<telio_pq::Event>,
    error_notification_service_subscriber: chan::Rx<(ConnectionError, PublicKey)>,
}

pub struct EventPublishers {
    libtelio_event_publisher: mc_chan::Tx<Box<Event>>,

    /// Used to send local nodes to nurse component when there is a config update
    nurse_config_update_publisher: Option<Tx<Box<MeshConfigUpdateEvent>>>,

    /// Used to manually trigger a nurse event collection
    nurse_collection_trigger_publisher: Option<Tx<()>>,

    /// Used to manually trigger a qos collection
    qos_collection_trigger_publisher: Option<Tx<()>>,

    // Saved for meshnet entities
    wg_endpoint_publish_event_publisher: chan::Tx<WireGuardEndpointCandidateChangeEvent>,
    endpoint_upgrade_event_subscriber: chan::Tx<UpgradeRequestChangeEvent>,
    stun_server_publisher: chan::Tx<Option<StunServer>>,
    derp_events_publisher: mc_chan::Tx<Box<DerpServer>>,
}

// All of the instances and state required to run local DNS resolver for NordNames
#[derive(Default)]
pub struct DNS<D: DnsResolver = LocalDnsResolver> {
    // DNS resolver instance
    resolver: Option<D>,

    // A file descriptor for virtual host hosting the DNS server within libtelio used for
    // configuring routing on some platforms
    virtual_host_tun_fd: Option<Tun>,
}

struct Runtime {
    features: Features,

    /// Requested user configuration/state
    ///
    /// This represents currently requested user state without any modifications as configured by
    /// various libtelio calls, e.g. libtelio.set_config, libtelio.enable_magic_dns,
    /// libtelio.connect_to_exit_node etc. Note that this is desired state and not actual state,
    /// therefore this state may be different from reality even though the controllers will "try"
    /// their best to ensure that requested and actual states match
    requested_state: RequestedState,

    /// All device Entities
    ///
    /// Entities represents any component which may need some controlling. And may or may not have
    /// their own dedicated controllers. At the time of writing this comment, only the WireGuard
    /// interface controller existed
    entities: Entities,

    /// Event subscribers
    ///
    /// If any kind of event occurs, entities will announce them using channels. The event_listener
    /// goal is to keep all of the channels for incoming events. And then listen to them
    event_listeners: EventListeners,

    /// Event publishers
    ///
    /// In the same manner as there are event subscribers, which listen for internal events, the
    /// event publishers are used to publish libtelio_wide events to the integrators of the
    /// libtelio itself.
    event_publishers: EventPublishers,

    /// State polling interval
    ///
    /// Some of the events are time based, so just poll the whole state from time to time
    polling_interval: Interval,

    /// Store most recent reported event to the apps per node
    ///
    /// TODO: This is planned to be refactored into a bit better solution in https://github.com/NordSecurity/libtelio/pull/1021
    last_transmitted_event: HashMap<PublicKey, Node>,

    #[cfg(test)]
    /// MockedAdapter (tests)
    test_env: telio_wg::tests::Env,
}

impl Device {
    // Incoming changes should fix
    #[allow(clippy::unwrap_used)]
    pub fn new<F: EventCb>(
        features: Features,
        event_cb: F,
        protect: Option<Arc<dyn Protector>>,
    ) -> Result<Self> {
        CRYPTO_PROVIDER_INIT.call_once(|| {
            telio_proto::install_default_crypto_provider();
        });

        LOG_CENSOR.set_enabled(features.hide_user_data);
        hide_thread_id_in_logs(features.hide_thread_id);

        let version_tag = version_tag();
        let commit_sha = commit_sha();
        telio_log_info!("Created libtelio instance {}, {}", version_tag, commit_sha);

        telio_log_info!("libtelio is starting up with features : {:?}", features);

        if let Some(lana) = &features.lana {
            if init_lana(lana.event_path.clone(), version_tag.to_string(), lana.prod).is_err() {
                telio_log_error!("Failed to initialize lana")
            }
        }

        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
        NETWORK_PATH_MONITOR_START
            .call_once(telio_sockets::protector::platform::setup_network_path_monitor);

        let thread_tracker = Arc::new(parking_lot::Mutex::new(ThreadTracker::default()));

        let art = Builder::new_multi_thread()
            .worker_threads(num_cpus::get())
            .enable_io()
            .enable_time()
            .on_thread_start({
                let thread_tracker = thread_tracker.clone();
                move || thread_tracker.lock().on_thread_start()
            })
            .on_thread_stop({
                let thread_tracker = thread_tracker.clone();
                move || thread_tracker.lock().on_thread_stop()
            })
            .on_thread_park({
                let thread_tracker = thread_tracker.clone();
                move || thread_tracker.lock().on_thread_park()
            })
            .on_thread_unpark({
                let thread_tracker = thread_tracker.clone();
                move || thread_tracker.lock().on_thread_unpark()
            })
            .build()?;

        thread_tracker.start();

        let (event_tx, mut event_rx) = tokio::sync::broadcast::channel(256);

        let handle = std::thread::Builder::new()
            .name("libtelio-events".to_owned())
            .spawn(move || loop {
                match event_rx.blocking_recv() {
                    Ok(event) => event_cb(event),
                    Err(RecvError::Lagged(n)) => {
                        telio_log_warn!("Failed to receive new event, lagged: {n}")
                    }
                    Err(RecvError::Closed) => break,
                }
            });
        if let Err(e) = handle {
            telio_log_error!("Failed to start events thread: {e:?}");
            return Err(ErrorVariant::EventsProcessingThreadStartError(e).into());
        }

        Ok(Device {
            features,
            async_runtime: Some(Box::new(art)),
            event: event_tx,
            rt: None,
            protect,
        })
    }

    pub fn is_running(&self) -> bool {
        self.rt.is_some()
    }

    pub fn external_nodes(&self) -> Result<Vec<Node>> {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |s| s.external_nodes().await).await?
        })
    }

    pub fn start(&mut self, config: DeviceConfig) -> Result {
        if self.is_running() {
            return Err(ErrorVariant::AlreadyStarted.into());
        }

        self.rt = Some(self.async_runtime()?.block_on(async {
            let t = Task::start(
                Runtime::start(
                    self.event.clone(),
                    config,
                    self.features.clone(),
                    self.protect.clone(),
                )
                .boxed()
                .await?,
            );
            Ok::<Task<Runtime>, Error>(t)
        })?);

        Ok(())
    }

    pub fn stop(&mut self) {
        if let Some(rt) = self.rt.take() {
            if let Some(art) = &self.async_runtime {
                let _ = art.block_on(rt.stop());
                self.flush_events();
            }
        }
    }

    fn flush_events(&self) {
        if let Some(timeout) = self.features.flush_events_on_stop_timeout_seconds {
            let start_time = Instant::now();
            while !self.event.is_empty() {
                std::thread::sleep(Duration::from_millis(100));
                if timeout > 0 && start_time.elapsed().as_secs() >= timeout {
                    break;
                }
            }
        }
    }

    /// [Windows only] Retrieve the UUID of the interface
    ///
    /// This methods retrieves the UUID of the virtual interface created by device::start() call
    pub fn get_adapter_luid(&mut self) -> u64 {
        if let Some(art) = &self.async_runtime {
            let res: Result<u64> = art.block_on(async {
                task_exec!(self.rt()?, async move |rt| rt.get_adapter_luid().await).await?
            });
            res.unwrap_or(0)
        } else {
            0
        }
    }

    pub fn shutdown_art(&mut self) {
        let _ = self.async_runtime.take();
    }

    pub fn try_shutdown_art(&mut self, timeout: Duration) -> Result {
        let art = self.async_runtime.take();
        match art {
            Some(art) => {
                art.shutdown_timeout(timeout);
                Ok(())
            }
            None => Err(ErrorVariant::NotStarted.into()),
        }
    }

    /// Configure the private key of the WireGuard interface
    ///
    /// This methods sets the private key of the WireGuard interface. Note that it
    /// is only valid to call this method only on device instance which is currently
    /// not running. E.g. either before start()'ing or after stop()'ing it.
    pub fn set_private_key(&self, private_key: &SecretKey) -> Result {
        let private_key = private_key.clone(); //Going into async context, therefore just copy for lifetimes
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.set_private_key(&private_key).boxed().await
            })
            .await?
        })
    }

    /// Set the (u)tun file descriptor to be used by the adapter
    pub fn set_tun(&self, tun: Tun) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                let _guard = rt.entities.network_monitor.pause();
                rt.set_tun(tun).boxed().await
            })
            .await?
        })
    }

    /// Configure the external interface list on adapter.
    ///
    /// This methods sets the private key of the WireGuard interface. Note that it
    /// is only valid to call this method only on device instance which is currently
    /// not running. E.g. either before start()'ing or after stop()'ing it.
    pub fn set_ext_if_filter(&self, ext_if_filter: Vec<String>) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.set_ext_if_filter(ext_if_filter).boxed().await
            })
            .await?
        })
    }

    /// Configure the MTU of the adapter interface, `None` restores the adapter's own handling.
    pub fn set_adapter_mtu(&self, mtu: Option<u32>) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.set_adapter_mtu(mtu).boxed().await
            })
            .await?
        })
    }

    /// Retrieves currently configured private key for the interface
    pub fn get_private_key(&self) -> Result<SecretKey> {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| rt.get_private_key().await).await?
        })
    }

    /// [Linux only] Configure the fwmark used for encapsulated packets
    #[cfg(any(target_os = "linux", doc))]
    #[cfg_attr(docsrs, doc(cfg(target_os = "linux")))]
    pub fn set_fwmark(&self, fwmark: u32) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.set_fwmark(fwmark).boxed().await
            })
            .await?
        })
    }

    /// Configure meshnet
    ///
    /// This method sets the desired meshnet configuration
    pub fn set_config(&self, config: &Option<Config>) -> Result {
        let config = config.clone();
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.set_config(&config).boxed().await
            })
            .await?
        })
    }

    /// Register callback to get metrics and domains blocked by TP-Lite
    ///
    /// Requires firewall to be enabled through setting firewall field of Features object
    /// to a non-null value
    ///
    /// Passing empty list of IPs will disable the collection of TP-Lite stats
    pub fn enable_tp_lite_stats_collection(
        &self,
        config: TpLiteStatsOptions,
        collect_stats_cb: Box<dyn TpLiteStatsCallback>,
    ) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.enable_tp_lite_stats_collection(config, collect_stats_cb)
            })
            .await?
        })
    }

    /// Disable collection of TP-Lite stats
    pub fn disable_tp_lite_stats_collection(&self) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.disable_tp_lite_stats_collection()
            })
            .await?
        })
    }

    /// Set the TP-Lite DNS whitelisting configuration at runtime: the whitelisted
    /// domains and the (blocking, standard) DNS server redirect pairs, reconfiguring
    /// the firewall to redirect queries for these domains.
    ///
    /// Requires firewall to be enabled through setting firewall field of Features
    /// object to a non-null value.
    pub fn set_tp_lite_domain_whitelist(
        &self,
        domains: Vec<String>,
        redirects: Vec<DnsRedirect>,
    ) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.set_tp_lite_domain_whitelist(domains, redirects).await
            })
            .await?
        })
    }

    /// Notify device about network change event
    ///
    /// In some cases integrators may have better knowledge of the network state or state changes,
    /// therefore this method assumes, that a device has migrated from one network to the other,
    /// and adapts whatever is needed
    pub fn notify_network_change(&self) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.notify_network_change().await
            })
            .await?
        })
    }

    pub fn set_tunnel_src_ip(&self, src_ips: Vec<IpAddr>) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.set_tunnel_src_ip(src_ips).await
            })
            .await?
        })
    }

    pub fn notify_sleep(&self) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| rt.notify_sleep().await).await?
        })
    }

    pub fn notify_wakeup(&self) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| rt.notify_wakeup().await).await?
        })
    }

    /// Connect to exit node
    ///
    /// Exit node in this case may be the VPN server or another meshnet node. In the former case,
    /// new node is created and WireGuard tunnel is established to that node. In the latter case
    /// the specified (matched by public key) meshnet node is "promoted" to be the exit node
    pub fn connect_exit_node(&self, config: Arc<ConnectionConfig>) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.connect_exit_node(config).boxed().await
            })
            .await?
        })
    }

    /// Connect to exit node with post-quantum secure tunnel
    ///
    /// Exit node in this case may only be the VPN server.
    /// A new node is created and WireGuard post-quantum tunnel is established to that node.
    /// Meshnet is disallowed when forming a post-quantum tunnel and if it's enabled
    /// this call will error out.
    pub fn connect_vpn_post_quantum(&self, config: Arc<ConnectionConfig>) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.connect_exit_node_pq(config).boxed().await
            })
            .await?
        })
    }

    /// Disconnect from exit node
    ///
    /// Undoes the effects of calling device::connect_exit_node(), matching the node by public key
    pub fn disconnect_exit_node(&self, node_key: &PublicKey) -> Result {
        self.async_runtime()?.block_on(async {
            let node_key = *node_key;
            task_exec!(self.rt()?, async move |rt| {
                rt.disconnect_exit_node(&node_key).boxed().await
            })
            .await?
        })
    }

    /// Disconnects from any VPN and/or demotes any meshnet node to be a regular meshnet node
    /// instead of exit node
    pub fn disconnect_exit_nodes(&self) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.disconnect_exit_nodes().boxed().await
            })
            .await?
        })
    }

    fn rt(&self) -> Result<&Task<Runtime>> {
        self.rt
            .as_ref()
            .ok_or_else(|| ErrorVariant::NotStarted.into())
    }

    fn async_runtime(&self) -> Result<&AsyncRuntime> {
        match self.async_runtime.as_ref() {
            Some(art) => Ok(art),
            None => Err(ErrorVariant::NotStarted.into()),
        }
    }

    /// Enables DNS server
    ///
    /// DNS server hosted on a virtual host within device can be used to resolve the domain names
    /// of the meshnet nodes. If the DNS query sent to this server does not fall under .nord
    /// top-level-domain, the query is forwarded to one of the `upstream_servers`.
    pub fn enable_magic_dns(&self, upstream_servers: &[IpAddr]) -> Result {
        self.async_runtime()?.block_on(async {
            let upstream_servers = upstream_servers.to_vec();
            task_exec!(self.rt()?, async move |rt| {
                rt.start_dns(&upstream_servers).boxed().await
            })
            .await?
        })
    }

    /// Disables DNS server
    ///
    /// Undoes the effects of `device::enable_magic_dns()` call
    pub fn disable_magic_dns(&self) -> Result {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| rt.stop_dns().boxed().await).await?
        })
    }

    /// A artificial method causing panics
    ///
    /// Used only for testing purposes
    pub fn _panic(&self) -> Result {
        self.async_runtime()?
            .block_on(async { task_exec!(self.rt()?, async move |rt| rt._panic().await).await? })
    }

    /// Retrieves a reference to SocketPool. Use this instead of SocketPool::default() when possible
    pub fn get_socket_pool(&self) -> Result<Arc<SocketPool>> {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| rt.get_socket_pool().await).await?
        })
    }

    pub fn trigger_analytics_event(&self) -> Result<()> {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.trigger_analytics_event().await
            })
            .await?
        })
    }

    pub fn trigger_qos_collection(&self) -> Result<()> {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                rt.trigger_qos_collection().await
            })
            .await?
        })
    }

    pub fn receive_ping(&self) -> Result<String> {
        self.async_runtime()?.block_on(async {
            task_exec!(self.rt()?, async move |rt| {
                Box::pin(rt.receive_ping()).await
            })
            .await?
        })
    }

    pub fn generate_async_backtrace(&self) -> Result<()> {
        self.async_runtime()?.block_on(async { foo().await })
    }
}

// Test-only: a known chain of nested async calls (foo -> bar -> baz -> quux) used by
// `generate_async_backtrace`. nat-lab `test_backtrace.py` checks that the error backtrace
// resolves to exactly these functions and source lines, so moving them requires updating
// the expected line numbers in that test.
async fn foo() -> Result<()> {
    bar().await
}

async fn bar() -> Result<()> {
    baz().await
}

async fn baz() -> Result<()> {
    quux().await
}

async fn quux() -> Result<()> {
    Err(ErrorVariant::PollingPeriodZero.into())
}

impl Drop for Device {
    fn drop(&mut self) {
        if self.features.lana.is_some() {
            let _ = telio_lana::deinit_lana();
        }
    }
}

impl RequestedState {
    /// Requested exit node, without the details of how it was requested
    pub fn exit_node(&self) -> Option<&ExitNode> {
        self.exit_node.as_ref().map(|requested| &requested.node)
    }

    // A Convenience function to build a DNS records list from the requested meshnet config
    // This function does not take into account whether DNS is enabled or not. It simply builds a
    // list of hostname<->IP pairs out of currently requested meshnet nodes. If meshnet is disabled,
    // empty list is returned.
    pub fn collect_dns_records(&self) -> Records {
        self.meshnet_config
            .clone()
            .map_or(Vec::new(), |cfg| {
                [
                    cfg.peers.unwrap_or(Vec::new()),
                    vec![Peer {
                        base: cfg.this,
                        ..Default::default()
                    }],
                ]
                .concat()
            })
            .iter()
            .filter_map(|v| {
                v.ip_addresses
                    .as_ref()
                    .map(|ips| (v.hostname.0.to_owned().to_string(), ips.clone()))
            })
            .collect()
    }

    // Same as collect_dns_records() fn but for peers with defined nicknames.
    pub fn collect_dns_nickname_records(&self) -> Records {
        let to_record = |p: &PeerBase| {
            p.nickname
                .as_ref()
                .cloned()
                .and_then(|nick| p.ip_addresses.as_ref().cloned().map(|ips| (nick, ips)))
        };

        self.meshnet_config
            .iter()
            .flat_map(|cfg| {
                to_record(&cfg.this).into_iter().chain(
                    cfg.peers
                        .iter()
                        .flat_map(|peers| peers.iter())
                        .filter_map(|p| to_record(p)),
                )
            })
            .filter(|(nick, _)| validate_nickname(nick))
            .fold(Records::new(), |mut records, (mut nick, ip)| {
                nick.0 += ".nord";

                if let Entry::Vacant(e) = records.entry(nick.0.to_owned()) {
                    e.insert(ip);
                } else {
                    telio_log_warn!("Nickname is already assigned: {nick:?}. Ignore");
                }

                records
            })
    }
}

impl MeshnetEntities {
    async fn stop(mut self) -> MeshnetEntitiesLastState {
        macro_rules! stop_entity {
            ($entity: expr, $name: expr) => {{
                if let Ok(task) = $entity
                    .map(|m| m.stop())
                    .map_err(|_| {
                        telio_log_warn!(
                            "Oops, smething went wrong! Something is holding a strong reference to the {:?} instance.",
                            $name
                        );
                    }) {
                    task.await;
                } else {
                    telio_log_warn!("Oops, something went wrong while stopping {:?} tasks.", $name);
                }
            }}
        }

        macro_rules! stop_arc_entity {
            ($entity: expr, $name: expr) => {{
                stop_entity!(Arc::try_unwrap($entity), $name)
            }};
        }

        if let Some(direct) = self.direct.take() {
            // Arc dependency on CrossPingCheck
            stop_arc_entity!(direct.upgrade_sync, "UpgradeSync");
            // Arc dependency on endpoint providers
            stop_arc_entity!(direct.cross_ping_check, "CrossPingCheck");
            drop(direct.endpoint_providers);

            // Arc dependency on wireguard
            if let Some(local) = direct.local_interfaces_endpoint_provider {
                stop_arc_entity!(local, "LocalInterfacesEndpointProvider");
            }
            if let Some(stun) = direct.stun_endpoint_provider {
                stop_arc_entity!(stun, "StunEndpointProvider");
            }
            if let Some(upnp) = direct.upnp_endpoint_provider {
                stop_arc_entity!(upnp, "UpnpEndpointProvider");
            }
        }

        if let Some(sk) = self.session_keeper {
            stop_arc_entity!(sk, "SessionKeeper");
        }

        stop_arc_entity!(self.multiplexer, "Multiplexer");
        stop_arc_entity!(self.derp, "Derp");

        let endpoint_map = self.proxy.get_endpoint_map().await.unwrap_or_default();
        stop_arc_entity!(self.proxy, "UdpProxy");
        if let Some(starcast) = self.starcast {
            stop_arc_entity!(starcast.virtual_peer, "StarcastPeer");
            stop_arc_entity!(starcast.transport, "StarcastTransport");
        }

        MeshnetEntitiesLastState { endpoint_map }
    }
}

fn neptun_obfuscation(features: &Features) -> neptun::noise::obfuscation::Obfuscation {
    match features.wireguard.obfuscation {
        Obfuscation::Off => neptun::noise::obfuscation::Obfuscation::Off,
        Obfuscation::HeaderMask => neptun::noise::obfuscation::Obfuscation::HeaderMaskAndPadding,
    }
}

impl Runtime {
    async fn start(
        libtelio_wide_event_publisher: Tx<Box<Event>>,
        config: DeviceConfig,
        features: Features,
        protect: Option<Arc<dyn Protector>>,
    ) -> Result<Self> {
        let features = Runtime::sanitize_obfuscation(features, &config.adapter);

        #[cfg(feature = "enable_firewall")]
        let firewall = features
            .firewall
            .as_ref()
            .map(|fw_config| {
                StatefulFirewall::new(features.ipv6, fw_config.clone()).map_err(|err| {
                    telio_log_warn!("Failed to create StatefulFirewall: {:?}", err);
                    err
                })
            })
            .transpose()?
            .map(Arc::new);

        #[cfg(feature = "enable_firewall")]
        let firewall_process_inbound_callback = firewall.clone().map(|fw| {
            Arc::new(move |peer: &[u8; 32], packet: &mut [u8]| {
                fw.process_inbound_packet(peer, packet)
            }) as Arc<dyn Fn(&[u8; 32], &mut [u8]) -> bool + Send + Sync>
        });
        #[cfg(not(feature = "enable_firewall"))]
        let firewall_process_inbound_callback = None;

        #[cfg(feature = "enable_firewall")]
        let firewall_process_outbound_callback = firewall.clone().map(|fw| {
            Arc::new(
                move |peer: &[u8; 32], packet: &mut [u8], sink: &mut dyn io::Write| {
                    fw.process_outbound_packet(peer, packet, sink)
                },
            )
                as Arc<dyn Fn(&[u8; 32], &mut [u8], &mut dyn io::Write) -> bool + Send + Sync>
        });
        #[cfg(not(feature = "enable_firewall"))]
        let firewall_process_outbound_callback = None;

        #[cfg(feature = "enable_firewall")]
        let firewall_reset_connections = if features
            .firewall
            .as_ref()
            .is_some_and(|fw| fw.neptun_reset_conns())
        {
            firewall.clone().map(|fw| {
                Arc::new(move |exit_pubkey: &PublicKey, sink: &mut dyn io::Write| {
                    fw.reset_connections(exit_pubkey, sink)
                }) as Arc<dyn Fn(&PublicKey, &mut dyn io::Write) + Send + Sync>
            })
        } else {
            None
        };
        #[cfg(not(feature = "enable_firewall"))]
        let firewall_reset_connections = None;

        let socket_pool = Arc::new({
            if let Some(protect) = protect.clone() {
                SocketPool::new(protect)
            } else {
                SocketPool::new(NativeProtector::new(
                    #[cfg(target_os = "macos")]
                    features.is_test_env.unwrap_or(false),
                )?)
            }
        });
        if let Some(ext_if_filter) = &config.ext_if_filter {
            socket_pool.set_ext_if_filter(ext_if_filter);
        }

        #[allow(unused_mut)]
        let mut local_interfaces_observers: Vec<Weak<dyn LocalInterfacesObserver>> = Vec::new();
        #[cfg(feature = "enable_firewall")]
        if let Some(firewall) = firewall.as_ref() {
            let firewall_observer: Arc<dyn LocalInterfacesObserver> = firewall.clone();
            local_interfaces_observers.push(Arc::downgrade(&firewall_observer));
        }

        #[allow(clippy::manual_map)]
        let link_detection = if let Some(ld_config) = features.link_detection {
            #[cfg(target_os = "windows")]
            let ld_observer = {
                let ld_observer = Arc::new(LinkDetectionObserver::new(
                    features.ipv6,
                    socket_pool.clone(),
                )?);
                let observer: Arc<dyn LocalInterfacesObserver> = ld_observer.clone();
                local_interfaces_observers.push(Arc::downgrade(&observer));

                ld_observer
            };

            Some(LinkDetection::new(
                ld_config,
                #[cfg(target_os = "windows")]
                ld_observer,
            ))
        } else {
            None
        };

        let network_monitor =
            NetworkMonitor::new(SystemGetIfAddrs, local_interfaces_observers).await?;

        let derp_events = McChan::default();

        let (config_update_ch, collection_trigger_ch, qos_trigger_ch) = if features.nurse.is_some()
        {
            (
                Some(McChan::<Box<MeshConfigUpdateEvent>>::default().tx),
                Some(McChan::<()>::default().tx),
                Some(McChan::<()>::default().tx),
            )
        } else {
            (None, None, None)
        };

        #[cfg(unix)]
        let virtual_host_tun_fd = config.tun.as_ref().map(|fd| fd.try_clone()).transpose()?;

        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
        set_tunnel_interface(&socket_pool, config.tun.as_ref(), config.name.as_ref());

        let meshnet_on = Arc::new(Mutex::new(false));

        let requested_device_config = RequestedDeviceConfig::from(&config);

        let enable_dynamic_wg_nt_control = features
            .wireguard
            .enable_dynamic_wg_nt_control
            .then(|| meshnet_on_checker(meshnet_on.clone()));

        let (last_handshake_ages_tx, last_handshake_ages_rx) =
            tokio::sync::watch::channel(wg::HandshakeAges::default());

        // tests runtime use wg::MockedAdapter
        cfg_if! {
            if #[cfg(not(test))] {
                let analytics_ch = match features.nurse.is_some() {
                    true => Some(McChan::default().tx),
                    false => None
                };
                let wg_events = Chan::<Box<telio_wg::uapi::Event>>::default();
                let wg_listen_port_events = Chan::<Option<u16>>::default();
                let wireguard_interface = Arc::new(DynamicWg::start(
                    wg::Io {
                        events: wg_events.tx.clone(),
                        listen_port_events: wg_listen_port_events.tx,
                        analytics_tx: analytics_ch.clone(),
                        libtelio_wide_event_publisher: Some(libtelio_wide_event_publisher.clone()),
                        last_handshake_ages: last_handshake_ages_tx,
                    },
                    wg::Config {
                        adapter: config.adapter.clone(),
                        name: config.name.clone(),
                        tun: config.tun,
                        socket_pool: socket_pool.clone(),
                        firewall_process_inbound_callback,
                        firewall_process_outbound_callback,
                        firewall_reset_connections,
                        enable_dynamic_wg_nt_control,
                        enable_wg_nt_guid_rotation: features.wireguard.enable_wg_nt_guid_rotation,
                        mtu: config.mtu,
                        skt_buffer_size : Runtime::sanitize_neptun_config(features.wireguard.skt_buffer_size, config.adapter.clone()),
                        inter_thread_channel_size : Runtime::sanitize_neptun_config(features.wireguard.inter_thread_channel_size, config.adapter.clone()),
                        max_inter_thread_batched_pkts : Runtime::sanitize_neptun_config(features.wireguard.max_inter_thread_batched_pkts, config.adapter.clone()),
                        obfuscation: neptun_obfuscation(&features),
                    },
                    link_detection,
                    Duration::from_millis(features.wireguard.polling.wireguard_polling_period.into()),
                    Duration::from_millis(features.wireguard.polling.wireguard_polling_period_after_state_change.into()),
                ).await?);
                let wg_events = wg_events.rx;
                let wg_listen_port_events = wg_listen_port_events.rx;
            } else {
                // wg::tests::setup() wires its own handshake times channel.
                drop(last_handshake_ages_tx);
                let wg::tests::Env {
                        event: wg_events,
                        listen_port_event: wg_listen_port_events,
                        analytics: analytics_ch,
                        wg: wireguard_interface,
                        adapter,
                } = wg::tests::setup(
                        wg::Config {
                            adapter: config.adapter,
                            name: config.name.clone(),
                            tun: config.tun,
                            socket_pool: socket_pool.clone(),
                            firewall_process_inbound_callback,
                            firewall_process_outbound_callback,
                            firewall_reset_connections,
                            enable_dynamic_wg_nt_control,
                            enable_wg_nt_guid_rotation: features.wireguard.enable_wg_nt_guid_rotation,
                            mtu: config.mtu,
                            skt_buffer_size: features.wireguard.skt_buffer_size,
                            inter_thread_channel_size: features.wireguard.inter_thread_channel_size,
                            max_inter_thread_batched_pkts: features.wireguard.max_inter_thread_batched_pkts,
                            obfuscation: neptun_obfuscation(&features),
                        }
                    ).await;

                    adapter.expect_send_uapi_cmd_generic_call(1).await;
            }
        }

        wireguard_interface
            .set_secret_key(config.private_key.clone())
            .await?;

        #[cfg(windows)]
        {
            let adapter_luid = wireguard_interface.get_adapter_luid().await?;
            socket_pool.set_tunnel_interface(adapter_luid);
        }

        #[cfg(test)]
        adapter.lock().await.checkpoint();

        let aggregator = Arc::new(ConnectivityDataAggregator::new(
            AggregatorConfig::new(
                &features
                    .nurse
                    .clone()
                    .filter(|_| telio_lana::is_lana_initialized())
                    .unwrap_or_default(),
            ),
            wireguard_interface.clone(),
            config.private_key.public(),
        ));

        let nurse = if telio_lana::is_lana_initialized() {
            if let Some(nurse_features) = &features.nurse {
                let nurse_io = NurseIo {
                    wg_event_channel: &libtelio_wide_event_publisher,
                    wg_analytics_channel: analytics_ch.clone(),
                    config_update_channel: config_update_ch.clone(),
                    collection_trigger_channel: collection_trigger_ch.clone(),
                    qos_trigger_channel: qos_trigger_ch.clone(),
                };
                let nurse_config = NurseConfig::new(nurse_features);
                telio_log_debug!(
                    "Nurse config heartbeat fp: {}",
                    nurse_config.heartbeat_config.fingerprint
                );

                Some(Arc::new(
                    Nurse::start_with(
                        config.private_key.public(),
                        nurse_config,
                        nurse_io,
                        aggregator.clone(),
                        features.ipv6,
                        socket_pool.clone(),
                    )
                    .await,
                ))
            } else {
                telio_log_debug!("nurse not configured");
                None
            }
        } else {
            telio_log_debug!("lana not initialized");
            None
        };

        let requested_state = RequestedState {
            device_config: requested_device_config,
            keepalive_periods: features.wireguard.persistent_keepalive.clone(),
            ..Default::default()
        };

        *meshnet_on.lock().await = requested_state.meshnet_config.is_some();

        let dns = Arc::new(Mutex::new(DNS {
            resolver: None,
            #[cfg(unix)]
            virtual_host_tun_fd,
            #[cfg(windows)]
            virtual_host_tun_fd: None,
        }));

        let wg_endpoint_publish_events = Chan::default();
        let wg_upgrade_sync = Chan::default();
        let stun_server_events = Chan::default();

        let post_quantum = Chan::default();

        let postquantum_wg = telio_pq::Entity::new(
            features.post_quantum_vpn,
            socket_pool.clone(),
            post_quantum.tx,
            last_handshake_ages_rx,
        );

        let polling_interval = interval(Duration::from_secs(5));

        let (error_notification_service, error_notification_service_subscriber) =
            if let Some(error_notification_service) = &features.error_notification_service {
                telio_log_info!("Will create ENS");
                let (ens, rx) = ErrorNotificationService::new(
                    error_notification_service.buffer_size as usize,
                    socket_pool.clone(),
                    error_notification_service.allow_only_pq,
                    error_notification_service.root_certificate_override.clone(),
                    KeepaliveConfig {
                        interval: error_notification_service
                            .keepalive_interval_s
                            .map(|s| Duration::from_secs(s as u64)),
                        timeout: error_notification_service
                            .keepalive_timeout_s
                            .map(|s| Duration::from_secs(s as u64)),
                    },
                );
                (Some(ens), rx)
            } else {
                (None, Chan::new(1).rx)
            };

        Ok(Runtime {
            features,
            requested_state,
            entities: Entities {
                wireguard_interface: wireguard_interface.clone(),
                meshnet_on,
                dns,
                #[cfg(feature = "enable_firewall")]
                firewall,
                meshnet: MeshnetState::LastState(Default::default()),
                socket_pool,
                nurse,
                aggregator: aggregator.clone(),
                postquantum_wg,
                network_monitor,
                error_notification_service,
            },
            event_listeners: EventListeners {
                wg_endpoint_publish_event_subscriber: wg_endpoint_publish_events.rx,
                wg_event_subscriber: wg_events,
                wg_listen_port_subscriber: wg_listen_port_events,
                derp_event_subscriber: derp_events.rx,
                endpoint_upgrade_event_subscriber: wg_upgrade_sync.rx,
                stun_server_subscriber: stun_server_events.rx,
                post_quantum_subscriber: post_quantum.rx,
                error_notification_service_subscriber,
            },
            event_publishers: EventPublishers {
                libtelio_event_publisher: libtelio_wide_event_publisher,
                nurse_config_update_publisher: config_update_ch,
                nurse_collection_trigger_publisher: collection_trigger_ch,
                qos_collection_trigger_publisher: qos_trigger_ch,
                wg_endpoint_publish_event_publisher: wg_endpoint_publish_events.tx,
                endpoint_upgrade_event_subscriber: wg_upgrade_sync.tx,
                stun_server_publisher: stun_server_events.tx,
                derp_events_publisher: derp_events.tx,
            },
            polling_interval,
            last_transmitted_event: Default::default(),
            #[cfg(test)]
            test_env: wg::tests::Env {
                analytics: analytics_ch,
                event: Chan::default().rx,
                listen_port_event: Chan::default().rx,
                wg: wireguard_interface,
                adapter,
            },
        })
    }

    async fn start_meshnet_entities(&mut self) -> Result<MeshnetEntities> {
        let endpoint_publish_events = Chan::default();
        let pong_rxed_events = Chan::default();

        // Start multiplexer
        let (multiplexer_derp_chan, derp_multiplexer_chan) = Chan::pipe();
        let multiplexer = Arc::new(Multiplexer::start(multiplexer_derp_chan));

        // Start UDP proxy
        let proxy = Arc::new(UdpProxy::start(ProxyIo {
            relay: multiplexer.get_channel().await?,
        }));

        // Start Derp client
        let derp = Arc::new(DerpRelay::start_with(
            derp_multiplexer_chan,
            self.entities.socket_pool.clone(),
            self.event_publishers.derp_events_publisher.clone(),
            Some(self.entities.aggregator.clone()),
        ));

        if let Some(nurse) = self.entities.nurse.as_ref() {
            nurse
                .configure_meshnet(Some(NurseMeshnetEntities {
                    multiplexer_channel: multiplexer
                        .get_channel::<HeartbeatMessage>()
                        .await
                        .unwrap_or_default(),
                }))
                .await;
        }

        let session_keeper = {
            match SessionKeeper::start(self.entities.socket_pool.clone()) {
                Ok(sk) => Some(Arc::new(sk)),
                Err(e) => {
                    telio_log_warn!("Session keeper startup failed: {e:?} - direct connections will not be formed. Keepalive optimisations will be disabled");
                    None
                }
            }
        };

        // Start Direct entities if "direct" feature is on
        let direct = if session_keeper.is_none() {
            None
        } else if let Some(direct) = &self.features.direct {
            // Create endpoint providers
            let has_provider = |provider| {
                // Default is all providers
                match direct.providers.as_ref().map(|p| p.contains(&provider)) {
                    Some(prov) => prov,
                    None => provider != Upnp,
                }
            };

            use telio_model::features::EndpointProvider::*;

            let ping_pong_tracker = Arc::new(Mutex::new(PingPongHandler::new(
                self.requested_state.device_config.private_key.clone(),
            )));
            let mut endpoint_providers: Vec<Arc<dyn EndpointProvider>> = Vec::new();
            if direct.endpoint_interval_secs == 0 {
                return Err(ErrorVariant::PollingPeriodZero.into());
            }
            // Create Local Interface Endpoint Provider
            let local_interfaces_endpoint_provider = if has_provider(Local) {
                let ep = Arc::new(LocalInterfacesEndpointProvider::new(
                    self.entities
                        .socket_pool
                        .new_external_udp((Ipv4Addr::UNSPECIFIED, 0), None)
                        .await?,
                    self.entities.wireguard_interface.clone(),
                    Duration::from_secs(direct.endpoint_interval_secs),
                    ping_pong_tracker.clone(),
                ));
                endpoint_providers.push(ep.clone());
                Some(ep)
            } else {
                None
            };

            // Create Stun Endpoint Provider
            let stun_endpoint_provider = if has_provider(Stun) {
                let ep = Arc::new(StunEndpointProvider::start(
                    self.entities.wireguard_interface.clone(),
                    ExponentialBackoffBounds {
                        initial: Duration::from_secs(direct.endpoint_interval_secs),
                        maximal: Some(Duration::from_secs(120)),
                    },
                    ping_pong_tracker.clone(),
                    self.event_publishers.stun_server_publisher.clone(),
                    self.features
                        .direct
                        .clone()
                        .unwrap_or_default()
                        .endpoint_providers_optimization
                        .unwrap_or_default()
                        .optimize_direct_upgrade_stun,
                )?);
                endpoint_providers.push(ep.clone());
                Some(ep)
            } else {
                None
            };

            // Create Upnp Endpoint Provider
            let upnp_endpoint_provider = if has_provider(Upnp) {
                let ep = Arc::new(UpnpEndpointProvider::start(
                    self.entities
                        .socket_pool
                        .new_external_udp((Ipv4Addr::UNSPECIFIED, 0), None)
                        .await?,
                    self.entities.wireguard_interface.clone(),
                    ExponentialBackoffBounds {
                        initial: Duration::from_secs(direct.endpoint_interval_secs),
                        maximal: Some(Duration::from_secs(120)),
                    },
                    ping_pong_tracker.clone(),
                    direct
                        .endpoint_providers_optimization
                        .as_ref()
                        .unwrap_or(&Default::default())
                        .optimize_direct_upgrade_upnp,
                    Duration::from_secs(
                        direct
                            .upnp_features
                            .as_ref()
                            .unwrap_or(&Default::default())
                            .lease_duration_s as u64,
                    ),
                )?);
                endpoint_providers.push(ep.clone());
                Some(ep)
            } else {
                None
            };

            // Subscribe to endpoint providers' events
            for endpoint_provider in &endpoint_providers {
                endpoint_provider
                    .subscribe_for_endpoint_candidates_change_events(
                        endpoint_publish_events.tx.clone(),
                    )
                    .await;
                endpoint_provider
                    .subscribe_for_pong_events(pong_rxed_events.tx.clone())
                    .await;
            }

            let last_rx_time_provider: Option<Arc<dyn TimeSinceLastRxProvider>> =
                if let Some(skip_unresponsive_peers) = &direct.skip_unresponsive_peers {
                    Some(Arc::new(WireGuardTimeSinceLastRxProvider {
                        wg: self.entities.wireguard_interface.clone(),
                        threshold: Duration::from_secs(
                            skip_unresponsive_peers.no_rx_threshold_secs,
                        ),
                    }))
                } else {
                    None
                };
            // Create Cross Ping Check
            let cross_ping_check = Arc::new(CrossPingCheck::start(
                CpcIo {
                    endpoint_change_subscriber: endpoint_publish_events.rx,
                    pong_rx_subscriber: pong_rxed_events.rx,
                    wg_endpoint_publisher: self
                        .event_publishers
                        .wg_endpoint_publish_event_publisher
                        .clone(),
                    intercoms: multiplexer.get_channel().await?,
                },
                endpoint_providers.clone(),
                last_rx_time_provider.clone(),
                Duration::from_secs(2),
                ping_pong_tracker,
                Default::default(),
            ));

            // Create WireGuard connection upgrade synchronizer
            let upgrade_sync = Arc::new(UpgradeSync::new(
                self.event_publishers
                    .endpoint_upgrade_event_subscriber
                    .clone(),
                multiplexer.get_channel().await?,
                Duration::from_secs(5),
                cross_ping_check.clone(),
                multiplexer.get_channel().await?,
                self.requested_state.device_config.private_key.public(),
            )?);

            Some(DirectEntities {
                local_interfaces_endpoint_provider,
                stun_endpoint_provider,
                upnp_endpoint_provider,
                endpoint_providers,
                cross_ping_check,
                upgrade_sync,
            })
        } else {
            None
        };

        let starcast = self.build_starcast().await.unwrap_or_else(|e| {
            telio_log_error!("Couldn't start starcast: {e:?}");
            None
        });

        Ok(MeshnetEntities {
            multiplexer,
            derp,
            proxy,
            direct,
            starcast,
            session_keeper,
        })
    }

    async fn external_nodes(&self) -> Result<Vec<Node>> {
        let wgi = self.entities.wireguard_interface.get_interface().await?;
        let mut nodes = Vec::new();
        for peer in wgi.peers.values() {
            if let Some(node) = self.peer_to_node(peer, None, None).await {
                nodes.push(node);
            }
        }
        Ok(nodes)
    }

    async fn build_starcast(&self) -> Result<Option<StarcastEntities>> {
        if !self.features.multicast {
            return Ok(None);
        }

        let (chan_transport, chan_peer) = Chan::pipe();
        let virtual_peer = Arc::new(
            StarcastPeer::start(
                chan_peer,
                self.features.ipv6,
                neptun_obfuscation(&self.features),
            )
            .await?,
        );

        let meshnet_ip = self
            .requested_state
            .meshnet_config
            .as_ref()
            .ok_or(ErrorVariant::MeshnetNotConfigured)?
            .this
            .ip_addresses
            .as_ref()
            .ok_or(ErrorVariant::NoMeshnetIP)?
            .first()
            .ok_or(ErrorVariant::NoMeshnetIP)?;
        let transport = Arc::new(
            Transport::start(
                meshnet_ip.to_owned(),
                self.get_socket_pool().await?,
                chan_transport,
            )
            .await?,
        );

        Ok(Some(StarcastEntities {
            virtual_peer,
            transport,
        }))
    }

    async fn upsert_dns_peers(&self) -> Result {
        if let Some(dns) = &self.entities.dns.lock().await.resolver {
            let mut peers: Records = HashMap::new();
            // Hostnames have priority over nicknames (override if there's any conflict)
            if self.features.nicknames {
                peers = self.requested_state.collect_dns_nickname_records();
            }
            peers.extend(self.requested_state.collect_dns_records());

            // Insert wildcard for subdomains
            let wildcarded_peers: Records = peers
                .iter()
                .map(|(name, ip)| (format!("*.{name}"), ip.clone()))
                .collect();
            peers.extend(wildcarded_peers);

            dns.upsert("nord", &peers, self.features.dns.ttl_value)
                .await?;
        }

        Ok(())
    }

    async fn set_ext_if_filter(&mut self, ext_if_filter: Vec<String>) -> Result {
        self.entities.socket_pool.set_ext_if_filter(&ext_if_filter);

        Ok(())
    }

    async fn set_adapter_mtu(&mut self, mtu: Option<u32>) -> Result {
        Ok(self
            .entities
            .wireguard_interface
            .set_adapter_mtu(mtu)
            .await?)
    }

    async fn set_private_key(&mut self, private_key: &SecretKey) -> Result {
        // TODO: create a global controll state to consolidate all entities

        let should_validate_keys = self.features.validate_keys.0;
        let meshnet_is_on = self.requested_state.meshnet_config.is_some();
        let key_is_the_different = self.get_private_key().await? != *private_key;
        if should_validate_keys && meshnet_is_on && key_is_the_different {
            return Err(ErrorVariant::BadPublicKey.into());
        }

        if self.entities.dns.lock().await.resolver.is_some() {
            return Err(ErrorVariant::DnsNotDisabled.into());
        }

        if let Some(m_entities) = self.entities.meshnet.left() {
            m_entities
                .derp
                .configure(m_entities.derp.get_config().await.map(|c| DerpConfig {
                    secret_key: private_key.clone(),
                    ..c
                }))
                .await;

            if let Some(direct) = m_entities.direct.as_ref() {
                let _ = direct
                    .upgrade_sync
                    .set_public_key(private_key.public())
                    .await;
            }
        }

        self.entities
            .aggregator
            .set_local_key(private_key.public())
            .await;

        self.requested_state.device_config.private_key = private_key.clone();

        if let Some(nurse) = &self.entities.nurse {
            nurse.set_private_key(private_key.clone()).await;
        }

        wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
            .boxed()
            .await?;
        Ok(())
    }

    async fn set_tun(&mut self, tun: Tun) -> Result {
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
        let raw_fd = {
            use std::os::fd::AsRawFd;
            tun.as_raw_fd()
        };
        self.entities.wireguard_interface.set_tun(tun).await?;

        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
        if let Some(index) = fd_to_if_index(raw_fd) {
            self.entities.socket_pool.set_tunnel_interface(index);
        }

        Ok(())
    }

    async fn get_private_key(&self) -> Result<SecretKey> {
        Ok(self.requested_state.device_config.private_key.clone())
    }

    async fn get_adapter_luid(&mut self) -> Result<u64> {
        Ok(self.entities.wireguard_interface.get_adapter_luid().await?)
    }

    #[cfg(target_os = "linux")]
    async fn set_fwmark(&mut self, fwmark: u32) -> Result {
        self.requested_state.device_config.fwmark = Some(fwmark);

        self.entities.socket_pool.set_fwmark(fwmark);
        wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
            .boxed()
            .await?;
        Ok(())
    }

    async fn notify_network_change(&mut self) -> Result {
        self.entities
            .wireguard_interface
            .drop_connected_sockets()
            .await?;

        if let Some(meshnet_entities) = self.entities.meshnet.left() {
            meshnet_entities.proxy.on_network_change().await;
            if let Some(direct) = &meshnet_entities.direct {
                if let Some(stun) = &direct.stun_endpoint_provider {
                    // this unpauses provider if paused
                    stun.reconnect().await;
                }

                if let Some(upnp) = &direct.upnp_endpoint_provider {
                    upnp.unpause().await;
                }
            }

            meshnet_entities.derp.reconnect().await;

            // Fire all keepalive pings immediately so peers receive a fresh
            // handshake after the network change rather than waiting up to one
            // full keepalive interval
            if let Some(sk) = &meshnet_entities.session_keeper {
                let _ = sk.reset_keepalives().await;
            }
        }

        #[cfg(target_os = "android")]
        PATH_CHANGE_BROADCAST.send(());

        Ok(())
    }

    async fn set_tunnel_src_ip(&mut self, src_ips: Vec<IpAddr>) -> Result {
        self.requested_state.tunnel_ips = src_ips;
        // re-consolidate so the firewall picks up tunnel_ips when building rules chain.
        wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
            .await?;
        Ok(())
    }

    async fn notify_sleep(&mut self) -> Result {
        self.entities
            .aggregator
            .force_save_unacknowledged_segments()
            .await;
        Ok(())
    }

    async fn notify_wakeup(&mut self) -> Result {
        self.entities.aggregator.clear_ongoinging_segments().await;
        Ok(())
    }

    async fn start_dns(&mut self, upstream_dns_servers: &[IpAddr]) -> Result {
        self.requested_state.upstream_servers = Some(Vec::from(upstream_dns_servers));
        {
            let mut dns_entity = self.entities.dns.lock().await;

            //get the public key of the main WG interface
            let itf = self.entities.wireguard_interface.get_interface().await?;
            let public_key = itf
                .private_key
                .ok_or_else(|| {
                    ErrorVariant::AdapterConfig("Adapter does not have a private key".to_owned())
                })?
                .public();

            if let Some(dns) = &dns_entity.resolver {
                dns.forward(upstream_dns_servers)
                    .await
                    .map_err(ErrorVariant::DnsResolverError)?;
            } else {
                telio_log_debug!(
                    "enabling magic dns with forward servers: {:?}",
                    &upstream_dns_servers
                );

                let dns = LocalDnsResolver::new(
                    &public_key,
                    upstream_dns_servers,
                    dns_entity.virtual_host_tun_fd.as_ref(),
                    &self.features.dns,
                    neptun_obfuscation(&self.features),
                )
                .await
                .map_err(ErrorVariant::DnsResolverError)?;
                dns.start().await;
                dns_entity.resolver = Some(dns);
            }
        } // Release locks before controller takes over

        self.upsert_dns_peers().await?;

        wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
            .boxed()
            .await?;

        Ok(())
    }

    async fn reconfigure_dns_peer(&self, dns: &LocalDnsResolver, forward_ips: &[IpAddr]) -> Result {
        if dns.auto_switch_ips {
            telio_log_debug!("forwarding to dns {:?}", forward_ips);
            dns.forward(forward_ips)
                .await
                .map_err(ErrorVariant::DnsResolverError)?;
        }

        Ok(())
    }

    async fn stop_dns(&mut self) -> Result {
        self.requested_state.upstream_servers = None;
        if let Some(dns) = self.entities.dns.lock().await.resolver.take() {
            dns.stop().await;
        };

        wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
            .boxed()
            .await?;
        Ok(())
    }

    async fn set_config(&mut self, config: &Option<Config>) -> Result {
        if self.entities.postquantum_wg.is_rotating_keys() && config.is_some() {
            // Post quantum VPN is enabled and we're trying to set up the meshnet
            return Err(ErrorVariant::MeshnetUnavailableWithPQ.into());
        }

        if let Some(cfg) = config {
            let should_validate_keys = self.features.validate_keys.0;
            let keys_match =
                cfg.this.public_key == self.get_private_key().await.map(|key| key.public())?;
            if should_validate_keys && !keys_match {
                return Err(ErrorVariant::BadPublicKey.into());
            }
        }

        self.requested_state.old_meshnet_config = self.requested_state.meshnet_config.clone();
        self.requested_state.meshnet_config = config.clone();
        *self.entities.meshnet_on.lock().await = self.requested_state.meshnet_config.is_some();

        let wg_itf = self.entities.wireguard_interface.get_interface().await?;
        let secret_key = if let Some(secret_key) = wg_itf.private_key {
            secret_key
        } else {
            return Err(ErrorVariant::BadPrivateKey.into());
        };
        let peers: HashSet<PublicKey> = config
            .clone()
            .and_then(|c| c.peers)
            .unwrap_or_default()
            .iter()
            .map(|p| p.base.public_key)
            .collect();

        // Update for proxy and derp config
        if let Some(config) = config {
            let ip_stack = get_ip_stack(config.this.ip_addresses.as_ref().map_or(&[], |v| v)).ok();
            self.entities
                .wireguard_interface
                .set_ip_stack(ip_stack)
                .await?;

            let meshnet_entities: MeshnetEntities = if let MeshnetState::Entities(entities) =
                std::mem::replace(
                    &mut self.entities.meshnet,
                    MeshnetState::LastState(Default::default()),
                ) {
                entities
            } else {
                self.start_meshnet_entities().await?
            };

            let proxy_config = ProxyConfig {
                peers: peers.clone(),
            };

            meshnet_entities
                .proxy
                .set_wg_address(wg_itf.listen_port.map(|p| (Ipv4Addr::LOCALHOST, p).into()))
                .await?;
            meshnet_entities.proxy.configure(proxy_config).await?;

            if let Some(ref starcast) = meshnet_entities.starcast {
                let starcast_vpeer_config = StarcastPeerConfig {
                    public_key: secret_key.public(),
                    wg_port: None,
                };
                let multicast_peers = config
                    .clone()
                    .peers
                    .unwrap_or_default()
                    .iter()
                    .filter(|p| {
                        // If neither our node nor peer node allow multicast, there's no point in keeping
                        // that peer in the config.
                        p.allow_multicast || p.peer_allows_multicast
                    })
                    .filter_map(|p| {
                        p.ip_addresses
                            .to_owned()
                            .unwrap_or_default()
                            .iter()
                            // While IPV6 support is not added yet for multicast, only using IPV4 IPs
                            .find(|ip| ip.is_ipv4())
                            .map(|ip| {
                                (
                                    p.base.public_key,
                                    ip.to_owned(),
                                    p.allow_multicast,
                                    p.peer_allows_multicast,
                                )
                            })
                    })
                    .collect();
                let starcast_transport_config = StarcastTransportConfig::Simple(multicast_peers);
                starcast
                    .transport
                    .configure(starcast_transport_config)
                    .await?;

                starcast
                    .virtual_peer
                    .configure(starcast_vpeer_config)
                    .await?;
            }

            let derp_config = DerpConfig {
                secret_key: self.requested_state.device_config.private_key.clone(),
                servers: SortedServers::new(config.derp_servers.clone().unwrap_or_default()),
                meshnet_peers: peers,
                timeout: Duration::from_secs(10), //TODO: make configurable
                server_keepalives: DerpKeepaliveConfig::from(&self.features.derp),
                enable_polling: self
                    .features
                    .derp
                    .clone()
                    .unwrap_or_default()
                    .enable_polling
                    .unwrap_or_default(),
                use_built_in_root_certificates: self
                    .features
                    .derp
                    .clone()
                    .unwrap_or_default()
                    .use_built_in_root_certificates,
            };

            // Update configuration for DERP client
            meshnet_entities.derp.configure(Some(derp_config)).await;

            // Refresh the lists of servers for STUN endpoint provider
            if let Some(direct) = meshnet_entities.direct.as_ref() {
                if let Some(stun_ep) = direct.stun_endpoint_provider.as_ref() {
                    let use_ipv6 = self.features.ipv6 && {
                        config
                            .this
                            .ip_addresses
                            .as_ref()
                            .map(|vec| vec.iter().any(|addr| addr.is_ipv6()))
                            .unwrap_or(false)
                    };

                    stun_ep
                        .configure(
                            config.derp_servers.clone().unwrap_or_default(),
                            use_ipv6,
                            self.get_socket_pool().await?,
                        )
                        .await;
                }
            }

            self.entities.meshnet = MeshnetState::Entities(meshnet_entities);

            self.upsert_dns_peers().await?;
        } else {
            let _ = self.entities.wireguard_interface.set_ip_stack(None).await;

            // Nurse is keeping Arc to Derp, so we need to get rid of it before stopping Derp
            if let Some(nurse) = self.entities.nurse.as_ref() {
                nurse.configure_meshnet(None).await;
            }

            if let MeshnetState::Entities(meshnet_entities) = std::mem::replace(
                &mut self.entities.meshnet,
                MeshnetState::LastState(Default::default()),
            ) {
                let meshnet_entities_last_state = meshnet_entities.stop().await;
                self.entities.meshnet = MeshnetState::LastState(meshnet_entities_last_state);
            }

            self.requested_state.wg_stun_server = None;

            self.upsert_dns_peers().await?;
        }

        if let Some(cpc) = self.entities.cross_ping_check() {
            cpc.configure(config.clone()).await?;
        }

        // If Disabling meshnet (by calling `set_config()` with `None` as the argument) need to clear exit node
        // so that the controller does not mistake it for a VPN node. See LLT-4266 for more details.
        if self.requested_state.meshnet_config.is_none() {
            if let Some(RequestedExitNode {
                node: exit_node, ..
            }) = self.requested_state.exit_node.as_ref()
            {
                if let Some(Config {
                    peers: Some(peers), ..
                }) = self.requested_state.old_meshnet_config.as_ref()
                {
                    peers
                        .iter()
                        .any(|peer| exit_node.public_key == peer.base.public_key)
                        .then(|| self.requested_state.exit_node = None);
                }
            }
        }

        // Note: If the exit_node is a meshnet peer it will be counted twice
        // (and it does not take into account magic_dns virtual peer),
        // but since we only need this count for
        // `ensure_expected_adapter_state()` to be `wg_peers_cnt > 0`,
        // to NOT disable the wg-nt adapter, it does not really matter, how will
        // exit_node will be counted, as long as it is taken into account.
        let wg_peers_cnt = {
            (self
                .requested_state
                .meshnet_config
                .as_ref()
                .and_then(|config| config.peers.as_ref())
                .map_or(0, |peers| peers.len()))
                + (self.requested_state.exit_node.as_ref().map_or(0, |_| 1))
        };

        wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
            .boxed()
            .await?;

        for ep in self.entities.endpoint_providers().iter() {
            if let Err(err) = ep.trigger_endpoint_candidates_discovery(true).await {
                // This can fail on first config, because it takes a bit of time to resolve
                // stun endpoint for StunEndpointProvider for WgStunControll
                telio_log_debug!("Failed to trigger: {}", err);
            }
        }

        if let Some(tx) = &self.event_publishers.nurse_config_update_publisher {
            let event = MeshConfigUpdateEvent::from(config);
            if tx.send(Box::new(event)).is_err() {
                telio_log_warn!("Failed to send MeshConfigUpdateEvent to nurse component");
            }
        }

        // Check, if we have to toggle the wg-nt adapter
        if let Err(err) = self
            .entities
            .wireguard_interface
            .ensure_expected_adapter_state(
                wg_peers_cnt,
                self.features
                    .wireguard
                    .enable_dynamic_wg_nt_control
                    .then(|| meshnet_on_checker(self.entities.meshnet_on.clone())),
            )
            .await
        {
            telio_log_debug!("Failed to ensure adapter state: {}", err);
        }

        Ok(())
    }

    /// Register callback to get metrics and domains blocked by TP-Lite
    ///
    /// Requires firewall to be enabled through setting firewall field of Features object
    /// to a non-null value
    ///
    /// Passing empty list of IPs will disable the collection of TP-Lite stats
    pub fn enable_tp_lite_stats_collection(
        &self,
        #[allow(unused_variables)] config: TpLiteStatsOptions,
        #[allow(unused_variables)] collect_stats_cb: Box<dyn TpLiteStatsCallback>,
    ) -> Result {
        #[cfg(feature = "enable_firewall")]
        match &self.entities.firewall {
            Some(fw) => fw
                .enable_tp_lite_stats_collection(config, collect_stats_cb)
                .map_err(Error::from),
            None => Err(ErrorVariant::FirewallDisabled.into()),
        }
        #[cfg(not(feature = "enable_firewall"))]
        Err(ErrorVariant::FirewallUnsupported.into())
    }

    /// Disable collection of TP-Lite stats
    pub fn disable_tp_lite_stats_collection(&self) -> Result {
        #[cfg(feature = "enable_firewall")]
        {
            if let Some(fw) = &self.entities.firewall {
                fw.disable_tp_lite_stats_collection();
            }
            Ok(())
        }
        #[cfg(not(feature = "enable_firewall"))]
        Err(ErrorVariant::FirewallUnsupported.into())
    }

    /// Set the TP-Lite DNS whitelisting configuration at runtime: the whitelisted
    /// domains and the (blocking, standard) DNS server redirect pairs, reconfiguring
    /// the firewall to redirect queries for these domains.
    ///
    /// Requires firewall to be enabled through setting firewall field of Features
    /// object to a non-null value.
    pub async fn set_tp_lite_domain_whitelist(
        &self,
        #[allow(unused_variables)] domains: Vec<String>,
        #[allow(unused_variables)] redirects: Vec<DnsRedirect>,
    ) -> Result {
        #[cfg(feature = "enable_firewall")]
        match &self.entities.firewall {
            Some(fw) => {
                fw.set_tp_lite_domain_whitelist(domains, redirects);

                // LLT-7558: the firewall only ever sees DNS queries that miss the
                // MagicDNS resolver cache - a cache hit is answered before any
                // packet is emitted. So a whitelist change has no effect on
                // already-cached names until their TTL expires, and the cache has
                // to be dropped here. This also clears negative entries, because
                // re-blocking is not the only broken direction.
                if let Some(dns) = &self.entities.dns.lock().await.resolver {
                    dns.flush_cache().await;
                }
                Ok(())
            }
            None => Err(ErrorVariant::FirewallDisabled.into()),
        }
        #[cfg(not(feature = "enable_firewall"))]
        Err(ErrorVariant::FirewallUnsupported.into())
    }

    /// Connect to exit node with post-quantum tunnel
    async fn connect_exit_node_pq(&mut self, config: Arc<ConnectionConfig>) -> Result {
        if self.requested_state.meshnet_config.is_some() {
            // Meshnet is enabled and we're trying to set up the QP VPN connection
            return Err(ErrorVariant::MeshnetUnavailableWithPQ.into());
        }

        // App may call this multiple times in a quick succession with the same parameters.
        // Restarting the PQ key exchange in such case would result in multiple handshakes being sent
        // to the VPN server in a narrow time window, which is rejected by the server. So if the PQ
        // connection to the same exit node is already being established (or is established), do nothing.
        if let Some(requested) = self.requested_state.exit_node.as_mut() {
            if requested.postquantum
                && requested.matches_config(&config)
                && self.entities.postquantum_wg.peer_pubkey() == Some(config.public_key)
            {
                telio_log_info!(
                    "Post-quantum connection to the same exit node is already in progress, ignoring"
                );
                if let Some(identifier) = &config.identifier {
                    requested.node.identifier = identifier.clone();
                }
                return Ok(());
            }
        }

        // Stop post quantum key rotation task if it's running
        self.entities.postquantum_wg.stop().await;

        self.entities
            .postquantum_wg
            .start(
                config.endpoint.ok_or(ErrorVariant::EndpointNotProvided)?,
                self.requested_state.device_config.private_key.clone(),
                config.public_key,
                config.pq_upgrader_ip,
            )
            .await;

        // This is required to silence the dylint error "error: large future with a size of 2048 bytes"
        let res = self.connect_exit_node_internal(config).boxed().await;

        if res.is_err() {
            // Stop PQ task
            self.entities.postquantum_wg.stop().await;
        }

        res
    }

    async fn connect_exit_node(&mut self, config: Arc<ConnectionConfig>) -> Result {
        // Stop post quantum key rotation task if it's running
        self.entities.postquantum_wg.stop().await;

        // Silence the nagger warning
        Box::pin(self.connect_exit_node_internal(config)).await
    }

    async fn connect_exit_node_internal(&mut self, config: Arc<ConnectionConfig>) -> Result {
        let mut exit_node = ExitNode {
            identifier: config
                .identifier
                .clone()
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            public_key: config.public_key,
            allowed_ips: config.allowed_ips.clone(),
            endpoint: config.endpoint,
            supported_ciphers: config.supported_ciphers.clone(),
        };

        // dns socket for macos should only be bound to tunnel interface when connected to exit,
        // otherwise with no exit dns peer will try to forward packets through tunnel and fail
        bind_tun::set_should_bind(true);

        let is_meshnet_exit_node = self
            .requested_state
            .meshnet_config
            .as_ref()
            .and_then(|config| config.peers.as_deref())
            .map(|peers| peers.iter().any(|p| p.public_key == exit_node.public_key))
            .unwrap_or_default();

        if is_meshnet_exit_node {
            // AEAD ciphers negotiation not supported by meshnet peer
            exit_node.supported_ciphers = None;
            if let Some(dns) = &self.entities.dns.lock().await.resolver {
                self.reconfigure_dns_peer(dns, &dns.get_remote_exit_node_dns_servers())
                    .await?;
            }
        } else {
            // ENS provides no real value, when routing through meshnet's peer
            let vpn_ip = match exit_node.endpoint {
                Some(ep) => ep.ip(),
                None => {
                    return Err(ErrorVariant::EndpointNotProvided.into());
                }
            };

            let client_pk = self.get_private_key().await?;
            if let Some(ens) = self.entities.error_notification_service.as_mut() {
                telio_log_info!("Starting ENS monitoring");
                let backoff: ExponentialBackoffBounds = self
                    .features
                    .error_notification_service
                    .as_ref()
                    .map(|ens| ens.backoff.into())
                    .unwrap_or_default();
                ens.start_monitor(
                    vpn_ip,
                    exit_node.public_key,
                    client_pk,
                    ExponentialBackoff::new(backoff)?,
                )
                .await
                .map_err(Box::new)?;
            }
        }

        let old_exit_node = self
            .requested_state
            .exit_node
            .replace(RequestedExitNode {
                node: exit_node,
                postquantum: config.post_quantum,
                pq_upgrader_ip: config.pq_upgrader_ip,
            })
            .map(|requested| requested.node);
        wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
            .boxed()
            .await?;

        if let Some(last_exit) = old_exit_node
            .as_ref()
            .or(self.requested_state.last_exit_node.as_ref())
        {
            self.entities
                .wireguard_interface
                .reset_existing_connections(last_exit.public_key)
                .await?;
        }

        Ok(())
    }

    async fn disconnect_exit_node(&mut self, node_key: &PublicKey) -> Result {
        match self.requested_state.exit_node.as_ref() {
            Some(exit_node) if &exit_node.node.public_key == node_key => {
                self.disconnect_exit_nodes().boxed().await
            }
            _ => Err(ErrorVariant::InvalidNode.into()),
        }
    }

    async fn disconnect_exit_nodes(&mut self) -> Result {
        if let Some(exit_node) = self.requested_state.exit_node.take() {
            self.requested_state.last_exit_node = Some(exit_node.node);

            // for macos dns
            bind_tun::set_should_bind(false);

            if let (Some(dns), Some(forward_dns)) = (
                &self.entities.dns.lock().await.resolver,
                &self.requested_state.upstream_servers,
            ) {
                self.reconfigure_dns_peer(dns, forward_dns).await?;
            }

            if let Some(ens) = self.entities.error_notification_service.as_mut() {
                ens.stop().await;
            }

            wg_controller::consolidate_wg_state(
                &self.requested_state,
                &self.entities,
                &self.features,
            )
            .boxed()
            .await?;
        }

        self.entities.postquantum_wg.stop().await;

        Ok(())
    }

    #[allow(clippy::panic)]
    async fn _panic(&mut self) -> Result {
        let _ = tokio::spawn(async {
            panic!("runtime_panic_test");
        })
        .await;

        Ok(())
    }

    async fn get_socket_pool(&self) -> Result<Arc<SocketPool>> {
        Ok(self.entities.socket_pool.clone())
    }

    async fn peer_to_node(
        &self,
        peer: &uapi::Peer,
        state: Option<PeerState>,
        link_state: Option<LinkState>,
    ) -> Option<Node> {
        let endpoint = peer.endpoint;

        // Check if ExitNode in requested state matches the node being reported by public
        // key
        let exit_node = self
            .requested_state
            .exit_node
            .as_ref()
            .map(|requested| &requested.node)
            .or(self.requested_state.last_exit_node.as_ref())
            .filter(|node| node.public_key == peer.public_key);

        let meshnet_peer: Option<&Peer> = get_config_peer(
            self.requested_state.meshnet_config.as_ref(),
            &peer.public_key,
        )
        .or_else(|| {
            get_config_peer(
                self.requested_state.old_meshnet_config.as_ref(),
                &peer.public_key,
            )
        });

        // Resolve what type of path is used
        let endpoint_map = match &self.entities.meshnet {
            MeshnetState::Entities(meshnet_entities) => meshnet_entities
                .proxy
                .get_endpoint_map()
                .await
                .unwrap_or_else(|err| {
                    telio_log_warn!("Failed to get proxy endpoint map: {}", err);
                    Default::default()
                }),
            MeshnetState::LastState(last_state) => last_state.endpoint_map.clone(),
        };

        let path_type = endpoint_map
            .get(&peer.public_key)
            .and_then(|proxy| endpoint.filter(|actual| proxy.contains(actual)))
            .map_or(PathType::Direct, |_| PathType::Relay);

        // Build a node to report event about, we need to report about either meshnet peers
        // or VPN peers. Others (like DNS, or anycast) are considered to be "internal" ones
        // and will not be reported via libtelio events.
        match (meshnet_peer, exit_node) {
            (Some(meshnet_peer), _) => {
                // Meshnet peer
                Some(Node {
                    identifier: meshnet_peer.base.identifier.clone(),
                    public_key: meshnet_peer.base.public_key,
                    nickname: meshnet_peer
                        .base
                        .nickname
                        .as_ref()
                        .map(|hidden_nick| hidden_nick.0.to_owned()),
                    state: state.unwrap_or_else(|| peer.state()),
                    link_state,
                    is_exit: peer
                        .allowed_ips
                        .iter()
                        .any(|network| network.addr().is_unspecified()),
                    is_vpn: false,
                    ip_addresses: meshnet_peer.base.ip_addresses.clone().unwrap_or_default(),
                    allowed_ips: peer.allowed_ips.clone(),
                    endpoint,
                    hostname: Some(meshnet_peer.base.hostname.0.clone().to_string()),
                    allow_incoming_connections: meshnet_peer.allow_incoming_connections,
                    allow_peer_traffic_routing: meshnet_peer.allow_peer_traffic_routing,
                    allow_peer_local_network_access: meshnet_peer.allow_peer_local_network_access,
                    allow_peer_send_files: meshnet_peer.allow_peer_send_files,
                    path: path_type,
                    allow_multicast: meshnet_peer.allow_multicast,
                    peer_allows_multicast: meshnet_peer.peer_allows_multicast,
                    vpn_connection_error: None,
                    // Not supported by meshnet peer
                    selected_cipher: None,
                })
            }
            (None, Some(exit_node)) => {
                // Exit node
                Some(Node {
                    state: state.unwrap_or_else(|| peer.state()),
                    link_state,
                    allowed_ips: peer.allowed_ips.clone(),
                    path: path_type,
                    selected_cipher: peer.selected_cipher,
                    ..node_from_exit_node(exit_node)
                })
            }
            _ => None,
        }
    }

    async fn trigger_analytics_event(&self) -> Result<()> {
        if let Some(ch) = &self.event_publishers.nurse_collection_trigger_publisher {
            let _ = ch.send(());
            Ok(())
        } else {
            Err(ErrorVariant::NotStarted.into())
        }
    }

    async fn trigger_qos_collection(&self) -> Result<()> {
        if let Some(ch) = &self.event_publishers.qos_collection_trigger_publisher {
            let _ = ch.send(());
            Ok(())
        } else {
            Err(ErrorVariant::NotStarted.into())
        }
    }

    async fn receive_ping(&self) -> Result<String> {
        match tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 5000)).await {
            Ok(udp_socket) => {
                let udp_socket = Arc::new(udp_socket);

                // Timeout for stunner
                let sleep = tokio::time::sleep(Duration::from_secs(20));
                tokio::pin!(sleep);
                const MAX_PACKET: usize = 65536;
                let mut rx_buff = [0u8; MAX_PACKET];
                tokio::select! {
                    Ok((_len, _src_addr)) = udp_socket.recv_from(&mut rx_buff) => {
                        match rx_buff.first().map(|b| telio_proto::PacketTypeRelayed::from(*b)) {
                            Some(telio_proto::PacketTypeRelayed::Pinger) => {
                                telio_log_info!("Pinger message received");
                                Ok("Pinger".to_string())
                            },
                            Some(telio_proto::PacketTypeRelayed::Ponger) => {
                                telio_log_info!("Ponger message received");
                                Ok("Ponger".to_string())
                            },
                            other => {
                                telio_log_warn!("Unexpected packet: {:?}", other);
                                Err(ErrorVariant::PingerReceiveUnexpected.into())
                            },
                        }
                    },
                    () = &mut sleep => {
                        telio_log_warn!("timeout");
                        Err(ErrorVariant::PingerReceiveTimeout.into())
                    },
                }
            }
            Err(e) => {
                telio_log_error!("udp socket init error - {}", e);
                Err(e.into())
            }
        }
    }

    fn is_dublicated_event(&mut self, node: &Node) -> bool {
        match self.last_transmitted_event.get(&node.public_key) {
            None => node.state == PeerState::Disconnected,
            Some(last_node) => *node == *last_node,
        }
    }

    fn should_supress_disconnected(&self, node: &Node) -> bool {
        self.entities
            .postquantum_wg
            .peer_pubkey()
            .map(|pubkey| {
                node.public_key == pubkey && matches!(node.state, NodeState::Disconnected)
            })
            .unwrap_or(false)
    }

    fn remember_last_transmitted_node_event(&mut self, node: Node) {
        if node.state == PeerState::Disconnected {
            self.last_transmitted_event.remove(&node.public_key);
        } else {
            self.last_transmitted_event.insert(node.public_key, node);
        }
    }

    fn sanitize_obfuscation(mut features: Features, adapter: &AdapterType) -> Features {
        if *adapter != AdapterType::NepTUN && features.wireguard.obfuscation != Obfuscation::Off {
            telio_log_warn!("Obfuscation works only with NepTUN, turning it off");
            features.wireguard.obfuscation = Obfuscation::Off;
        }
        features
    }

    fn sanitize_neptun_config(config_param: Option<u32>, adapter: AdapterType) -> Option<u32> {
        match config_param {
            Some(b) if adapter == AdapterType::NepTUN => Some(b),
            Some(_) => {
                telio_log_warn!("Config parameter set in non-Neptun adapter, setting it to None");
                None
            }
            None => None,
        }
    }
}

#[async_trait]
impl TaskRuntime for Runtime {
    const NAME: &'static str = "Telio";

    type Err = Error;

    async fn wait_with_update<F>(&mut self, update: F) -> std::result::Result<(), Self::Err>
    where
        F: Future<Output = BoxAction<Self, std::result::Result<(), Self::Err>>> + Send,
    {
        tokio::select! {
            Some(_) = self.event_listeners.wg_endpoint_publish_event_subscriber.recv() => {
                telio_log_debug!("WG consolidation triggered by endpoint publish event");
                wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
                    .boxed()
                    .await
                    .unwrap_or_else(
                        |e| {
                            telio_log_warn!("WireGuard controller failure: {:?}. Ignoring", e);
                        });
                Ok(())
            },

            Some(port) = self.event_listeners.wg_listen_port_subscriber.recv() => {
                telio_log_debug!("WG consolidation triggered by listen port change: {port:?}");
                wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
                    .boxed()
                    .await
                    .unwrap_or_else(
                        |e| {
                            telio_log_warn!("WireGuard controller failure: {:?}. Ignoring", e);
                        });
                Ok(())
            },

            Some(mesh_event) = self.event_listeners.wg_event_subscriber.recv() => {
                telio_log_debug!("Recieved wg_event {mesh_event:?}");
                let public_key = mesh_event.peer.public_key;

                if let Some(mesh_entities) = self.entities.meshnet.left() {
                    if let Some(proxy_endpoints) = mesh_entities.proxy.get_endpoint_map().await.ok().as_mut().and_then(|proxy_map| proxy_map.remove(&public_key)) {
                        let is_proxying = mesh_event.peer.endpoint.is_some_and(|ep| proxy_endpoints.contains(&ep));
                        let was_proxying = mesh_event.old_peer.as_ref().and_then(|peer| peer.endpoint.map(|ep| proxy_endpoints.contains(&ep))).unwrap_or_default();

                        if !was_proxying && is_proxying {
                            if let Some(direct_entities) = mesh_entities.direct.as_ref() {
                                // We have downgraded the connection. Notify cross ping check about that.
                                direct_entities.cross_ping_check.notify_failed_wg_connection(public_key)
                                    .await
                                    .unwrap_or_else(
                                        |e| {
                                            telio_log_warn!("Failed to notify cross ping check about downgraded peer {public_key}: {e:?}. Ignoring");
                                        });
                                direct_entities.upgrade_sync.clear_accepted_session(public_key).await;
                            } else {
                                telio_log_warn!("Connection downgraded while direct entities are disabled");
                            }

                            // Unmute pair to allow communication through proxy
                            mesh_entities.proxy.mute_peer(public_key, None)
                                .await
                                .unwrap_or_else(
                                    |e| {
                                        telio_log_warn!("Failed to unmute downgraded peer {public_key}: {e:?}. Ignoring");
                                    });

                            telio_log_info!("Peer {:?} was downgraded", public_key);
                        }
                    }
                }

                let node = self.peer_to_node(&mesh_event.peer, Some(mesh_event.state), mesh_event.link_state).await;
                telio_log_debug!("Converted peer to node {node:?}");

                if let Some(node) = node {
                    // Publish WG event to app
                    if !self.is_dublicated_event(&node) && !self.should_supress_disconnected(&node) {
                        telio_log_debug!("Event is being published to libtelio integrators {node:?}");
                        let _ = self.event_publishers.libtelio_event_publisher.send(
                            Box::new(Event::Node {body: node.clone()})
                        );
                        self.remember_last_transmitted_node_event(node);
                    } else {
                        telio_log_debug!("Event is dublicated, skip publishing {node:?}");
                    }
                }

                Ok(())
            },

            Ok(derp_event) = self.event_listeners.derp_event_subscriber.recv() => {
                telio_log_debug!("Recieved wg_event {derp_event:?}");
                let event = Event::builder::<DerpServer>().set(*derp_event).build();
                if let Some(event) = event {
                let _ = self.event_publishers.libtelio_event_publisher.send(
                    Box::new(event)
                );
            }
                Ok(())
            },

            Some(_) = self.event_listeners.endpoint_upgrade_event_subscriber.recv() => {
                telio_log_debug!("WG consolidation triggered by upgrade sync request");
                wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
                    .boxed()
                    .await
                    .unwrap_or_else(
                        |e| {
                            telio_log_warn!("WireGuard controller failure: {:?}. Ignoring", e);
                        });

                Ok(())
            },

            Some(wg_stun_server) = self.event_listeners.stun_server_subscriber.recv() => {
                telio_log_debug!("WG consolidation triggered by STUN server event");

                self.requested_state.wg_stun_server = wg_stun_server;

                wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
                    .boxed()
                    .await
                    .unwrap_or_else(
                        |e| {
                            telio_log_warn!("WireGuard controller failure: {:?}. Ignoring", e);
                        });
                Ok(())
            },

            Some(pq_event) = self.event_listeners.post_quantum_subscriber.recv() => {
                telio_log_debug!("WG consolidation triggered by PQ event");

                match (&pq_event, self.requested_state.exit_node(), &self.requested_state.last_exit_node) {
                    (telio_pq::Event::Connecting(pubkey), Some(exit), _) if exit.public_key == *pubkey  => {
                        let node = Node {
                            state: PeerState::Connecting,
                            link_state: if self.features.link_detection.is_some() {Some(LinkState::Down)} else {None},
                            ..node_from_exit_node(exit)
                        };

                        if !self.is_dublicated_event(&node) {
                            telio_log_debug!("Event is being published to libtelio integrators {node:?}");
                            let _ = self.event_publishers.libtelio_event_publisher.send(
                                Box::new(Event::Node {body: node.clone()})
                            );
                            self.remember_last_transmitted_node_event(node);
                        } else {
                            telio_log_debug!("Event is dublicated, skip publishing {node:?}");
                        }
                    },
                    (telio_pq::Event::Disconnected(pubkey), _, Some(last_exit)) if last_exit.public_key == *pubkey  => {
                        let node = Node {
                            state: PeerState::Disconnected,
                            link_state: if self.features.link_detection.is_some() {Some(LinkState::Down)} else {None},
                            ..node_from_exit_node(last_exit)
                        };

                        if !self.is_dublicated_event(&node) {
                            telio_log_debug!("Event is being published to libtelio integrators {node:?}");
                            let _ = self.event_publishers.libtelio_event_publisher.send(
                                Box::new(Event::Node {body: node.clone()})
                            );
                            self.remember_last_transmitted_node_event(node);
                        } else {
                            telio_log_debug!("Event is dublicated, skip publishing {node:?}");
                        }
                    },
                    _ => (),
                }

                self.entities.postquantum_wg.on_event(pq_event);

                if let Err(err) = wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
                    .boxed().await
                {
                    telio_log_warn!("WireGuard controller failure: {err:?}. Ignoring");
                }

                Ok(())
            },
            Some((connection_error,vpn_pk)) = self.event_listeners.error_notification_service_subscriber.recv() => {
                telio_log_debug!("Received (from vpn {vpn_pk:?}) connection error notification: {connection_error:?}");
                if let Some(exit_node) = self.requested_state.exit_node() {
                    if exit_node.public_key == vpn_pk {
                        let mut node = match self.last_transmitted_event.get(&exit_node.public_key) {
                            Some(node) => node.clone(),
                            None => {
                                Node {
                                    state: PeerState::Connecting,
                                    ..node_from_exit_node(exit_node)
                                }
                            }
                        };

                        node.vpn_connection_error = Some(convert_connection_error(connection_error));
                        if !self.is_dublicated_event(&node) {
                            let _ = self.event_publishers.libtelio_event_publisher.send(
                                Box::new(Event::Node {body: node.clone()})
                            );
                            telio_log_debug!("Published new event: {node:?}");
                            self.remember_last_transmitted_node_event(node);
                        }
                    } else {
                        telio_log_warn!("Differen public keys, exit: {:?} vs event: {vpn_pk:?}", exit_node.public_key);
                    }
                } else {
                    telio_log_warn!("No exit node");
                }
                Ok(())
            },
            _ = self.polling_interval.tick() => {
                telio_log_debug!("WG consolidation triggered by tick event, total logs dropped: {}", logs_dropped_until_now());
                let dropped = logs_dropped_since_last_checked();
                if dropped > 0 {
                    telio_log_warn!("New logs dropped: {dropped}");
                }
                wg_controller::consolidate_wg_state(&self.requested_state, &self.entities, &self.features)
                    .boxed()
                    .await
                    .unwrap_or_else(
                        |e| {
                            telio_log_warn!("WireGuard controller failure: {:?}. Ignoring", e);
                        });
                Ok(())
            },

            update = update => {
                return update(self).await;
            }
            else => {
                return Ok(());
            }
        }
    }

    async fn stop(#[allow(unused_mut)] mut self) {
        macro_rules! stop_entity {
            ($entity: expr, $name: expr) => {{
                if let Ok(task) = $entity
                    .map(|m| m.stop())
                    .map_err(|_| {
                        telio_log_warn!(
                            "Oops, smething went wrong! Something is holding a strong reference to the {:?} instance.",
                            $name
                        );
                    }) {
                    task.await;
                } else {
                    telio_log_warn!("Oops, something went wrong while stopping {:?} tasks.", $name);
                }
            }}
        }
        macro_rules! stop_arc_entity {
            ($entity: expr, $name: expr) => {{
                stop_entity!(Arc::try_unwrap($entity), $name)
            }};
        }

        let _ = self.stop_dns().boxed().await;

        // Nurse is keeping Arc to Derp, so we need to get rid of it before stopping Derp
        if let Some(nurse) = self.entities.nurse.as_ref() {
            nurse.configure_meshnet(None).await;
        }

        if let MeshnetState::Entities(meshnet_entities) = self.entities.meshnet {
            meshnet_entities.stop().await;
        }

        if let Some(nurse) = self.entities.nurse {
            stop_arc_entity!(nurse, "Nurse");
        }

        drop(self.entities.aggregator);
        drop(self.entities.network_monitor);

        if let Some(ens) = self.entities.error_notification_service.as_mut() {
            ens.stop().await;
        }

        stop_arc_entity!(self.entities.wireguard_interface, "WireguardInterface");

        self.requested_state = Default::default();
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
fn set_tunnel_interface(
    socket_pool: &Arc<SocketPool>,
    tun: Option<&impl std::os::fd::AsRawFd>,
    name: Option<&String>,
) {
    let mut tunnel_if_index = None;
    if let Some(tun) = tun {
        match native::interface_index_from_tun(tun.as_raw_fd()) {
            Ok(index) => tunnel_if_index = Some(index),
            Err(e) => {
                telio_log_warn!(
                    "Could not get tunnel index from tunnel file descriptor: {}",
                    e
                );
            }
        }
    }
    if tunnel_if_index.is_none() {
        if let Some(name) = name {
            match native::interface_index_from_name(name) {
                Ok(index) => tunnel_if_index = Some(index),
                Err(e) => {
                    telio_log_warn!(
                        "Could not get tunnel index from tunnel name \"{}\": {}",
                        name,
                        e
                    );
                }
            }
        }
    }
    if let Some(tunnel_if_index) = tunnel_if_index {
        socket_pool.set_tunnel_interface(tunnel_if_index)
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
fn fd_to_if_index(tun_fd: i32) -> Option<u64> {
    match native::interface_index_from_tun(tun_fd) {
        Ok(index) => Some(index),
        Err(e) => {
            telio_log_warn!(
                "Could not get tunnel index from tunnel file descriptor: {}",
                e
            );
            None
        }
    }
}

fn meshnet_on_checker(meshnet_on: Arc<Mutex<bool>>) -> Arc<dyn Fn() -> bool + Send + Sync> {
    Arc::new(move || meshnet_on.try_lock().map(|value| *value).unwrap_or(false))
}

fn node_from_exit_node(exit_node: &ExitNode) -> Node {
    Node {
        identifier: exit_node.identifier.clone(),
        public_key: exit_node.public_key,
        nickname: None,
        is_exit: true,
        is_vpn: exit_node.endpoint.is_some(),
        ip_addresses: vec![IpAddr::V4(VPN_EXTERNAL_IPV4), IpAddr::V4(VPN_INTERNAL_IPV4)],
        allowed_ips: exit_node.allowed_ips.clone().unwrap_or_default(),
        endpoint: exit_node.endpoint,
        hostname: None,
        allow_incoming_connections: false,
        allow_peer_traffic_routing: false,
        allow_peer_local_network_access: false,
        allow_peer_send_files: false,
        path: PathType::Direct,
        allow_multicast: false,
        peer_allows_multicast: false,
        ..Default::default()
    }
}

/// Find a peer with matching public key in meshnet_config and retrieve the needed
/// information about it from there
fn get_config_peer<'a>(config: Option<&'a Config>, public_key: &'a PublicKey) -> Option<&'a Peer> {
    config?
        .peers
        .as_ref()?
        .iter()
        .find(|p| p.base.public_key == *public_key)
}

fn convert_connection_error(
    connection_error: ConnectionError,
) -> telio_model::mesh::VpnConnectionError {
    use telio_proto::GrpcError;
    match connection_error.code {
        code if code == GrpcError::ConnectionLimitReached as i32 => {
            telio_model::mesh::VpnConnectionError::ConnectionLimitReached
        }
        code if code == GrpcError::ServerMaintenance as i32 => {
            telio_model::mesh::VpnConnectionError::ServerMaintenance
        }
        code if code == GrpcError::Unauthenticated as i32 => {
            telio_model::mesh::VpnConnectionError::Unauthenticated
        }
        code if code == GrpcError::Superseded as i32 => {
            telio_model::mesh::VpnConnectionError::Superseded
        }
        code if code == GrpcError::UnsupportedCipher as i32 => {
            telio_model::mesh::VpnConnectionError::UnsupportedCipher
        }
        _code => telio_model::mesh::VpnConnectionError::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::*;
    use std::net::{Ipv6Addr, SocketAddr};
    use telio_model::config::{Peer, PeerBase};
    use telio_model::features::FeatureDirect;
    use telio_model::mesh::VpnConnectionError;
    use telio_sockets::native::NativeSocket;
    use telio_sockets::Protector;
    use tokio::io::ErrorKind;

    fn build_peer_base(
        hostname: String,
        ip_addresses: Option<Vec<IpAddr>>,
        nickname: Option<String>,
    ) -> PeerBase {
        PeerBase {
            hostname: telio_utils::Hidden(hostname),
            ip_addresses,
            nickname: nickname
                .as_ref()
                .map(|nick| telio_utils::Hidden(nick.to_owned())),
            ..Default::default()
        }
    }

    fn build_peer(
        hostname: String,
        ip_addresses: Option<Vec<IpAddr>>,
        nickname: Option<String>,
    ) -> Peer {
        Peer {
            base: build_peer_base(hostname, ip_addresses, nickname),
            ..Default::default()
        }
    }

    fn build_mesh_config(peers: Option<Vec<Peer>>) -> Config {
        Config {
            peers,
            ..Default::default()
        }
    }

    #[test]
    fn device_error_keeps_backtrace_of_wrapped_errors() {
        fn assert_kept(inner_backtrace: Arc<telio_utils::backtrace::Backtrace>, err: Error) {
            assert!(Arc::ptr_eq(&inner_backtrace, &err.backtrace()));
        }

        let wg = AdapterError::from(wg::ErrorVariant::UnsupportedAdapter);
        assert_kept(wg.backtrace(), wg.into());

        let uapi =
            wg::uapi::Error::from(wg::uapi::ErrorVariant::ParsingError("cmd", String::new()));
        assert_kept(uapi.backtrace(), AdapterError::from(uapi).into());

        let wg = AdapterError::from(wg::ErrorVariant::UnsupportedAdapter);
        assert_kept(wg.backtrace(), endpoint_providers::Error::from(wg).into());

        let wg = AdapterError::from(wg::ErrorVariant::UnsupportedAdapter);
        assert_kept(
            wg.backtrace(),
            connectivity_check::Error::from(endpoint_providers::Error::from(wg)).into(),
        );

        let endpoint_provider =
            endpoint_providers::Error::from(endpoint_providers::ErrorVariant::NoStunPeer);
        assert_kept(endpoint_provider.backtrace(), endpoint_provider.into());

        let connectivity_check = connectivity_check::Error::from(
            connectivity_check::ErrorVariant::UnkownSessionForRxedPongPacket,
        );
        assert_kept(connectivity_check.backtrace(), connectivity_check.into());

        let session_keeper = telio_traversal::session_keeper::Error::from(
            telio_traversal::session_keeper::ErrorVariant::Task(telio_task::ExecError),
        );
        assert_kept(session_keeper.backtrace(), session_keeper.into());

        let upgrade_sync = telio_traversal::upgrade_sync::Error::from(
            telio_traversal::upgrade_sync::ErrorVariant::NotFound,
        );
        assert_kept(upgrade_sync.backtrace(), upgrade_sync.into());

        let dns = telio_dns::error::Error::from(telio_dns::error::ErrorVariant::Stopped);
        assert_kept(dns.backtrace(), dns.into());

        let pq = telio_pq::Error::from("failed");
        assert_kept(pq.backtrace(), pq.into());

        let proxy = telio_proxy::Error::from(telio_proxy::ErrorVariant::PeerNotFound);
        assert_kept(proxy.backtrace(), proxy.into());

        let invalid_bounds = || {
            exponential_backoff::Error::from(
                exponential_backoff::ErrorVariant::InvalidExponentialBackoffBounds,
            )
        };

        let backoff = invalid_bounds();
        assert_kept(backoff.backtrace(), backoff.into());

        let backoff = invalid_bounds();
        assert_kept(
            backoff.backtrace(),
            endpoint_providers::Error::from(backoff).into(),
        );

        let backoff = invalid_bounds();
        assert_kept(
            backoff.backtrace(),
            connectivity_check::Error::from(backoff).into(),
        );
    }

    #[test]
    fn test_collect_dns_records() {
        let alpha_ipv4 = Ipv4Addr::new(1, 2, 3, 4);
        let alpha_ipv6 = Ipv6Addr::new(1, 2, 3, 4, 5, 6, 7, 8);
        let beta_ipv4 = Ipv4Addr::new(4, 3, 2, 1);
        let gamma_ipv6 = Ipv6Addr::new(8, 7, 6, 5, 4, 3, 2, 1);

        let peers = Some(vec![
            build_peer(
                String::from("alpha.nord"),
                Some(vec![IpAddr::V4(alpha_ipv4), IpAddr::V6(alpha_ipv6)]),
                None,
            ),
            build_peer(
                String::from("beta.nord"),
                Some(vec![IpAddr::V4(beta_ipv4)]),
                None,
            ),
            build_peer(
                String::from("gamma.nord"),
                Some(vec![IpAddr::V6(gamma_ipv6)]),
                None,
            ),
        ]);

        let requested_state = RequestedState {
            meshnet_config: Some(build_mesh_config(peers)),
            ..Default::default()
        };

        let records = requested_state.collect_dns_records();

        assert!(records["alpha.nord"].contains(&IpAddr::V4(alpha_ipv4)));
        assert!(records["alpha.nord"].contains(&IpAddr::V6(alpha_ipv6)));

        assert_eq!(records["beta.nord"].clone(), vec![IpAddr::V4(beta_ipv4)]);
        assert_eq!(records["gamma.nord"].clone(), vec![IpAddr::V6(gamma_ipv6)]);

        assert_eq!(records.len(), 3);
    }

    #[test]
    fn test_collect_dns_nickname_records() {
        let alpha_ipv4 = Ipv4Addr::new(1, 2, 3, 4);
        let alpha_ipv6 = Ipv6Addr::new(1, 2, 3, 4, 5, 6, 7, 8);
        let beta_ipv4 = Ipv4Addr::new(4, 3, 2, 1);
        let gamma_ipv6 = Ipv6Addr::new(8, 7, 6, 5, 4, 3, 2, 1);

        let peers = Some(vec![
            build_peer(
                String::from("alpha.nord"),
                Some(vec![IpAddr::V4(alpha_ipv4), IpAddr::V6(alpha_ipv6)]),
                Some("johnnyrotten".to_owned()),
            ),
            build_peer(
                String::from("beta.nord"),
                Some(vec![IpAddr::V4(beta_ipv4)]),
                Some("bond-jamesbond".to_owned()),
            ),
            build_peer(
                String::from("gaMMa.nord"),
                Some(vec![IpAddr::V6(gamma_ipv6)]),
                None,
            ),
            build_peer(String::from("theta.nord"), None, Some("pluto".to_owned())),
        ]);

        let requested_state = RequestedState {
            meshnet_config: Some(build_mesh_config(peers)),
            ..Default::default()
        };

        let mut records = requested_state.collect_dns_nickname_records();
        records.extend(requested_state.collect_dns_records());

        assert!(records["alpha.nord"].contains(&IpAddr::V4(alpha_ipv4)));
        assert!(records["alpha.nord"].contains(&IpAddr::V6(alpha_ipv6)));
        assert!(records["johnnyrotten.nord"].contains(&IpAddr::V4(alpha_ipv4)));
        assert!(records["johnnyrotten.nord"].contains(&IpAddr::V6(alpha_ipv6)));

        assert_eq!(records["beta.nord"].clone(), vec![IpAddr::V4(beta_ipv4)]);
        assert_eq!(
            records["bond-jamesbond.nord"].clone(),
            vec![IpAddr::V4(beta_ipv4)]
        );

        assert_eq!(records["gaMMa.nord"].clone(), vec![IpAddr::V6(gamma_ipv6)]);

        assert!(!records.contains_key("theta.nord"));

        assert_eq!(records.len(), 5);
    }

    #[test]
    fn test_collect_dns_nickname_records_invalid() {
        let valid_hostname = "alpha.nord";
        let valid_ipv4 = Some(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
        let valid_nickname = Some("johnnyrotten".to_owned());

        let requested_state = RequestedState {
            meshnet_config: Some(build_mesh_config(Some(vec![
                build_peer(
                    valid_hostname.to_owned(),
                    valid_ipv4.clone(),
                    valid_nickname.clone(),
                ),
                // Contains a ' '
                build_peer(
                    valid_hostname.to_owned(),
                    valid_ipv4.clone(),
                    Some("johnny rotten".to_owned()),
                ),
                // Start with a '-'
                build_peer(
                    valid_hostname.to_owned(),
                    valid_ipv4.clone(),
                    Some("-johnnyrotten".to_owned()),
                ),
                // Ends with a '-'
                build_peer(
                    valid_hostname.to_owned(),
                    valid_ipv4.clone(),
                    Some("johnnyrotten-".to_owned()),
                ),
                // Larger than 25 chars
                build_peer(
                    valid_hostname.to_owned(),
                    valid_ipv4.clone(),
                    Some("johnsomethingsomethingsomething".to_owned()),
                ),
                // Contains '--'
                build_peer(
                    valid_hostname.to_owned(),
                    valid_ipv4.clone(),
                    Some("johnny--rotten".to_owned()),
                ),
                // Ends with "."
                build_peer(
                    valid_hostname.to_owned(),
                    valid_ipv4.clone(),
                    Some("johnnyrotten.".to_owned()),
                ),
                // Ends with ".nord"
                build_peer(
                    valid_hostname.to_owned(),
                    valid_ipv4.clone(),
                    Some("johnnyrotten.nord".to_owned()),
                ),
            ]))),
            ..Default::default()
        };

        let mut records = requested_state.collect_dns_nickname_records();
        records.extend(requested_state.collect_dns_records());

        assert!(records[valid_hostname].contains(&valid_ipv4.clone().unwrap()[0]));
        assert!(
            records[format!("{}.nord", valid_nickname.clone().unwrap()).as_str()]
                .contains(&valid_ipv4.clone().unwrap()[0])
        );

        assert_eq!(records.len(), 2);
    }

    #[test]
    fn test_collect_dns_nickname_records_duplicated() {
        let alpha_ipv4 = Ipv4Addr::new(1, 2, 3, 4);
        let beta_ipv4 = Ipv4Addr::new(2, 3, 4, 1);
        let gamma_ipv4 = Ipv4Addr::new(3, 4, 1, 2);

        let peers = Some(vec![
            build_peer(
                String::from("alpha.nord"),
                Some(vec![IpAddr::V4(alpha_ipv4)]),
                Some("johnnyrotten".to_owned()),
            ),
            build_peer(
                String::from("beta.nord"),
                Some(vec![IpAddr::V4(beta_ipv4)]),
                Some("johnnyrotten".to_owned()),
            ),
            build_peer(
                String::from("gamma.nord"),
                Some(vec![IpAddr::V4(gamma_ipv4)]),
                Some("beta".to_owned()),
            ),
        ]);

        let requested_state = RequestedState {
            meshnet_config: Some(build_mesh_config(peers)),
            ..Default::default()
        };

        let mut records = requested_state.collect_dns_nickname_records();
        records.extend(requested_state.collect_dns_records());

        assert_eq!(records["alpha.nord"].clone(), vec![IpAddr::V4(alpha_ipv4)]);
        assert_eq!(
            records["johnnyrotten.nord"].clone(),
            vec![IpAddr::V4(alpha_ipv4)]
        );
        assert_eq!(records["beta.nord"].clone(), vec![IpAddr::V4(beta_ipv4)]);
        assert_eq!(records["gamma.nord"].clone(), vec![IpAddr::V4(gamma_ipv4)]);

        assert_eq!(records.len(), 4);
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_mocked_adapter() {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);
        let features = Features::default();
        let private_key = SecretKey::gen();

        let rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: private_key.clone(),
                ..Default::default()
            },
            features,
            None,
        )
        .await
        .unwrap();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        assert_eq!(
            Interface {
                private_key: Some(private_key),
                listen_port: Some(1234),
                ..Default::default()
            },
            rt.entities
                .wireguard_interface
                .get_interface()
                .await
                .unwrap()
        );
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_disconnect_exit_nodes() {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);
        let features = Features::default();

        let private_key = SecretKey::gen();

        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: private_key.clone(),
                ..Default::default()
            },
            features,
            None,
        )
        .await
        .unwrap();

        let pubkey = private_key.public();
        let meshnet_config = {
            Arc::new(crate::connection_config::MeshnetConnectionConfigBuilder::new(pubkey)).build()
        };
        let peer_base = PeerBase {
            identifier: "identifier".to_owned(),
            public_key: pubkey,
            hostname: telio_utils::Hidden("hostname".to_owned()),
            ip_addresses: Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
            nickname: Some(telio_utils::Hidden("nickname".to_owned())),
        };
        let get_config = Config {
            this: peer_base.clone(),
            peers: Some(vec![Peer {
                base: peer_base.clone(),
                ..Default::default()
            }]),
            derp_servers: None,
            dns: None,
        };

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        assert!(rt.set_config(&Some(get_config)).await.is_ok());
        assert!(rt.requested_state.exit_node.is_none());
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        assert!(rt.connect_exit_node(meshnet_config).await.is_ok());
        assert!(rt.requested_state.exit_node.is_some());
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        assert!(rt.disconnect_exit_nodes().await.is_ok());
        assert!(rt.requested_state.exit_node.is_none());
        rt.test_env.adapter.lock().await.checkpoint();
    }

    // Drains PQ events emitted so far and returns whether any of them was a disconnect
    fn pq_disconnect_emitted(rt: &mut Runtime) -> bool {
        let mut disconnected = false;
        while let Ok(event) = rt.event_listeners.post_quantum_subscriber.try_recv() {
            disconnected |= matches!(event, telio_pq::Event::Disconnected(_));
        }
        disconnected
    }

    async fn start_runtime_for_pq() -> Runtime {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);
        let rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: SecretKey::gen(),
                ..Default::default()
            },
            Features::default(),
            None,
        )
        .await
        .unwrap();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt
    }

    fn vpn_config(
        identifier: &str,
        public_key: PublicKey,
        endpoint: SocketAddr,
        post_quantum: bool,
    ) -> Arc<ConnectionConfig> {
        Arc::new(ConnectionConfig {
            identifier: Some(identifier.to_owned()),
            public_key,
            allowed_ips: None,
            endpoint: Some(endpoint),
            post_quantum,
            supported_ciphers: None,
            pq_upgrader_ip: None,
        })
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_connect_exit_node_pq_is_idempotent() {
        let mut rt = start_runtime_for_pq().await;

        let public_key = SecretKey::gen().public();
        let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51820);

        // PQ keys are not fetched yet, so exit node peer is not added to WG
        assert!(rt
            .connect_exit_node_pq(vpn_config("first", public_key, endpoint, true))
            .await
            .is_ok());
        rt.test_env.adapter.lock().await.checkpoint();

        let requested = rt.requested_state.exit_node.as_ref().unwrap();
        assert!(requested.postquantum);
        assert_eq!(rt.entities.postquantum_wg.peer_pubkey(), Some(public_key));
        pq_disconnect_emitted(&mut rt);

        // Same parameters (except identifier) - nothing should be reconfigured,
        // the PQ key exchange must not be restarted
        assert!(rt
            .connect_exit_node_pq(vpn_config("second", public_key, endpoint, true))
            .await
            .is_ok());
        rt.test_env.adapter.lock().await.checkpoint();

        assert!(!pq_disconnect_emitted(&mut rt));
        assert_eq!(rt.entities.postquantum_wg.peer_pubkey(), Some(public_key));
        let requested = rt.requested_state.exit_node.as_ref().unwrap();
        assert!(requested.postquantum);
        assert_eq!(requested.node.identifier, "second");
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_connect_exit_node_pq_restarts_on_changed_params() {
        let mut rt = start_runtime_for_pq().await;

        let public_key = SecretKey::gen().public();
        let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51820);
        let other_endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51821);

        // PQ keys are not fetched yet, so exit node peer is not added to WG
        assert!(rt
            .connect_exit_node_pq(vpn_config("first", public_key, endpoint, true))
            .await
            .is_ok());
        rt.test_env.adapter.lock().await.checkpoint();
        pq_disconnect_emitted(&mut rt);

        // Different endpoint - PQ connection has to be re-established
        // PQ keys are not fetched yet, so exit node peer is not added to WG
        assert!(rt
            .connect_exit_node_pq(vpn_config("first", public_key, other_endpoint, true))
            .await
            .is_ok());
        rt.test_env.adapter.lock().await.checkpoint();

        assert!(pq_disconnect_emitted(&mut rt));
        assert_eq!(
            rt.requested_state.exit_node.as_ref().unwrap().node.endpoint,
            Some(other_endpoint)
        );

        // Non-PQ connection to the same node - PQ has to be stopped and flag cleared
        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        assert!(rt
            .connect_exit_node(vpn_config("first", public_key, other_endpoint, false))
            .await
            .is_ok());
        rt.test_env.adapter.lock().await.checkpoint();

        assert!(pq_disconnect_emitted(&mut rt));
        assert!(!rt.requested_state.exit_node.as_ref().unwrap().postquantum);
        assert!(rt.entities.postquantum_wg.peer_pubkey().is_none());

        // PQ connection again after non-PQ one with the same params must not be ignored.
        // PQ keys are not fetched yet, so the existing exit node peer gets removed from WG
        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        assert!(rt
            .connect_exit_node_pq(vpn_config("first", public_key, other_endpoint, true))
            .await
            .is_ok());
        rt.test_env.adapter.lock().await.checkpoint();

        assert!(rt.requested_state.exit_node.as_ref().unwrap().postquantum);
        assert_eq!(rt.entities.postquantum_wg.peer_pubkey(), Some(public_key));
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_duplicate_allowed_ips() {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);
        let features = Features::default();
        let private_key = SecretKey::gen();

        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: private_key.clone(),
                ..Default::default()
            },
            features,
            None,
        )
        .await
        .unwrap();

        let first_ip_network = ipnet::IpNet::from(IpAddr::from(Ipv4Addr::new(1, 2, 3, 4)));
        let second_ip_network = ipnet::IpNet::from(IpAddr::from(Ipv4Addr::new(4, 3, 2, 1)));

        let config = Config {
            this: PeerBase {
                identifier: "identifier".to_owned(),
                public_key: private_key.public(),
                hostname: telio_utils::Hidden("hostname".to_owned()),
                ip_addresses: Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
                nickname: Some(telio_utils::Hidden("nickname".to_owned())),
            },
            peers: Some(vec![
                Peer {
                    base: PeerBase {
                        public_key: SecretKey::gen().public(),
                        ip_addresses: Some(vec![first_ip_network.addr()]),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                Peer {
                    base: PeerBase {
                        public_key: SecretKey::gen().public(),
                        ip_addresses: Some(vec![second_ip_network.addr()]),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ]),
            derp_servers: None,
            dns: None,
        };

        let meshnet_config = {
            Arc::new(
                crate::connection_config::MeshnetConnectionConfigBuilder::new(
                    SecretKey::gen().public(),
                ),
            )
            .with_allowed_ips(vec![first_ip_network])
            .build()
        };

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(2)
            .await;
        assert!(matches!(rt.set_config(&Some(config)).await, Ok(())));
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(0)
            .await;
        let _expected_error: super::Error = wg_controller::Error::BadAllowedIps.into();
        assert!(matches!(
            rt.connect_exit_node(meshnet_config).await,
            Err(_expected_error)
        ));
        rt.test_env.adapter.lock().await.checkpoint();
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_exit_node_demote() {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);
        let features = Default::default();
        let private_key = SecretKey::gen();

        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: private_key.clone(),
                ..Default::default()
            },
            features,
            None,
        )
        .await
        .unwrap();

        let pubkey = private_key.public();
        let meshnet_config = {
            Arc::new(crate::connection_config::MeshnetConnectionConfigBuilder::new(pubkey)).build()
        };
        let peer_base = PeerBase {
            identifier: "identifier".to_owned(),
            public_key: pubkey,
            hostname: telio_utils::Hidden("hostname".to_owned()),
            ip_addresses: Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
            nickname: Some(telio_utils::Hidden("nickname".to_owned())),
        };
        let config = Some(Config {
            this: peer_base.clone(),
            peers: Some(vec![Peer {
                base: peer_base.clone(),
                ..Default::default()
            }]),
            derp_servers: None,
            dns: None,
        });

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        assert!(rt.set_config(&config).await.is_ok());
        assert!(rt.requested_state.exit_node.is_none());
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        assert!(rt.connect_exit_node(meshnet_config).await.is_ok());
        assert_eq!(
            rt.requested_state
                .exit_node
                .as_ref()
                .unwrap()
                .node
                .public_key,
            pubkey
        );
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(0)
            .await;
        assert!(rt.set_config(&config).await.is_ok());
        assert_eq!(
            rt.requested_state
                .exit_node
                .as_ref()
                .unwrap()
                .node
                .public_key,
            pubkey
        );
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        assert!(rt.disconnect_exit_node(&pubkey).await.is_ok());
        assert!(rt.requested_state.exit_node.is_none());
        rt.test_env.adapter.lock().await.checkpoint();
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_default_features_when_direct_is_empty() {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);
        let features = Features {
            direct: Some(FeatureDirect {
                providers: None,
                ..Default::default()
            }),
            ..Default::default()
        };

        let private_key = SecretKey::gen();

        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: private_key.clone(),
                ..Default::default()
            },
            features,
            None,
        )
        .await
        .unwrap();

        assert!(
            rt.entities.meshnet.is_right(),
            "Meshnet is not configured yet"
        );

        let pubkey = private_key.public();
        let peer_base = PeerBase {
            identifier: "identifier".to_owned(),
            public_key: pubkey,
            hostname: telio_utils::Hidden("hostname".to_owned()),
            ip_addresses: Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
            nickname: Some(telio_utils::Hidden("nickname".to_owned())),
        };
        let config = Some(Config {
            this: peer_base.clone(),
            peers: Some(vec![Peer {
                base: peer_base.clone(),
                ..Default::default()
            }]),
            derp_servers: None,
            dns: None,
        });

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.set_config(&config).await.unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        let entities = rt
            .entities
            .meshnet
            .expect_left("Meshnet entities should be available when meshnet was configured")
            .direct
            .as_ref()
            .expect("Direct entities should be available when \"direct\" feature is on");

        assert!(entities.upnp_endpoint_provider.is_none());
        assert!(entities.local_interfaces_endpoint_provider.is_some());
        assert!(entities.stun_endpoint_provider.is_some());
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_default_features_when_provider_is_empty() {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);
        let features = Features {
            direct: Some(FeatureDirect {
                providers: Some(HashSet::new()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let private_key = SecretKey::gen();

        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: private_key.clone(),
                ..Default::default()
            },
            features,
            None,
        )
        .await
        .unwrap();

        assert!(
            rt.entities.meshnet.is_right(),
            "Meshnet is not configured yet"
        );

        let pubkey = private_key.public();
        let peer_base = PeerBase {
            identifier: "identifier".to_owned(),
            public_key: pubkey,
            hostname: telio_utils::Hidden("hostname".to_owned()),
            ip_addresses: Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
            nickname: Some(telio_utils::Hidden("nickname".to_owned())),
        };
        let config = Some(Config {
            this: peer_base.clone(),
            peers: Some(vec![Peer {
                base: peer_base.clone(),
                ..Default::default()
            }]),
            derp_servers: None,
            dns: None,
        });

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.set_config(&config).await.unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        let entities = rt
            .entities
            .meshnet
            .expect_left("Meshnet entities should be available when meshnet was configured")
            .direct
            .as_ref()
            .expect("Direct entities should be available when \"direct\" feature is on");

        assert!(entities.upnp_endpoint_provider.is_none());
        assert!(entities.local_interfaces_endpoint_provider.is_none());
        assert!(entities.stun_endpoint_provider.is_none());
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_enable_all_direct_features() {
        use telio_model::features::FeatureSkipUnresponsivePeers;

        let (sender, _receiver) = tokio::sync::broadcast::channel(1);

        let providers = maplit::hashset! {
            telio_model::features::EndpointProvider::Stun,
            telio_model::features::EndpointProvider::Upnp,
            telio_model::features::EndpointProvider::Local,
        };

        let features = Features {
            direct: Some(FeatureDirect {
                providers: Some(providers),
                skip_unresponsive_peers: Some(FeatureSkipUnresponsivePeers {
                    no_rx_threshold_secs: 42,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let private_key = SecretKey::gen();

        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: private_key.clone(),
                ..Default::default()
            },
            features,
            None,
        )
        .await
        .unwrap();

        assert!(
            rt.entities.meshnet.is_right(),
            "Meshnet is not configured yet"
        );

        let pubkey = private_key.public();
        let peer_base = PeerBase {
            identifier: "identifier".to_owned(),
            public_key: pubkey,
            hostname: telio_utils::Hidden("hostname".to_owned()),
            ip_addresses: Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
            nickname: Some(telio_utils::Hidden("nickname".to_owned())),
        };
        let config = Some(Config {
            this: peer_base.clone(),
            peers: Some(vec![Peer {
                base: peer_base.clone(),
                ..Default::default()
            }]),
            derp_servers: None,
            dns: None,
        });

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.set_config(&config).await.unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        let entities = rt
            .entities
            .meshnet
            .expect_left("Meshnet entities should be available when meshnet was configured")
            .direct
            .as_ref()
            .expect("Direct entities should be available when \"direct\" feature is on");

        assert!(entities.upnp_endpoint_provider.is_some());
        assert!(entities.local_interfaces_endpoint_provider.is_some());
        assert!(entities.stun_endpoint_provider.is_some());
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_set_config_with_wrong_public_key() {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);

        let features = Features::default();
        let private_key = SecretKey::gen();
        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: private_key.clone(),
                ..Default::default()
            },
            features,
            None,
        )
        .await
        .unwrap();

        fn gen_config(public_key: PublicKey) -> Config {
            let peer_base = PeerBase {
                identifier: "identifier".to_owned(),
                public_key,
                hostname: telio_utils::Hidden("hostname".to_owned()),
                ip_addresses: Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
                nickname: Some(telio_utils::Hidden("nickname".to_owned())),
            };
            Config {
                this: peer_base.clone(),
                peers: Some(vec![Peer {
                    base: peer_base.clone(),
                    ..Default::default()
                }]),
                derp_servers: None,
                dns: None,
            }
        }

        let valid_cfg = Some(gen_config(private_key.public()));
        let invalid_cfg = Some(gen_config(SecretKey::gen().public()));

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;

        assert!(rt.set_config(&valid_cfg).await.is_ok());
        assert!(matches!(
            rt.set_config(&invalid_cfg).await.unwrap_err().variant(),
            ErrorVariant::BadPublicKey
        ));
    }

    struct MakeInternalFailingProtector;

    impl Protector for MakeInternalFailingProtector {
        fn make_external(&self, _socket: NativeSocket) -> tokio::io::Result<()> {
            Ok(())
        }

        fn make_internal(&self, _socket: NativeSocket) -> tokio::io::Result<()> {
            Err(tokio::io::Error::from(ErrorKind::PermissionDenied))
        }

        fn clean(&self, _socket: NativeSocket) {}

        fn set_fwmark(&self, _: u32) {}

        fn set_tunnel_interface(&self, _interface: u64) {}

        fn set_ext_if_filter(&self, _list: &[String]) {}
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_set_config_with_failing_session_keeper_start() {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);

        let protect = Arc::new(MakeInternalFailingProtector);

        let providers = maplit::hashset! {
            telio_model::features::EndpointProvider::Stun,
            telio_model::features::EndpointProvider::Upnp,
            telio_model::features::EndpointProvider::Local,
        };

        let features = Features {
            direct: Some(FeatureDirect {
                providers: Some(providers),
                ..Default::default()
            }),
            ..Default::default()
        };
        let private_key = SecretKey::gen();
        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: private_key.clone(),
                ..Default::default()
            },
            features,
            Some(protect),
        )
        .await
        .unwrap();

        fn gen_config(public_key: PublicKey) -> Config {
            let peer_base = PeerBase {
                identifier: "identifier".to_owned(),
                public_key,
                hostname: telio_utils::Hidden("hostname".to_owned()),
                ip_addresses: Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
                nickname: Some(telio_utils::Hidden("nickname".to_owned())),
            };
            Config {
                this: peer_base.clone(),
                peers: Some(vec![Peer {
                    base: peer_base.clone(),
                    ..Default::default()
                }]),
                derp_servers: None,
                dns: None,
            }
        }

        let valid_cfg = Some(gen_config(private_key.public()));

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;

        assert!(rt.set_config(&valid_cfg).await.is_ok());
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_set_private_key_when_meshnet_is_on() {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);

        let features = Features::default();
        let old_private_key = SecretKey::gen();
        let new_private_key = SecretKey::gen();
        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: old_private_key,
                ..Default::default()
            },
            features,
            None,
        )
        .await
        .unwrap();

        let peer_base = PeerBase {
            identifier: "identifier".to_owned(),
            public_key: new_private_key.public(),
            hostname: telio_utils::Hidden("hostname".to_owned()),
            ip_addresses: Some(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
            nickname: Some(telio_utils::Hidden("nickname".to_owned())),
        };
        let config = Config {
            this: peer_base.clone(),
            peers: Some(vec![Peer {
                base: peer_base.clone(),
                ..Default::default()
            }]),
            derp_servers: None,
            dns: None,
        };
        let config = Some(config);

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        assert!(rt.set_private_key(&new_private_key).await.is_ok());
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.set_config(&config).await.unwrap();
        assert!(matches!(
            rt.set_private_key(&SecretKey::gen())
                .await
                .unwrap_err()
                .variant(),
            ErrorVariant::BadPublicKey
        ));
    }

    #[cfg(not(windows))]
    #[tokio::test(start_paused = true)]
    async fn test_disabling_meshnet_will_not_fail_if_wg_has_not_listen_port() {
        let sender = tokio::sync::broadcast::channel(1).0;

        let pk = SecretKey::gen();
        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: pk.clone(),
                ..Default::default()
            },
            Default::default(),
            None,
        )
        .await
        .unwrap();

        rt.test_env
            .adapter
            .lock()
            .await
            .expect_send_uapi_cmd()
            .returning(|_| {
                Ok(uapi::Response {
                    errno: 0,
                    interface: Some(Interface::default()),
                })
            });
        assert!(rt
            .entities
            .wireguard_interface
            .wait_for_listen_port(Duration::from_secs(1))
            .await
            .is_err());

        assert!(rt.set_private_key(&pk).await.is_ok());
        assert!(rt.set_config(&None).await.is_ok());
    }

    #[cfg(not(windows))]
    #[rstest]
    #[case(true)]
    #[case(false)]
    #[tokio::test(start_paused = true)]
    async fn test_ipv6_feature(#[case] ipv6: bool) {
        let (sender, _receiver) = tokio::sync::broadcast::channel(1);

        let mut features = Features::default();
        features.ipv6 = ipv6;
        let private_key = SecretKey::gen();
        let mut rt = Runtime::start(
            sender,
            DeviceConfig {
                private_key: private_key.clone(),
                ..Default::default()
            },
            features,
            None,
        )
        .await
        .unwrap();

        let peer_base = PeerBase {
            identifier: "identifier".to_owned(),
            public_key: private_key.public(),
            hostname: telio_utils::Hidden("hostname".to_owned()),
            ip_addresses: Some(vec![
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc00a, 0x2ff)),
            ]),
            nickname: Some(telio_utils::Hidden("nickname".to_owned())),
        };
        let config = Config {
            this: peer_base.clone(),
            peers: Some(vec![Peer {
                base: peer_base.clone(),
                ..Default::default()
            }]),
            derp_servers: None,
            dns: None,
        };

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;
        rt.entities
            .wireguard_interface
            .set_listen_port(1234)
            .await
            .unwrap();
        rt.test_env.adapter.lock().await.checkpoint();

        rt.test_env
            .adapter
            .expect_send_uapi_cmd_generic_call(1)
            .await;

        assert!(rt.set_config(&Some(config)).await.is_ok());

        let has_ipv6_address = rt
            .entities
            .wireguard_interface
            .get_interface()
            .await
            .unwrap()
            .peers
            .values()
            .any(|p| {
                p.allowed_ips.iter().any(|ip| match ip {
                    ipnet::IpNet::V4(_) => false,
                    ipnet::IpNet::V6(_) => true,
                })
            });

        assert_eq!(ipv6, has_ipv6_address);
    }

    #[rstest]
    #[case(telio_proto::GrpcError::Unknown as i32, VpnConnectionError::Unknown)]
    #[case(telio_proto::GrpcError::ConnectionLimitReached as i32, VpnConnectionError::ConnectionLimitReached)]
    #[case(telio_proto::GrpcError::ServerMaintenance as i32, VpnConnectionError::ServerMaintenance)]
    #[case(telio_proto::GrpcError::Unauthenticated as i32, VpnConnectionError::Unauthenticated)]
    #[case(telio_proto::GrpcError::Superseded as i32, VpnConnectionError::Superseded)]
    #[case(telio_proto::GrpcError::UnsupportedCipher as i32, VpnConnectionError::UnsupportedCipher)]
    fn test_convert_connection_error(
        #[case] llt_proto_error_code: i32,
        #[case] expected_code: VpnConnectionError,
    ) {
        let connection_error = ConnectionError {
            code: llt_proto_error_code,
            ..Default::default()
        };

        assert_eq!(convert_connection_error(connection_error), expected_code);
    }

    #[test]
    fn test_convert_connection_error_with_unknown_code() {
        const UNKNOWN_ERROR_CODE: i32 = telio_proto::GrpcError::UnsupportedCipher as i32 + 1;

        let connection_error = ConnectionError {
            code: UNKNOWN_ERROR_CODE,
            ..Default::default()
        };

        assert_eq!(
            convert_connection_error(connection_error),
            telio_model::mesh::VpnConnectionError::Unknown
        );
    }

    #[test]
    fn test_sanitizing_sanitize_neptun_config() {
        assert!(Runtime::sanitize_neptun_config(None, AdapterType::NepTUN).is_none());
        assert!(Runtime::sanitize_neptun_config(None, AdapterType::LinuxNativeWg).is_none());
        assert!(Runtime::sanitize_neptun_config(Some(12345), AdapterType::NepTUN).is_some());
        assert!(Runtime::sanitize_neptun_config(Some(12345), AdapterType::LinuxNativeWg).is_none());
    }
}
