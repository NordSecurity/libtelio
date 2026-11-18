use connection_config::{
    ApplySome, ConnectionConfig, MeshnetConnectionConfigBuilder, VpnConnectionConfigBuilder,
};
pub use telio_core::{adapter, connection_config, defaults_builder, logging, types};
pub use telio_model::cipher;

use anyhow::anyhow;
use ffi_helpers::{error_handling, panic as panic_handling};
use ipnet::IpNet;
use telio_crypto::{PublicKey, SecretKey};
use telio_wg::AdapterType;
use tracing::{error, trace};

use telio_sockets::protector::make_external_protector;

use std::{
    convert::TryInto,
    net::{IpAddr, SocketAddr},
    panic::{self, AssertUnwindSafe},
    sync::{Arc, Mutex, Once},
    time::Duration,
};

use self::types::*;
pub use telio_core::adapter::{
    CustomAdapter, TelioCustomAdapter, WgCmd, WgDevice, WgInterface, WgPeer, WgResponse,
};
use telio_core::device::{Device, DeviceConfig, Error as DevError, Result as DevResult};
use telio_model::{
    config::{Config, ConfigParseError},
    event::*,
    features::Features,
    mesh::Node,
    tp_lite_stats::{DnsRedirect, NoopCallback, TpLiteStatsCallback, TpLiteStatsOptions},
};

// debug tools
use telio_utils::{
    backtrace::log_current_backtrace, commit_sha, telio_log_debug, telio_log_error, telio_log_info,
    version_tag,
};

const DEFAULT_PANIC_MSG: &str = "libtelio panicked";
const GENERATED_ERROR_MESSAGE: &str = "generated_error_test_call_stack";

pub type FfiResult<T> = Result<T, Arc<TelioError>>;

/// Error returned over FFI, carries the backtrace of the place where it was created
#[derive(thiserror::Error)]
#[error("{variant}")]
pub struct TelioError {
    variant: TelioErrorVariant,
    backtrace: Arc<Backtrace>,
}

impl TelioError {
    pub fn new(variant: impl Into<TelioErrorVariant>) -> Arc<Self> {
        Arc::new(Self {
            variant: variant.into(),
            backtrace: Arc::new(Backtrace::capture()),
        })
    }

    /// Keeps the backtrace captured when the device error was created
    pub fn from_device(err: DevError) -> Arc<Self> {
        Arc::new(Self {
            variant: err.variant().into(),
            backtrace: err.backtrace(),
        })
    }

    pub fn variant(&self) -> TelioErrorVariant {
        self.variant.clone()
    }

    pub fn backtrace(&self) -> Arc<Backtrace> {
        self.backtrace.clone()
    }
}

// Skips the backtrace, so logged errors look the same as the bare variant
impl std::fmt::Debug for TelioError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.variant.fmt(f)
    }
}

/// Execute a given closure and catch any panics
///
/// If the closure returns an error or panics, the inner errors or panic message is added to LAST_ERROR storage
fn catch_ffi_panic<T, F>(expr: F) -> FfiResult<T>
where
    F: FnMut() -> FfiResult<T>,
{
    let result = panic::catch_unwind(AssertUnwindSafe(expr)).map_err(|e| {
        let message = panic_handling::recover_panic_message(e)
            .unwrap_or_else(|| DEFAULT_PANIC_MSG.to_string());
        anyhow::Error::from(panic_handling::Panic { message })
    });
    match result {
        Ok(Ok(res)) => Ok(res),
        Ok(Err(err)) => {
            error_handling::update_last_error(anyhow!(err.to_string()));
            Err(err)
        }
        Err(err) => {
            let err_string = err.to_string();
            error_handling::update_last_error(anyhow!(err_string.clone()));
            Err(TelioError::new(TelioErrorVariant::UnknownError {
                inner: err_string,
            }))
        }
    }
}

/// Get current version tag.
pub fn get_version_tag() -> String {
    version_tag().to_owned()
}

/// Get current commit sha.
pub fn get_commit_sha() -> String {
    commit_sha().to_owned()
}

/// Get number of bytes currently allocated on the Rust heap by libtelio.
pub fn get_memory_usage() -> u64 {
    panic::catch_unwind(|| crate::ALLOC.allocated()).unwrap_or(0)
}

/// Generate a new secret key.
pub fn generate_secret_key() -> SecretKey {
    SecretKey::gen()
}

/// Get the public key that corresponds to a given private key.
pub fn generate_public_key(secret_key: SecretKey) -> PublicKey {
    secret_key.public()
}

/// Parse a comma-separated list of cipher names into a [`Vec`] of known [`Cipher`] values.
///
/// Unknown cipher names are ignored. Duplicate cipher names are
/// silently deduplicated. Parser is case-sensitive.
/// Cipher names shall follow IANA registry AEAD ciphers naming convention.
///
/// Example: `parse_ciphers("AEAD_CHACHA20_POLY1305, AEAD_AEGIS256, unknown").to_string()` →
/// `[Cipher::Chacha20Poly1305, Cipher::Aegis256]`
pub fn parse_ciphers(ciphers: String) -> Vec<cipher::Cipher> {
    cipher::parse_ciphers(ciphers)
}

/// Utility function to get the default feature config
pub fn get_default_feature_config() -> Features {
    Features::default()
}

/// Utility function to create a `Features` object from a json-string
/// Passing an empty string will return the default feature config
pub fn deserialize_feature_config(fstr: String) -> FfiResult<Features> {
    if fstr.is_empty() {
        Ok(Features::default())
    } else {
        serde_json::from_str(&fstr).map_err(|err| {
            telio_log_debug!("Failed to deserialize feature config with error: {err:?}");
            TelioError::new(TelioErrorVariant::InvalidString)
        })
    }
}

/// Utility function to create a `Config` object from a json-string
pub fn deserialize_meshnet_config(cfg_str: String) -> FfiResult<Config> {
    match Config::new_from_str(&cfg_str) {
        Ok((cfg, _)) => Ok(cfg),
        Err(e) => match e {
            ConfigParseError::BadConfig => Err(TelioError::new(TelioErrorVariant::BadConfig)),
            _ => Err(TelioError::new(TelioErrorVariant::InvalidString)),
        },
    }
}

/// Utility function to create a json-string from a Features instance
pub fn serialize_feature_config(features: &Features) -> FfiResult<String> {
    features.serialize().map_err(TelioError::new)
}

#[cfg(target_os = "android")]
#[no_mangle]
/// Initialize OS certificate store, should be called only once. Without call to telio_init_cert_store
/// telio will not be able to verify https certificates in the system certificate store.
/// # Params
/// - `env`:    see https://developer.android.com/training/articles/perf-jni#javavm-and-jnienv
/// - `ctx`:    see https://developer.android.com/reference/android/content/Context
pub extern "C" fn Java_com_nordsec_telio_TelioCert_initCertStore<'caller>(
    mut env: jni::EnvUnowned<'caller>,
    _class: jni::objects::JClass<'caller>,
    ctx: jni::objects::JObject<'caller>,
) -> u8 {
    use jni::Outcome;
    use once_cell::sync::OnceCell;

    static RESULT: OnceCell<u8> = OnceCell::new();
    *RESULT.get_or_init(|| {
        let outcome = env
            .with_env(|env| rustls_platform_verifier::android::init_with_env(env, ctx))
            .into_outcome();
        match outcome {
            Outcome::Ok(()) => {
                telio_log_debug!("Successfully initialized certificate store");
                0
            }
            Outcome::Err(err) => {
                telio_log_error!("Failed to initialize certificate store {err:?}");
                1
            }
            Outcome::Panic(payload) => {
                let message = panic_handling::recover_panic_message(payload)
                    .unwrap_or_else(|| DEFAULT_PANIC_MSG.to_string());
                telio_log_error!("Panicked while initializing certificate store: {message}");
                1
            }
        }
    })
}

/// Optional settings for starting the telio device.
///
/// Every field defaults to "not set", so supporting a new option requires a
/// single additional field instead of an additional `start*` function.
#[derive(Debug, Default)]
pub struct StartConfig {
    /// Name of the tunnel interface opened by the adapter. When not set, telio
    /// picks a platform default.
    pub name: Option<String>,
    /// Interfaces to skip while looking for the default interface.
    pub ext_if_filter: Option<Vec<String>>,
    /// MTU to set on the adapter interface, at least 1280. When not set, the
    /// adapter picks its own. Only supported by the Windows native adapter,
    /// starting any other adapter with it set fails.
    pub mtu: Option<u32>,
    /// File descriptor of an already open tunnel, which telio takes ownership
    /// of and closes on stop. When not set, the adapter opens its own tunnel.
    /// Ignored on Windows.
    pub tun: Option<i32>,
}

impl StartConfig {
    fn to_device_config(
        &self,
        private_key: SecretKey,
        adapter: TelioAdapterType,
    ) -> FfiResult<DeviceConfig> {
        if self.mtu.is_some() && !matches!(adapter, TelioAdapterType::WindowsNativeTun) {
            return Err(TelioError::new(TelioErrorVariant::UnknownError {
                inner: "MTU is only supported by the Windows native adapter".to_owned(),
            }));
        }
        let adapter = adapter
            .try_into()
            .map_err(|e| TelioError::new(TelioErrorVariant::UnknownError { inner: e }))?;

        // Take ownership of the descriptor only after every fallible step: an
        // early return would drop it and close an fd the caller still owns
        #[cfg(not(target_os = "windows"))]
        let tun = self.tun.map(|fd| {
            use std::os::fd::{FromRawFd, OwnedFd};
            // SAFETY: the caller hands over an open descriptor it no longer uses
            unsafe { OwnedFd::from_raw_fd(fd) }
        });
        #[cfg(target_os = "windows")]
        let tun = None;

        Ok(DeviceConfig {
            private_key,
            adapter,
            fwmark: None,
            name: self.name.clone(),
            tun,
            ext_if_filter: self.ext_if_filter.clone(),
            mtu: self.mtu,
        })
    }
}

pub struct Telio {
    inner: Mutex<Option<Device>>,
    id: usize,
}

impl Telio {
    /// Create new telio library instance
    /// # Parameters
    /// - `events`:     Events callback
    /// - `features`:   JSON string of enabled features
    pub fn new(features: Features, events: Box<dyn TelioEventCb>) -> FfiResult<Self> {
        let serialized_event_fn = format!("{events:?}");
        let ret = Self::new_common(&features, events, None);
        Self::log_entry(features, serialized_event_fn, &ret);
        ret
    }

    /// Create new telio library instance
    /// # Parameters
    /// - `events`:     Events callback
    /// - `features`:   JSON string of enabled features
    /// - `protect`:    Callback executed after exit-node connect (for VpnService::protectFromVpn())
    pub fn new_with_protect(
        features: Features,
        events: Box<dyn TelioEventCb>,
        protect: Box<dyn TelioProtectCb>,
    ) -> FfiResult<Self> {
        let serialized_event_fn = format!("{events:?}");
        let ret = Self::new_common(&features, events, Some(protect));
        Self::log_entry(features, serialized_event_fn, &ret);
        ret
    }

    fn new_common(
        features: &Features,
        events: Box<dyn TelioEventCb>,
        #[allow(unused)] protect_cb: Option<Box<dyn TelioProtectCb>>,
    ) -> FfiResult<Self> {
        let events = Arc::new(events);
        let event_dispatcher = move |event: Box<Event>| {
            let event_res = events.event(*event);
            if let Err(err) = event_res {
                telio_log_error!("Could not call event callback due to error: {:?}", err);
            }
        };

        let panic_event_dispatcher = event_dispatcher.clone();
        PANIC_HOOK.call_once(|| {
            let events = panic_event_dispatcher;
            panic::set_hook(Box::new(move |info| {
                // We need it on the logs as well ...
                telio_log_error!("{}", info);

                log_current_backtrace();

                let err = {
                    let message = {
                        if let Some(msg) = info.payload().downcast_ref::<String>() {
                            msg.clone()
                        } else if let Some(msg) = info.payload().downcast_ref::<&str>() {
                            msg.to_string()
                        } else {
                            DEFAULT_PANIC_MSG.to_string()
                        }
                    };
                    anyhow::Error::from(panic_handling::Panic { message })
                };

                // Updating LAST_ERROR.
                // NOTE: this "could" duplicate updating error, if the error happens on ffi call stack as well ...
                error_handling::update_last_error(err);

                // Send this "cry for help" to whoever is on the upper side
                let e = Event::builder::<Error>()
                    .set(ErrorCode::Unknown)
                    .set(ErrorLevel::Critical)
                    .set(format!("{info}"))
                    .build();

                if let Some(e) = e {
                    let e = Box::new(e);
                    telio_log_debug!("call_once: {:?}", e);
                    events(e);
                }
            }));
        });

        #[cfg(not(target_os = "android"))]
        let protect = None;
        #[cfg(target_os = "android")]
        let protect: Option<telio_sockets::Protect> = match protect_cb {
            Some(protect) => {
                let protect = protect;
                Some(Arc::new(move |fd| {
                    let protect_res = protect.protect(fd);
                    if let Err(err) = protect_res {
                        telio_log_error!("Could not call protect callback due to {:?}", err);
                    }
                }))
            }
            _ => None,
        };

        catch_ffi_panic(|| {
            let features = features.clone();
            let event_dispatcher = event_dispatcher.clone();
            let protect = protect.clone();
            let device = Device::new(
                features,
                event_dispatcher,
                protect.map(make_external_protector),
            )
            .map_err(TelioError::from_device)?;
            Ok(Self {
                inner: Mutex::new(Some(device)),
                id: {
                    use rand::Rng;
                    rand::rng().next_u64() as usize
                },
            })
        })
    }

    fn log_entry(features: Features, serialized_event_fn: String, ret: &FfiResult<Telio>) {
        telio_log_info!(
            "Telio::new entry. features: {:?}. Event_ptr: {serialized_event_fn}. Return value: {:?}",
            features,
            ret.as_ref().map(|_| ())
        );
    }

    fn device_op<F, R>(&self, break_on_lock_error: bool, mut op: F) -> FfiResult<R>
    where
        F: FnMut(&mut Device) -> FfiResult<R>,
    {
        let mut dev = match self.inner.lock() {
            Ok(dev) => dev,
            Err(poisoned) => {
                telio_log_debug!("main telio lock has been poisoned");
                match break_on_lock_error {
                    true => return Err(TelioError::new(TelioErrorVariant::LockError)),
                    false => poisoned.into_inner(),
                }
            }
        };

        match *dev {
            Some(ref mut dev) => op(dev),
            None => Err(TelioError::new(TelioErrorVariant::NotStarted)),
        }
    }

    /// Completely stop and uninit telio lib.
    pub fn shutdown(&self) -> FfiResult<()> {
        catch_ffi_panic(|| {
            self.device_op(false, |dev| {
                dev.stop();
                dev.shutdown_art();
                Ok(())
            })
        })
    }

    /// Explicitly deallocate telio object and shutdown async rt.
    pub fn shutdown_hard(&self) -> FfiResult<()> {
        let res = catch_ffi_panic(|| {
            let mut dev = match self.inner.lock() {
                Ok(dev) => dev,
                Err(poisoned) => poisoned.into_inner(),
            };
            let mut shutdown = false;
            if let Some(ref mut dev) = *dev {
                shutdown = dev.try_shutdown_art(Duration::from_millis(1000)).is_ok();
            }
            *dev = None;
            Ok(shutdown)
        });

        if res.is_ok() {
            telio_log_debug!("Telio::shutdown_hard sucessfull");
            return Ok(());
        }

        telio_log_debug!("Unknown error - Telio::shutdown_hard");
        Err(TelioError::new(TelioErrorVariant::UnknownError {
            inner: "Unknown error - Telio::shutdown_hard".to_owned(),
        }))
    }
    /// Start telio with specified adapter.
    ///
    /// Adapter will attempt to open its own tunnel.
    pub fn start_custom(
        &self,
        private_key: SecretKey,
        adapter: Arc<dyn TelioCustomAdapter>,
    ) -> FfiResult<()> {
        let adapter: Arc<CustomAdapter> = Arc::new(CustomAdapter(adapter));
        let adapter = AdapterType::Custom(adapter);
        telio_log_info!(
            "Telio::start entry with instance id: {}. Public key: {:?}. Adapter: {:?}",
            self.id,
            private_key.public(),
            &adapter
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.start(DeviceConfig {
                    private_key: private_key.clone(),
                    adapter: adapter.clone(),
                    fwmark: None,
                    name: None,
                    tun: None,
                    ext_if_filter: None,
                    mtu: None,
                })
                .log_result("Telio::start")
            })
        })
    }

    /// Start telio with specified adapter.
    ///
    /// Adapter will attempt to open its own tunnel.
    pub fn start(&self, private_key: SecretKey, adapter: TelioAdapterType) -> FfiResult<()> {
        self.start_with_config(private_key, adapter, StartConfig::default())
    }

    /// Start telio with specified adapter and name.
    ///
    /// Adapter will attempt to open its own tunnel.
    pub fn start_named(
        &self,
        private_key: SecretKey,
        adapter: TelioAdapterType,
        name: String,
    ) -> FfiResult<()> {
        self.start_with_config(
            private_key,
            adapter,
            StartConfig {
                name: Some(name),
                ..Default::default()
            },
        )
    }

    /// Start telio with specified adapter type, adapter name
    /// and provided external interface filter.
    ///
    /// Adapter will attempt to open its own tunnel.
    pub fn start_named_ext_if_filter(
        &self,
        private_key: SecretKey,
        adapter: TelioAdapterType,
        name: String,
        ext_if_filter: Vec<String>,
    ) -> FfiResult<()> {
        self.start_with_config(
            private_key,
            adapter,
            StartConfig {
                name: Some(name),
                ext_if_filter: Some(ext_if_filter),
                ..Default::default()
            },
        )
    }

    /// Start telio with the specified adapter and the options in `config`.
    ///
    /// Adapter will attempt to open its own tunnel unless `config.tun` is set.
    pub fn start_with_config(
        &self,
        private_key: SecretKey,
        adapter: TelioAdapterType,
        config: StartConfig,
    ) -> FfiResult<()> {
        telio_log_info!(
            "Telio::start_with_config entry with instance id: {}. Public key: {:?}. Adapter: {:?}. Config: {:?}",
            self.id,
            private_key.public(),
            &adapter,
            &config,
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.start(config.to_device_config(private_key.clone(), adapter)?)
                    .log_result("Telio::start_with_config")
            })
        })
    }

    /// Set filtered interface list on adapter.
    ///
    /// # Parameters
    /// - `ext_if_filter`: list of NIC names to exclude, when using external interface.
    ///
    pub fn set_ext_if_filter(&self, ext_if_filter: Vec<String>) -> FfiResult<()> {
        telio_log_info!(
            "Telio::set_ext_if_filter entry with instance id: {}. filtered NICs: {:?}",
            self.id,
            ext_if_filter
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.set_ext_if_filter(ext_if_filter.clone())
                    .map_err(TelioError::from_device)
            })
        })
    }

    /// Set the MTU of the adapter interface, at least 1280. `None` restores the
    /// adapter's own MTU handling.
    ///
    /// Only supported by the Windows native adapter, other adapters fail with
    /// an unsupported-adapter error.
    pub fn set_adapter_mtu(&self, mtu: Option<u32>) -> FfiResult<()> {
        telio_log_info!(
            "Telio::set_adapter_mtu entry with instance id: {}. MTU: {:?}",
            self.id,
            mtu,
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.set_adapter_mtu(mtu)
                    .log_result("Telio::set_adapter_mtu")
            })
        })
    }

    /// Start telio device with specified adapter and already open tunnel.
    ///
    /// Telio will take ownership of tunnel , and close it on stop.
    ///
    /// The file descriptor in the `tun` parameter is not forwarded
    /// on windows
    ///
    /// # Parameters
    /// - `private_key`: base64 encoded private_key.
    /// - `adapter`: Adapter type.
    /// - `tun`: A valid filedescriptor to tun device.
    ///
    pub fn start_with_tun(
        &self,
        private_key: SecretKey,
        adapter: TelioAdapterType,
        tun: i32,
    ) -> FfiResult<()> {
        self.start_with_config(
            private_key,
            adapter,
            StartConfig {
                tun: Some(tun),
                ..Default::default()
            },
        )
    }

    /// Stop telio device.
    pub fn stop(&self) -> FfiResult<()> {
        telio_log_info!("Telio::stop entry with instance id: {}.", self.id,);
        catch_ffi_panic(|| {
            self.device_op(false, |dev| {
                dev.stop();
                Ok(())
            })
        })
    }

    /// get device luid.
    pub fn get_adapter_luid(&self) -> u64 {
        self.device_op(true, |dev| Ok(dev.get_adapter_luid()))
            .unwrap_or_else(|e| {
                telio_log_error!("Telio::get_adapter_luid() failed {:?}", e);
                0
            })
    }

    /// Sets private key for started device.
    ///
    /// If private_key is not set, device will never connect.
    ///
    /// # Parameters
    /// - `private_key`: Base64-encoded WireGuard private key.
    ///
    pub fn set_secret_key(&self, private_key: &SecretKey) -> FfiResult<()> {
        telio_log_info!(
            "Telio::set_private_key entry with instance id: {}. Public key: {:?}",
            self.id,
            private_key.public()
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.set_private_key(private_key)
                    .map_err(TelioError::from_device)
            })
        })
    }

    /// Sets the tun interface file descriptor
    ///
    /// This function only does something on NepTUN adapter.
    ///
    /// # Paramaters
    /// - `tun`: file descriptor of the (u)tun interface
    pub fn set_tun(&self, tun_fd: i32) -> FfiResult<()> {
        telio_log_info!(
            "Telio::set_tun for instance id: {}, tun fd: {tun_fd}",
            self.id,
        );

        #[cfg(not(target_os = "windows"))]
        return catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                use std::os::fd::{FromRawFd, OwnedFd};
                let owned_fd = unsafe { OwnedFd::from_raw_fd(tun_fd) };
                dev.set_tun(owned_fd).map_err(TelioError::from_device)
            })
        });
        #[cfg(target_os = "windows")]
        return Err(TelioError::new(TelioErrorVariant::UnknownError {
            inner: "set_tun is not supported on windows".to_owned(),
        }));
    }

    pub fn get_secret_key(&self) -> SecretKey {
        self.device_op(true, |dev| {
            dev.get_private_key().map_err(TelioError::from_device)
        })
        .unwrap_or_else(|err| {
            telio_log_error!("Telio::get_secret_key: dev.get_private_key: {}", err);
            SecretKey::default()
        })
    }

    /// Sets fmark for started device.
    ///
    /// This function only does something on linux.
    ///
    /// # Parameters
    /// - `fwmark`: unsigned 32-bit integer
    ///
    pub fn set_fwmark(&self, _fwmark: u32) -> FfiResult<()> {
        telio_log_info!(
            "Telio::set_fwmark entry with instance id: {}. fwmark: {}",
            self.id,
            _fwmark
        );
        #[cfg(not(target_os = "linux"))]
        return Ok(());
        #[cfg(target_os = "linux")]
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.set_fwmark(_fwmark).map_err(TelioError::from_device)
            })
        })
    }

    /// Notify telio with network state changes.
    ///
    /// # Parameters
    /// - `network_info`: Json-encoded network state info.
    ///   Format to be decided, pass empty string for now.
    pub fn notify_network_change(&self, network_info: String) -> FfiResult<()> {
        #![allow(unused_variables)]

        telio_log_info!(
            "Telio::notify_network_change entry with instance id: {}.",
            self.id
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.notify_network_change()
                    .log_result("Telio::notify_network_change")
            })
        })
    }

    /// Set the source IP address(es) currently configured on the tunnel
    /// interface. When set, the firewall rejects outbound packets whose source
    /// IP is not one of these.
    ///
    /// # Parameters
    /// - `src_ips`: tunnel interface source IPs, empty to disable.
    pub fn set_tunnel_src_ip(&self, src_ips: Vec<IpAddr>) -> FfiResult<()> {
        telio_log_info!(
            "Telio::set_tunnel_src_ip entry with instance id: {}. src_ips: {:?}",
            self.id,
            src_ips
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.set_tunnel_src_ip(src_ips.clone())
                    .log_result("Telio::set_tunnel_src_ip")
            })
        })
    }

    /// Notify telio system is going to sleep.
    pub fn notify_sleep(&self) -> FfiResult<()> {
        telio_log_info!("telio_notify_sleep entry with instance id: {}.", self.id);
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.notify_sleep().log_result("Telio::notify_sleep")
            })
        })
    }

    /// Notify telio system has woken up.
    pub fn notify_wakeup(&self) -> FfiResult<()> {
        telio_log_info!("telio_notify_wakeup entry with instance id: {}.", self.id);
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.notify_wakeup().log_result("Telio::notify_wakeup")
            })
        })
    }

    /// Connects to an exit node using a [`connection_config::ConnectionConfig`].
    ///
    /// This is the canonical implementation. All other `connect_to_exit_node*` variants
    /// are thin wrappers that build a `ConnectionConfig` and delegate here.
    ///
    /// Routing should be set by the user accordingly.
    ///
    /// # Parameters
    /// - `config`: Connection configuration produced by [`connection_config::VpnConnectionConfigBuilder`]
    ///   or [`connection_config::MeshnetConnectionConfigBuilder`].
    pub fn connect_to_exit_node_with_config(&self, config: Arc<ConnectionConfig>) -> FfiResult<()> {
        telio_log_info!(
            "Telio::connect_to_exit_node_with_config entry with instance id :{}. Identifier: {:?}, Public Key: {:?}. Allowed IPs: {:?}. Endpoint: {:?}. PostQuantum: {:?}. Ciphers: {:?}. Custom PQ upgrader IP: {:?}.",
            self.id,
            config.identifier,
            config.public_key,
            config.allowed_ips,
            config.endpoint,
            config.post_quantum,
            config.supported_ciphers,
            config.pq_upgrader_ip,
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                let cfg = Arc::clone(&config);
                if cfg.post_quantum {
                    dev.connect_vpn_post_quantum(cfg)
                        .log_result("Telio::connect_to_exit_node_with_config (post-quantum)")
                } else {
                    dev.connect_exit_node(cfg)
                        .log_result("Telio::connect_to_exit_node_with_config")
                }
            })
        })
    }

    /// Wrapper for `Telio::connect_to_exit_node_with_id` that doesn't take an identifier.
    pub fn connect_to_exit_node(
        &self,
        public_key: PublicKey,
        allowed_ips: Option<Vec<IpNet>>,
        endpoint: Option<SocketAddr>,
    ) -> FfiResult<()> {
        self.connect_to_exit_node_with_id(None, public_key, allowed_ips, endpoint)
    }

    /// Connects to an exit node. (VPN if endpoint is not NULL, Peer if endpoint is NULL)
    ///
    /// Routing should be set by the user accordingly.
    ///
    /// # Parameters
    /// - `identifier`: String that identifies the exit node, will be generated if null is passed.
    /// - `public_key`: WireGuard public key for an exit node.
    /// - `allowed_ips`: List of subnets which will be routed to the exit node.
    ///   Can be None, same as "0.0.0.0/0".
    /// - `endpoint`: An endpoint to an exit node. Can be None, must contain a port.
    pub fn connect_to_exit_node_with_id(
        &self,
        identifier: Option<String>,
        public_key: PublicKey,
        allowed_ips: Option<Vec<IpNet>>,
        endpoint: Option<SocketAddr>,
    ) -> FfiResult<()> {
        let config = if let Some(ep) = endpoint {
            Arc::new(VpnConnectionConfigBuilder::new(public_key, ep))
                .apply_some(allowed_ips, |b, ips| b.with_allowed_ips(ips))
                .apply_some(identifier, |b, id| b.with_identifier(id))
                .build()
        } else {
            Arc::new(MeshnetConnectionConfigBuilder::new(public_key))
                .apply_some(allowed_ips, |b, ips| b.with_allowed_ips(ips))
                .build()
        };
        self.connect_to_exit_node_with_config(config)
    }

    /// Connects to the VPN exit node with post quantum tunnel.
    ///
    /// Routing should be set by the user accordingly.
    ///
    /// # Parameters
    /// - `identifier`: String that identifies the exit node, will be generated if null is passed.
    /// - `public_key`: WireGuard public key for an exit node.
    /// - `allowed_ips`: List of subnets which will be routed to the exit node.
    ///   Can be None, same as "0.0.0.0/0".
    /// - `endpoint`: An endpoint to an exit node. Must contain a port.
    pub fn connect_to_exit_node_postquantum(
        &self,
        identifier: Option<String>,
        public_key: PublicKey,
        allowed_ips: Option<Vec<IpNet>>,
        endpoint: SocketAddr,
    ) -> FfiResult<()> {
        let config = Arc::new(VpnConnectionConfigBuilder::new(public_key, endpoint))
            .apply_some(allowed_ips, |b, ips| b.with_allowed_ips(ips))
            .apply_some(identifier, |b, id| b.with_identifier(id))
            .force_pq()
            .build();
        self.connect_to_exit_node_with_config(config)
    }

    /// Enables magic DNS if it was not enabled yet,
    ///
    /// Routing should be set by the user accordingly.
    ///
    /// # Parameters
    /// - 'forward_servers': List of DNS servers to route the requests trough.
    pub fn enable_magic_dns(&self, forward_servers: &[IpAddr]) -> FfiResult<()> {
        telio_log_info!(
            "Telio::enable_magic_dns entry with instance id: {}. DNS Server: {:?}",
            self.id,
            forward_servers
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.enable_magic_dns(forward_servers)
                    .log_result("Telio::enable_magic_dns")
            })
        })
    }

    /// Disables magic DNS if it was enabled.
    pub fn disable_magic_dns(&self) -> FfiResult<()> {
        telio_log_info!(
            "Telio::disable_magic_dns entry with instance id: {}.",
            self.id
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.disable_magic_dns()
                    .log_result("Telio::disable_magic_dns")
            })
        })
    }

    /// Disconnects from specified exit node.
    ///
    /// # Parameters
    /// - `public_key`: WireGuard public key for exit node.
    ///
    pub fn disconnect_from_exit_node(&self, public_key: &PublicKey) -> FfiResult<()> {
        telio_log_info!(
            "Telio::disconnect_from_exit_node entry with instance id: {}. Public Key: {:?}",
            self.id,
            public_key
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.disconnect_exit_node(public_key)
                    .log_result("Telio::disconnect_from_exit_node")
            })
        })
    }

    /// Disconnects from all exit nodes with no parameters required.
    pub fn disconnect_from_exit_nodes(&self) -> FfiResult<()> {
        telio_log_info!(
            "Telio::disconnect_from_exit_nodes entry with instance id: {}.",
            self.id
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.disconnect_exit_nodes()
                    .log_result("Telio::disconnect_from_exit_nodes")
            })
        })
    }

    /// Enables meshnet if it is not enabled yet.
    /// In case meshnet is enabled, this updates the peer map with the specified one.
    ///
    /// # Parameters
    /// - `cfg`: Output of GET /v1/meshnet/machines/{machineIdentifier}/map
    ///
    pub fn set_meshnet(&self, cfg: Config) -> FfiResult<()> {
        telio_log_info!(
            "Telio::set_meshnet entry with instance id: {}. Meshmap: {:?}",
            self.id,
            &cfg
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                let cfg = cfg.clone();
                let cfg = Some(cfg);
                dev.set_config(&cfg).log_result("Telio::set_meshnet")
            })
        })
    }

    /// Disables the meshnet functionality by closing all the connections.
    pub fn set_meshnet_off(&self) -> FfiResult<()> {
        telio_log_info!(
            "Telio::set_meshnet_off entry with instance id: {}.",
            self.id
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.set_config(&None).log_result("Telio::set_meshnet_off")
            })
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
        mut collect_stats_cb: Box<dyn TpLiteStatsCallback>,
    ) -> FfiResult<()> {
        telio_log_info!(
            "Telio::enable_tp_lite_stats_collection entry with instance id: {}.",
            self.id
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                let config = config.clone();
                let mut cb: Box<dyn TpLiteStatsCallback> = Box::new(NoopCallback);
                std::mem::swap(&mut collect_stats_cb, &mut cb);
                dev.enable_tp_lite_stats_collection(config, cb)
                    .log_result("Telio::enable_tp_lite_stats_collection")
            })
        })
    }

    /// Disable collection of TP-Lite stats
    pub fn disable_tp_lite_stats_collection(&self) -> FfiResult<()> {
        telio_log_info!(
            "Telio::disable_tp_lite_stats_collection entry with instance id: {}.",
            self.id
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.disable_tp_lite_stats_collection()
                    .log_result("Telio::enable_tp_lite_stats_collection")
            })
        })
    }

    /// Set the TP-Lite DNS whitelisting configuration at runtime: the whitelisted
    /// domains and the (blocking, standard) DNS server redirect pairs. Queries to a
    /// blocking endpoint whose QNAME matches a whitelisted domain are DNAT-rewritten
    /// to the corresponding standard endpoint.
    ///
    /// Requires firewall to be enabled through setting firewall field of Features
    /// object to a non-null value.
    pub fn set_tp_lite_domain_whitelist(
        &self,
        domains: Vec<String>,
        redirects: Vec<DnsRedirect>,
    ) -> FfiResult<()> {
        telio_log_info!(
            "Telio::set_tp_lite_domain_whitelist entry with instance id: {}. domains: {:?}, redirects: {:?}",
            self.id,
            domains,
            redirects
        );
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.set_tp_lite_domain_whitelist(domains.clone(), redirects.clone())
                    .log_result("Telio::set_tp_lite_domain_whitelist")
            })
        })
    }

    pub fn get_status_map(&self) -> Vec<Node> {
        trace!("acquiring dev lock");
        match self.device_op(true, |dev| {
            dev.external_nodes().map_err(TelioError::from_device)
        }) {
            Ok(d) => d,
            Err(err) => {
                error!("Telio::get_status_map: external_nodes: {}", err);
                vec![]
            }
        }
    }

    /// Get last error's message length, including trailing null
    pub fn get_last_error(&self) -> String {
        error_handling::error_message().unwrap_or_else(|| "".to_owned())
    }

    pub fn is_running(&self) -> FfiResult<bool> {
        self.device_op(true, |dev| Ok(dev.is_running()))
    }

    pub fn trigger_analytics_event(&self) -> FfiResult<()> {
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.trigger_analytics_event()
                    .log_result("Telio::trigger_analytics_event")
            })
        })
    }

    pub fn trigger_qos_collection(&self) -> FfiResult<()> {
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                dev.trigger_qos_collection()
                    .log_result("Telio::trigger_qos_collection")
            })
        })
    }

    pub fn receive_ping(&self) -> FfiResult<String> {
        catch_ffi_panic(|| {
            self.device_op(true, |dev| match dev.receive_ping() {
                Ok(res) => Ok(res),
                Err(e) => Err(TelioError::from_device(e)),
            })
        })
    }

    #[allow(clippy::panic)]
    /// For testing only.
    pub fn generate_stack_panic(&self) -> FfiResult<()> {
        catch_ffi_panic(|| {
            if let Ok(true) = self.device_op(true, |dev| Ok(dev.is_running())) {
                panic!("runtime_panic_test_call_stack");
            }
            telio_log_debug!("Unknown error ( Telio::generate_stack_panic )");
            Err(TelioError::new(TelioErrorVariant::UnknownError {
                inner: "".to_owned(),
            }))
        })
    }

    /// For testing only.
    pub fn generate_thread_panic(&self) -> FfiResult<()> {
        catch_ffi_panic(|| {
            self.device_op(true, |dev| {
                if dev.is_running() {
                    let res = dev._panic();
                    if res.is_ok() {
                        return Ok(());
                    }
                }
                telio_log_debug!("Unknown error ( Telio::generate_thread_panic )");
                Err(TelioError::new(TelioErrorVariant::UnknownError {
                    inner: "".to_owned(),
                }))
            })
        })
    }

    /// For testing only.
    pub fn generate_error(&self, from_async: bool) -> FfiResult<()> {
        if from_async {
            catch_ffi_panic(|| {
                self.device_op(true, |dev| {
                    dev.generate_async_backtrace()
                        .map_err(TelioError::from_device)
                })
            })
        } else {
            catch_ffi_panic(foo)
        }
    }
}

fn foo() -> FfiResult<()> {
    bar()
}

fn bar() -> FfiResult<()> {
    baz()
}

fn baz() -> FfiResult<()> {
    quux()
}

fn quux() -> FfiResult<()> {
    Err(TelioError::new(TelioErrorVariant::UnknownError {
        inner: GENERATED_ERROR_MESSAGE.to_owned(),
    }))
}

/// cbindgen:ignore
static PANIC_HOOK: Once = Once::new();

trait FFILog {
    fn log_result(self, caller: &str) -> FfiResult<()>;
}

impl FFILog for DevResult {
    fn log_result(self, caller: &str) -> FfiResult<()> {
        match &self {
            Ok(_) => telio_log_debug!("{}: {:?}", caller, self),
            Err(_) => telio_log_error!("{}: {:?}", caller, self),
        }
        self.map_err(TelioError::from_device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telio_model::features::Features;

    // Same as in telio-model/src/config.rs
    const MAX_CONFIG_LENGTH: usize = 16 * 1024 * 1024;

    const CORRECT_FEATURES_JSON_WITHOUT_IS_TEST_ENV: &str = r#"
        {
            "wireguard":
            {
                "persistent_keepalive": {
                    "vpn": null,
                    "stun": 50
                }
            },
            "nurse":{},
            "lana":
            {
                "event_path": "path/to/some/event/data",
                "prod": true
            },
            "paths":
            {
                "priority": ["relay", "direct"],
                "force": "relay"
            },
            "direct": {},
            "exit_dns": {}
        }"#;

    const CORRECT_FEATURES_JSON_WITH_IS_TEST_ENV: &str = r#"
        {
            "wireguard":
            {
                "persistent_keepalive": {
                    "vpn": null,
                    "stun": 50
                }
            },
            "nurse":{},
            "lana":
            {
                "event_path": "path/to/some/event/data",
                "prod": true
            },
            "paths":
            {
                "priority": ["relay", "direct"],
                "force": "relay"
            },
            "direct": {},
            "exit_dns": {},
            "is_test_env": false
        }"#;

    #[test]
    fn telio_set_meshnet_rejects_too_long_configs() {
        let cfg = "a".repeat(MAX_CONFIG_LENGTH);
        assert!(matches!(
            deserialize_meshnet_config(cfg).map_err(|e| e.variant()),
            Err(TelioErrorVariant::BadConfig)
        ));

        let cfg = "a".repeat(MAX_CONFIG_LENGTH + 2);
        assert!(matches!(
            deserialize_meshnet_config(cfg).map_err(|e| e.variant()),
            Err(TelioErrorVariant::InvalidString)
        ));
    }

    #[test]
    fn telio_error_carries_backtrace() {
        let err = deserialize_meshnet_config("not a config".to_owned()).unwrap_err();
        // Dev profile strips debuginfo, so only check that frames were captured
        assert!(!err.backtrace().functions().is_empty());
    }

    #[test]
    fn telio_error_keeps_device_backtrace() {
        let dev_err = DevError::from(telio_core::device::ErrorVariant::AlreadyStarted);
        let backtrace = dev_err.backtrace();
        let err = TelioError::from_device(dev_err);
        assert!(Arc::ptr_eq(&backtrace, &err.backtrace()));
        assert!(matches!(err.variant(), TelioErrorVariant::AlreadyStarted));
    }

    #[test]
    fn test_telio_new_when_is_test_env_flag_is_missing() {
        #[derive(Debug)]
        struct Events;
        impl TelioEventCb for Events {
            fn event(&self, _payload: Event) -> std::result::Result<(), TelioErrorVariant> {
                Ok(())
            }
        }

        let features =
            deserialize_feature_config(CORRECT_FEATURES_JSON_WITHOUT_IS_TEST_ENV.to_owned())
                .unwrap();
        let res = Telio::new(features, Box::new(Events));

        assert!(res.is_ok());

        // Restore panic hook
        let _ = panic::take_hook();
    }

    #[test]
    fn test_telio_new_when_is_test_env_flag_is_present() {
        #[derive(Debug)]
        struct Events;
        impl TelioEventCb for Events {
            fn event(&self, _payload: Event) -> std::result::Result<(), TelioErrorVariant> {
                Ok(())
            }
        }

        let features =
            deserialize_feature_config(CORRECT_FEATURES_JSON_WITH_IS_TEST_ENV.to_owned()).unwrap();
        let res = Telio::new(features, Box::new(Events));

        assert!(res.is_ok());

        // Restore panic hook
        let _ = panic::take_hook();
    }

    #[test]
    fn test_deserialize_feature_config_empty_string() {
        let actual = deserialize_feature_config("".to_owned()).unwrap();
        let expected = Features::default();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_deserialize_feature_config_valid_string() {
        let actual =
            deserialize_feature_config(CORRECT_FEATURES_JSON_WITHOUT_IS_TEST_ENV.to_owned());
        assert!(actual.is_ok());
    }

    #[test]
    fn test_start_config_mtu_requires_windows_native_adapter() {
        let config = StartConfig {
            mtu: Some(1400),
            ..Default::default()
        };
        let key = SecretKey::gen();

        assert!(config
            .to_device_config(key.clone(), TelioAdapterType::WindowsNativeTun)
            .is_ok());
        assert!(matches!(
            config
                .to_device_config(key, TelioAdapterType::NepTUN)
                .map_err(|e| e.variant()),
            Err(TelioErrorVariant::UnknownError { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_start_config_rejected_does_not_close_callers_tun() {
        use std::os::{
            fd::{AsRawFd, BorrowedFd},
            unix::net::UnixStream,
        };

        let (callers_end, _other_end) = UnixStream::pair().unwrap();
        let fd = callers_end.as_raw_fd();
        let config = StartConfig {
            tun: Some(fd),
            ..Default::default()
        };

        // `Custom` cannot be converted to a device adapter, so the config is rejected
        assert!(matches!(
            config
                .to_device_config(SecretKey::gen(), TelioAdapterType::Custom)
                .map_err(|e| e.variant()),
            Err(TelioErrorVariant::UnknownError { .. })
        ));

        // dup fails with EBADF if the rejected call closed the descriptor
        // SAFETY: `callers_end` keeps the descriptor open for the whole borrow
        let still_open = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned();
        assert!(
            still_open.is_ok(),
            "caller's tun fd was closed: {:?}",
            still_open
        );
    }

    #[test]
    fn test_get_memory_usage_tracks_allocations() {
        // We are tracing all allocations in module, not only "our" in the test
        // so in the test we use a big block and check the change only roughly:
        // if it is going into expected direction (up or down)
        const BLOCK: usize = 256 * 1024 * 1024;
        const MIN_CHANGE: u64 = (BLOCK / 2) as u64;

        let before = get_memory_usage();
        let block: Vec<u8> = std::hint::black_box(Vec::with_capacity(BLOCK));
        let allocated = get_memory_usage();
        drop(block);
        let freed = get_memory_usage();

        assert!(
            allocated >= before + MIN_CHANGE,
            "memory usage should grow after allocation: before {}, after {}",
            before,
            allocated
        );
        assert!(
            freed + MIN_CHANGE <= allocated,
            "memory usage should drop after free: allocated {}, freed {}",
            allocated,
            freed
        );
    }
}
