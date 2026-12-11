use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;
use tokio::task::JoinHandle;

use telio_model::features::FeaturePostQuantumVPN;
use telio_task::io::chan;
use telio_utils::{telio_log_debug, telio_log_warn};

// This constant is based on section 6.1 of the wireguard whitepaper
// It is the amount of time that has to happen since the last handshake before a connection is abandoned
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);

// SystemTime is not monotonic; ignore small backward jumps (value chosen arbitrarily,
// inherited from the original `maybe_restart` logic)
const CLOCK_BACKWARDS_TOLERANCE: Duration = Duration::from_secs(5);

struct Peer {
    pubkey: telio_crypto::PublicKey,
    wg_secret: telio_crypto::SecretKey,
    addr: SocketAddr,
    /// Override for the default PQ upgrader IP.
    pq_upgrader_ip: Option<Ipv4Addr>,
    /// This is a key rotation task guard, its `Drop` implementation aborts the task
    _rotation_task: super::conn::ConnKeyRotation,
    keys: Option<super::Keys>,
    last_key_fetch_ts: Option<SystemTime>,
    /// First WireGuard handshake completed after `last_key_fetch_ts`.
    /// Tracked only with `rekey_attached_to_wg_handshake`.
    first_wg_handshake_ts: Option<SystemTime>,
    /// Rekey was already requested since the last key exchange.
    /// Used only with `rekey_attached_to_wg_handshake`.
    rekey_requested: bool,
    /// Wakes the key rotation task to perform a rekey, with `rekey_attached_to_wg_handshake`.
    /// It is per peer, so a stored permit never leaks into the task of a restarted peer.
    rekey_notify: Arc<tokio::sync::Notify>,
}

impl Peer {
    fn on_key_exchange(&mut self) {
        self.last_key_fetch_ts = Some(SystemTime::now());
        self.first_wg_handshake_ts = None;
        self.rekey_requested = false;
    }

    /// Requests a PQ rekey once the session keyed with the current PSK is older than `threshold`.
    ///
    /// The session age is measured with wall clock from the first WireGuard handshake after the
    /// last key exchange, so time spent in suspension is counted. Thus the rekey is not missed
    /// even if WireGuard performs a new handshake right after wake up, before the handshake age
    /// beyond `threshold` could have been observed.
    fn maybe_request_rekey(&mut self, threshold: Duration) {
        if is_rekey_due(self.first_wg_handshake_ts, SystemTime::now(), threshold) {
            self.request_rekey(threshold);
        }
    }

    /// Requests a PQ rekey, if the regular one is overdue.
    ///
    /// Rekeys in the key rotation task are spaced out with approximated suspend-aware sleep,
    /// which may overshoot the deadline by up to its check period after the device wakes up
    /// from suspension. This is a safety net, so the rekey is still attempted before
    /// the session is considered dead and the whole PQ session gets restarted.
    /// The rekey is considered overdue, when not done within the retry interval
    /// after the regular rekey interval.
    ///
    /// Only used when rekeys are spaced out by the rekey interval. With
    /// `rekey_attached_to_wg_handshake` they are triggered by WireGuard polling in `filter`,
    /// which is not affected by the approximated sleep. Moreover, with kernel WireGuard there
    /// may be no WireGuard handshake after the key exchange for a while, so in that mode the
    /// session must not be measured from the key exchange itself.
    fn maybe_request_overdue_rekey(&mut self, features: &FeaturePostQuantumVPN) {
        if features.rekey_attached_to_wg_handshake || self.keys.is_none() {
            return;
        }
        let overdue_after = Duration::from_secs(features.rekey_interval_s.into())
            + Duration::from_secs(features.handshake_retry_interval_s.into());
        if is_rekey_due(self.last_key_fetch_ts, SystemTime::now(), overdue_after) {
            self.request_rekey(overdue_after);
        }
    }

    fn request_rekey(&mut self, session_age: Duration) {
        if self.rekey_requested {
            return;
        }
        telio_log_debug!(
            "PQ session is older than {}s, requesting rekey",
            session_age.as_secs()
        );
        self.rekey_requested = true;
        // Stores a permit if the key rotation task is not waiting for it at the moment
        self.rekey_notify.notify_one();
    }

    fn on_wg_handshake_age(&mut self, age: Duration) {
        if self.first_wg_handshake_ts.is_some() {
            return;
        }
        let (Some(key_exchange), Some(handshake)) =
            (self.last_key_fetch_ts, SystemTime::now().checked_sub(age))
        else {
            return;
        };
        if handshake >= key_exchange {
            self.first_wg_handshake_ts = Some(handshake);
        }
    }

    /// Start of the session that must get a PQ rekey within `REJECT_AFTER_TIME`.
    ///
    /// With kernel WireGuard a PSK change does not force a handshake, so the session
    /// keyed with the last fetched PSK starts only at the next WireGuard handshake.
    fn session_start_ts(&self) -> Option<SystemTime> {
        self.first_wg_handshake_ts.or(self.last_key_fetch_ts)
    }
}

pub struct Entity {
    features: FeaturePostQuantumVPN,
    sockets: Arc<telio_sockets::SocketPool>,
    chan: chan::Tx<super::Event>,
    peer: Arc<Mutex<Option<Peer>>>,
    /// Starts PQ rekeys after WireGuard handshakes, with `rekey_attached_to_wg_handshake`
    rekey_trigger_task: Option<JoinHandle<()>>,
}

impl Drop for Entity {
    fn drop(&mut self) {
        if let Some(task) = &self.rekey_trigger_task {
            task.abort();
        }
    }
}

impl crate::PostQuantum for Entity {
    fn keys(&self) -> Option<crate::Keys> {
        self.peer.lock().as_ref().and_then(|p| p.keys.clone())
    }

    fn is_rotating_keys(&self) -> bool {
        self.peer.lock().is_some()
    }
}

/// Checks whether the PQ session started at `session_start` needs a rekey at `now`
fn is_rekey_due(session_start: Option<SystemTime>, now: SystemTime, threshold: Duration) -> bool {
    session_start.is_some_and(|ts| match now.duration_since(ts) {
        Ok(elapsed) => elapsed > threshold,
        // Same as in `maybe_restart`: rekey if the clock went back noticeably
        Err(err) => err.duration() > CLOCK_BACKWARDS_TOLERANCE,
    })
}

// Evaluated on WireGuard handshake ages updates only. This relies on WireGuard polling publishing
// changed age at least once per polling period, while the session with the PQ peer exists.
// If there is no session, rekey would not help anyway and `maybe_restart` takes care of it.
async fn filter(
    pq_peer: Arc<Mutex<Option<Peer>>>,
    mut last_handshake_ages: tokio::sync::watch::Receiver<
        HashMap<telio_model::PublicKey, Option<Duration>>,
    >,
    threshold: Duration,
) {
    loop {
        if last_handshake_ages.changed().await.is_err() {
            telio_log_debug!("WireGuard handshake times channel closed, stopping PQ rekey trigger");
            break;
        }
        let ages: HashMap<_, _> = last_handshake_ages.borrow().clone();

        let mut pq_peer = pq_peer.lock();
        let Some(peer) = pq_peer.as_mut() else {
            continue;
        };

        if let Some(Some(age)) = ages.get(&peer.pubkey) {
            peer.on_wg_handshake_age(*age);
        }
        peer.maybe_request_rekey(threshold);
    }
}

impl Entity {
    pub fn new(
        mut features: FeaturePostQuantumVPN,
        sockets: Arc<telio_sockets::SocketPool>,
        chan: chan::Tx<super::Event>,
        last_handshake_ages: tokio::sync::watch::Receiver<
            HashMap<telio_model::PublicKey, Option<Duration>>,
        >,
    ) -> Self {
        let peer = Arc::new(Mutex::new(None));
        if features.rekey_interval_s == 0 {
            telio_log_warn!("rekey_interval_s is 0, bumping to 1");
            features.rekey_interval_s = 1;
        }
        let rekey_trigger_task = features.rekey_attached_to_wg_handshake.then(|| {
            tokio::spawn(filter(
                peer.clone(),
                last_handshake_ages,
                Duration::from_secs(features.rekey_interval_s.into()),
            ))
        });
        Self {
            features,
            sockets,
            chan,
            peer,
            rekey_trigger_task,
        }
    }

    pub fn on_event(&self, event: super::Event) {
        if let Some(peer) = self.peer.lock().as_mut() {
            match event {
                super::Event::KeyFetch(addr, keys) => {
                    if peer.addr == addr {
                        peer.keys = Some(keys);
                        peer.on_key_exchange();
                    }
                }
                super::Event::Rekey(super::Keys {
                    wg_secret,
                    pq_shared,
                }) => {
                    if let Some(keys) = &mut peer.keys {
                        // Check if we are still talking to the same exit node
                        if keys.wg_secret == wg_secret {
                            // and only then update the preshared key,
                            // otherwise we're connecting to different node already
                            keys.pq_shared = pq_shared;
                            // Keys are also fetched during rekey
                            peer.on_key_exchange();
                        } else {
                            telio_log_debug!(
                                "PQ secret key does not match, ignoring shared secret rotation"
                            );
                        }
                    }
                }
                _ => (),
            }
        }
    }

    pub fn peer_pubkey(&self) -> Option<telio_crypto::PublicKey> {
        self.peer.lock().as_ref().map(|p| p.pubkey)
    }

    // There is some temporary event filtering around disconnected events for postquantum
    // That filtering depends heavily on the peer being removed before emitting Disconnected
    // here
    pub async fn stop(&self) {
        let peer = self.peer.lock().take();
        if let Some(peer) = peer {
            #[allow(mpsc_blocking_send)]
            let _ = self
                .chan
                .send(super::Event::Disconnected(peer.pubkey))
                .await;
        }
    }

    pub async fn start(
        &self,
        addr: SocketAddr,
        wg_secret: telio_crypto::SecretKey,
        peer: telio_crypto::PublicKey,
        pq_upgrader_ip: Option<Ipv4Addr>,
    ) {
        self.stop().await;
        self.start_impl(addr, wg_secret, peer, pq_upgrader_ip).await;
    }

    /// Restart the key-rotation task without clearing the existing keys.
    ///
    /// This is the preferred action on a network change.
    /// The old `ConnKeyRotation` task is dropped and a new one is started immediately
    /// so it can open a fresh socket on the current network interface.  The existing
    /// `keys` and `last_key_fetch_ts` are preserved, so WireGuard continues to use the
    /// current preshared key while the new task performs its first rekey - avoiding a
    /// visible VPN disconnection.
    ///
    /// Does nothing if no PQ peer is currently active
    pub fn restart_rotation(&self) {
        let mut peer = self.peer.lock();
        if let Some(p) = peer.as_mut() {
            telio_log_debug!("Restarting PQ rotation task after network change");
            p._rotation_task = super::conn::ConnKeyRotation::run(
                self.chan.clone(),
                self.sockets.clone(),
                p.addr,
                p.wg_secret.clone(),
                p.pubkey,
                &self.features,
                p.pq_upgrader_ip,
                p.rekey_notify.clone(),
            );
        }
    }

    // Postquantum has a quirk that can cause VPN connections to fail due to the client having a preshared key when the server doesn't.
    // This can happen if there was a handshake established with a preshared key, then the connection is broken for more than 180s
    // (the time after which wireguard will abandon an inactive connection), and then the client tries to do a new handshake with the same
    // preshared key as before. Since the server abandoned the connection, it no longer knows about that preshared key and will therefore
    // ignore the handshake, preventing a connection from being made.
    //
    // To solve this we can restart the postquantum entity if the time since the last handshake exceeds 180s, which is what this function does.
    // The postquantum peer stores a timestamp of the last handshake, which is used in this function to check whether we should restart.
    // We store the timestamp of the last handshake as a SystemTime instead of an Instant because Instant does not guarantee
    // whether time spent while the system is asleep is counted or not.
    // Since we use SystemTime, it is possible that changes to the system clock by the user may affect our measurements.
    // Because of this, we must also restart when ts.elapsed() returns an error, which happens when the elapsed() call
    // would return a negative value. The error returned contains the absolute value of the time difference.
    // We ignore values smaller than 5 seconds (chosen arbitrarily) because SystemTime does not guarantee monotonicity,
    // so it is possible that ts.elapsed() returns a small negative value when called shortly after ts was saved.
    // With `rekey_attached_to_wg_handshake` the timeout runs from the first WireGuard handshake after the last
    // key exchange (RFC LLT-0120 session termination), see `Peer::session_start_ts`.
    //
    // Before the session is considered dead, an overdue rekey is requested here as well,
    // see `Peer::maybe_request_overdue_rekey`.
    pub async fn maybe_restart(&self) {
        let peer = {
            let mut peer = self.peer.lock();
            let should_restart = is_rekey_due(
                peer.as_ref().and_then(Peer::session_start_ts),
                SystemTime::now(),
                REJECT_AFTER_TIME,
            );

            if should_restart {
                peer.take()
            } else {
                if let Some(peer) = peer.as_mut() {
                    peer.maybe_request_overdue_rekey(&self.features);
                }
                None
            }
        };
        if let Some(peer) = peer {
            telio_log_debug!("Restarting postquantum entity");
            self.start_impl(peer.addr, peer.wg_secret, peer.pubkey, peer.pq_upgrader_ip)
                .await;
        }
    }

    async fn start_impl(
        &self,
        addr: SocketAddr,
        wg_secret: telio_crypto::SecretKey,
        peer: telio_crypto::PublicKey,
        pq_upgrader_ip: Option<Ipv4Addr>,
    ) {
        let rekey_notify = Arc::new(tokio::sync::Notify::new());
        *self.peer.lock() = Some(Peer {
            pubkey: peer,
            wg_secret: wg_secret.clone(),
            addr,
            pq_upgrader_ip,
            _rotation_task: super::conn::ConnKeyRotation::run(
                self.chan.clone(),
                self.sockets.clone(),
                addr,
                wg_secret,
                peer,
                &self.features,
                pq_upgrader_ip,
                rekey_notify.clone(),
            ),
            keys: None,
            last_key_fetch_ts: None,
            first_wg_handshake_ts: None,
            rekey_requested: false,
            rekey_notify,
        });

        #[allow(mpsc_blocking_send)]
        let _ = self.chan.send(super::Event::Connecting(peer)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::watch;

    const THRESHOLD: Duration = Duration::from_secs(90);
    const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);

    fn ago(secs: u64) -> SystemTime {
        SystemTime::now() - Duration::from_secs(secs)
    }

    fn peer(pubkey: telio_crypto::PublicKey, first_wg_handshake_ts: Option<SystemTime>) -> Peer {
        Peer {
            pubkey,
            wg_secret: telio_crypto::SecretKey::gen(),
            addr: (Ipv4Addr::LOCALHOST, 0).into(),
            pq_upgrader_ip: None,
            _rotation_task: super::super::conn::ConnKeyRotation::noop(),
            keys: None,
            last_key_fetch_ts: Some(ago(300)),
            first_wg_handshake_ts,
            rekey_requested: false,
            rekey_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    type Ages = HashMap<telio_model::PublicKey, Option<Duration>>;

    fn start_filter(
        peer: Peer,
    ) -> (
        watch::Sender<Ages>,
        Arc<tokio::sync::Notify>,
        JoinHandle<()>,
    ) {
        let notify = peer.rekey_notify.clone();
        let pq_peer = Arc::new(Mutex::new(Some(peer)));
        let (tx, rx) = watch::channel(Ages::default());
        let task = tokio::spawn(filter(pq_peer, rx, THRESHOLD));
        (tx, notify, task)
    }

    async fn is_notified(notify: &tokio::sync::Notify) -> bool {
        tokio::time::timeout(NOTIFY_TIMEOUT, notify.notified())
            .await
            .is_ok()
    }

    #[test]
    fn is_rekey_due_counts_from_session_start() {
        let now = SystemTime::now();
        assert!(!is_rekey_due(None, now, THRESHOLD));
        assert!(!is_rekey_due(
            Some(now - Duration::from_secs(60)),
            now,
            THRESHOLD
        ));
        assert!(is_rekey_due(
            Some(now - Duration::from_secs(150)),
            now,
            THRESHOLD
        ));
        // Clock went back
        assert!(!is_rekey_due(
            Some(now + Duration::from_secs(1)),
            now,
            THRESHOLD
        ));
        assert!(is_rekey_due(
            Some(now + Duration::from_secs(10)),
            now,
            THRESHOLD
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn rekey_requested_when_handshake_after_suspend_hides_crossing() {
        let pubkey = telio_crypto::SecretKey::gen().public();
        // WireGuard handshake happened 150s ago, but the device was suspended at age 60s
        let (tx, notify, _task) = start_filter(peer(pubkey, Some(ago(150))));

        // On wake up WireGuard session is already dropped, and a fresh handshake is done
        // before the handshake age beyond the threshold could have been observed
        tx.send_replace(Ages::from([(pubkey, None)]));
        tx.send_replace(Ages::from([(pubkey, Some(Duration::from_secs(1)))]));

        assert!(is_notified(&notify).await);
    }

    #[tokio::test(start_paused = true)]
    async fn rekey_not_requested_for_young_session() {
        let pubkey = telio_crypto::SecretKey::gen().public();
        let (tx, notify, _task) = start_filter(peer(pubkey, Some(ago(30))));

        tx.send_replace(Ages::from([(pubkey, Some(Duration::from_secs(30)))]));

        assert!(!is_notified(&notify).await);
    }

    #[tokio::test(start_paused = true)]
    async fn rekey_not_requested_before_first_handshake_after_key_exchange() {
        let pubkey = telio_crypto::SecretKey::gen().public();
        // Last WireGuard handshake happened before the last key exchange
        let (tx, notify, _task) = start_filter(peer(pubkey, None));

        tx.send_replace(Ages::from([(pubkey, Some(Duration::from_secs(400)))]));

        assert!(!is_notified(&notify).await);
    }

    #[tokio::test(start_paused = true)]
    async fn rekey_requested_once_per_key_exchange() {
        let pubkey = telio_crypto::SecretKey::gen().public();
        let (tx, notify, _task) = start_filter(peer(pubkey, Some(ago(100))));

        tx.send_replace(Ages::from([(pubkey, Some(Duration::from_secs(100)))]));
        // Nobody waits for the notification yet, the permit has to be stored
        tokio::task::yield_now().await;
        assert!(is_notified(&notify).await);

        tx.send_replace(Ages::from([(pubkey, Some(Duration::from_secs(101)))]));
        assert!(!is_notified(&notify).await);
    }

    /// Rekeys spaced out by the rekey interval, overdue after 98s
    fn interval_mode() -> FeaturePostQuantumVPN {
        FeaturePostQuantumVPN {
            rekey_interval_s: 90,
            handshake_retry_interval_s: 8,
            rekey_attached_to_wg_handshake: false,
            ..Default::default()
        }
    }

    fn peer_with_keys(last_key_fetch_ts: SystemTime) -> Peer {
        let wg_secret = telio_crypto::SecretKey::gen();
        Peer {
            keys: Some(crate::Keys {
                pq_shared: telio_crypto::PresharedKey::new([0u8; 32]),
                wg_secret: wg_secret.clone(),
            }),
            wg_secret,
            last_key_fetch_ts: Some(last_key_fetch_ts),
            ..peer(telio_crypto::SecretKey::gen().public(), None)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_rekey_requested_after_overslept_ticker() {
        // Key exchange 120s ago, device was suspended and rekey ticker did not fire yet
        let mut peer = peer_with_keys(ago(120));

        peer.maybe_request_overdue_rekey(&interval_mode());

        assert!(is_notified(&peer.rekey_notify).await);
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_rekey_not_requested_for_young_session() {
        let mut peer = peer_with_keys(ago(60));

        peer.maybe_request_overdue_rekey(&interval_mode());

        assert!(!is_notified(&peer.rekey_notify).await);
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_rekey_not_requested_without_keys() {
        // Initial key fetch is still in progress
        let mut peer = peer(telio_crypto::SecretKey::gen().public(), None);
        peer.last_key_fetch_ts = Some(ago(120));

        peer.maybe_request_overdue_rekey(&interval_mode());

        assert!(!is_notified(&peer.rekey_notify).await);
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_rekey_requested_once_per_key_exchange() {
        let mut peer = peer_with_keys(ago(120));

        peer.maybe_request_overdue_rekey(&interval_mode());
        peer.maybe_request_overdue_rekey(&interval_mode());
        assert!(is_notified(&peer.rekey_notify).await);
        assert!(!is_notified(&peer.rekey_notify).await);

        // After the rekey, the next overdue one can be requested again
        peer.on_key_exchange();
        peer.last_key_fetch_ts = Some(ago(120));
        peer.maybe_request_overdue_rekey(&interval_mode());
        assert!(is_notified(&peer.rekey_notify).await);
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_rekey_not_requested_with_rekey_attached_to_wg_handshake() {
        // Kernel WireGuard does not perform a handshake after the PSK change, so there is
        // no WireGuard handshake since the last key exchange 40s ago
        let mut peer = peer_with_keys(ago(40));
        let features = FeaturePostQuantumVPN {
            rekey_interval_s: 30,
            handshake_retry_interval_s: 2,
            rekey_attached_to_wg_handshake: true,
            ..Default::default()
        };

        peer.maybe_request_overdue_rekey(&features);
        assert!(!is_notified(&peer.rekey_notify).await);

        // The same session is overdue, when rekeys are spaced out by the rekey interval
        peer.maybe_request_overdue_rekey(&FeaturePostQuantumVPN {
            rekey_attached_to_wg_handshake: false,
            ..features
        });
        assert!(is_notified(&peer.rekey_notify).await);
    }
}
