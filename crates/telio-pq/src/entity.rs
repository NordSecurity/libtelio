use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;

use telio_model::features::FeaturePostQuantumVPN;
use telio_task::io::chan;
use telio_utils::telio_log_debug;

// This constant is based on section 6.1 of the wireguard whitepaper
// It is the amount of time that has to happen since the last handshake before a connection is abandoned
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);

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
    /// Rekey was already requested since the last key exchange
    rekey_requested: bool,
    /// Wakes the key rotation task to perform a rekey.
    /// It is per peer, so a stored permit never leaks into the task of a restarted peer.
    rekey_notify: Arc<tokio::sync::Notify>,
}

impl Peer {
    fn on_key_exchange(&mut self) {
        self.last_key_fetch_ts = Some(SystemTime::now());
        self.rekey_requested = false;
    }

    /// Requests a PQ rekey, if the regular one is overdue.
    ///
    /// Rekeys in the key rotation task are spaced out with approximated suspend-aware sleep,
    /// which may overshoot the deadline by up to its check period after the device wakes up
    /// from suspension. This is a safety net, so the rekey is still attempted before
    /// the session is considered dead and the whole PQ session gets restarted.
    fn maybe_request_overdue_rekey(&mut self, overdue_after: Duration) {
        if self.rekey_requested || self.keys.is_none() {
            return;
        }
        if rekey_due(self.last_key_fetch_ts, SystemTime::now(), overdue_after) {
            telio_log_debug!(
                "PQ rekey is overdue ({}s since last key exchange), requesting rekey",
                overdue_after.as_secs()
            );
            self.rekey_requested = true;
            // Stores a permit if the key rotation task is not waiting for it at the moment
            self.rekey_notify.notify_one();
        }
    }
}

/// Checks whether the PQ session started at `session_start` is older than `threshold` at `now`
fn rekey_due(session_start: Option<SystemTime>, now: SystemTime, threshold: Duration) -> bool {
    session_start.is_some_and(|ts| match now.duration_since(ts) {
        Ok(elapsed) => elapsed > threshold,
        // Treat noticeable clock going back the same way as session timeout, see `maybe_restart`
        Err(err) => err.duration() > Duration::from_secs(5),
    })
}

pub struct Entity {
    features: FeaturePostQuantumVPN,
    sockets: Arc<telio_sockets::SocketPool>,
    chan: chan::Tx<super::Event>,
    peer: Mutex<Option<Peer>>,
}

impl crate::PostQuantum for Entity {
    fn keys(&self) -> Option<crate::Keys> {
        self.peer.lock().as_ref().and_then(|p| p.keys.clone())
    }

    fn is_rotating_keys(&self) -> bool {
        self.peer.lock().is_some()
    }
}

impl Entity {
    pub fn new(
        features: FeaturePostQuantumVPN,
        sockets: Arc<telio_sockets::SocketPool>,
        chan: chan::Tx<super::Event>,
    ) -> Self {
        Self {
            features,
            sockets,
            chan,
            peer: Mutex::new(None),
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
    //
    // Before the session is considered dead, an overdue rekey is requested here as well, see
    // `Peer::maybe_request_overdue_rekey`. It is considered overdue, when not done within the retry
    // interval after the regular rekey interval.
    pub async fn maybe_restart(&self) {
        let rekey_overdue_after = Duration::from_secs(self.features.rekey_interval_s.max(1).into())
            + Duration::from_secs(self.features.handshake_retry_interval_s.into());

        let peer = {
            let mut peer = self.peer.lock();
            let should_restart = rekey_due(
                peer.as_ref().and_then(|peer| peer.last_key_fetch_ts),
                SystemTime::now(),
                REJECT_AFTER_TIME,
            );

            if should_restart {
                peer.take()
            } else {
                if let Some(peer) = peer.as_mut() {
                    peer.maybe_request_overdue_rekey(rekey_overdue_after);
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

    const OVERDUE_AFTER: Duration = Duration::from_secs(98);
    const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);

    fn ago(secs: u64) -> SystemTime {
        SystemTime::now() - Duration::from_secs(secs)
    }

    fn peer(last_key_fetch_ts: SystemTime, with_keys: bool) -> Peer {
        let wg_secret = telio_crypto::SecretKey::gen();
        Peer {
            pubkey: telio_crypto::SecretKey::gen().public(),
            wg_secret: wg_secret.clone(),
            addr: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
            pq_upgrader_ip: None,
            _rotation_task: super::super::conn::ConnKeyRotation::noop(),
            keys: with_keys.then(|| crate::Keys {
                pq_shared: telio_crypto::PresharedKey::new([0u8; 32]),
                wg_secret,
            }),
            last_key_fetch_ts: Some(last_key_fetch_ts),
            rekey_requested: false,
            rekey_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    async fn is_notified(notify: &tokio::sync::Notify) -> bool {
        tokio::time::timeout(NOTIFY_TIMEOUT, notify.notified())
            .await
            .is_ok()
    }

    #[test]
    fn rekey_due_counts_from_session_start() {
        let now = SystemTime::now();
        assert!(!rekey_due(None, now, OVERDUE_AFTER));
        assert!(!rekey_due(
            Some(now - Duration::from_secs(60)),
            now,
            OVERDUE_AFTER
        ));
        assert!(rekey_due(
            Some(now - Duration::from_secs(120)),
            now,
            OVERDUE_AFTER
        ));
        // Clock went back
        assert!(!rekey_due(
            Some(now + Duration::from_secs(1)),
            now,
            OVERDUE_AFTER
        ));
        assert!(rekey_due(
            Some(now + Duration::from_secs(10)),
            now,
            OVERDUE_AFTER
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_rekey_requested_after_overslept_ticker() {
        // Key exchange 120s ago, device was suspended and rekey ticker did not fire yet
        let mut peer = peer(ago(120), true);

        peer.maybe_request_overdue_rekey(OVERDUE_AFTER);

        assert!(is_notified(&peer.rekey_notify).await);
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_rekey_not_requested_for_young_session() {
        let mut peer = peer(ago(60), true);

        peer.maybe_request_overdue_rekey(OVERDUE_AFTER);

        assert!(!is_notified(&peer.rekey_notify).await);
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_rekey_not_requested_without_keys() {
        // Initial key fetch is still in progress
        let mut peer = peer(ago(120), false);

        peer.maybe_request_overdue_rekey(OVERDUE_AFTER);

        assert!(!is_notified(&peer.rekey_notify).await);
    }

    #[tokio::test(start_paused = true)]
    async fn overdue_rekey_requested_once_per_key_exchange() {
        let mut peer = peer(ago(120), true);

        peer.maybe_request_overdue_rekey(OVERDUE_AFTER);
        peer.maybe_request_overdue_rekey(OVERDUE_AFTER);
        assert!(is_notified(&peer.rekey_notify).await);
        assert!(!is_notified(&peer.rekey_notify).await);

        // After the rekey, the next overdue one can be requested again
        peer.on_key_exchange();
        peer.last_key_fetch_ts = Some(ago(120));
        peer.maybe_request_overdue_rekey(OVERDUE_AFTER);
        assert!(is_notified(&peer.rekey_notify).await);
    }
}
