use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::task::JoinHandle;

use telio_model::features::FeaturePostQuantumVPN;
use telio_task::io::chan;
use telio_utils::{telio_log_debug, telio_log_warn, SuspendAwareTicker};

use crate::proto;

const JITTER_RANGE: tokio::time::Duration = tokio::time::Duration::from_secs(1);

pub struct ConnKeyRotation {
    task: JoinHandle<()>,
}

impl ConnKeyRotation {
    #[allow(clippy::too_many_arguments)]
    pub fn run(
        chan: chan::Tx<super::Event>,
        socket_pool: Arc<telio_sockets::SocketPool>,
        addr: SocketAddr,
        wg_secret: telio_crypto::SecretKey,
        peer: telio_crypto::PublicKey,
        features: &FeaturePostQuantumVPN,
        pq_upgrader_ip: Option<Ipv4Addr>,
        rekey_event: Arc<tokio::sync::Notify>,
    ) -> Self {
        telio_log_debug!("Starting PQ task");

        let rekey_attached_to_wg_handshake = features.rekey_attached_to_wg_handshake;
        let rekey_interval = Duration::from_secs(features.rekey_interval_s.into());
        let request_retry = Duration::from_secs(features.handshake_retry_interval_s as _);
        let pq_version = features.version;

        let task = async move {
            let pq_upgrader_ip = pq_upgrader_ip.unwrap_or(crate::PQ_UPGRADER_IPV4);
            let mut retry_interval = telio_utils::interval(request_retry);

            let proto::KeySet {
                mut wg_keys,
                pq_secret,
            } = loop {
                retry_interval.tick().await;

                // Dylint is unhappy about the `fetch_keys` future size
                // and asks for using `Box::pin` to move it on the heap
                let fetch_keys = Box::pin(super::proto::fetch_keys(
                    &socket_pool,
                    addr,
                    &wg_secret,
                    &peer,
                    pq_version,
                    pq_upgrader_ip,
                ));

                match tokio::time::timeout(request_retry, fetch_keys).await {
                    Ok(Ok(keys)) => {
                        telio_log_debug!("PQ keys fetched");
                        break keys;
                    }
                    Ok(Err(err)) => telio_log_warn!("Failed to fetch PQ keys: {err}"),
                    Err(_timeout) => telio_log_warn!(
                        "Failed to fetch PQ keys: TIMEOUT({}s)",
                        request_retry.as_secs()
                    ),
                }
            };

            // The channel is allways open during the library operation.
            // It can only be closed on library shutdown, in that case we
            // may not care since the task itself will be killed soon
            #[allow(mpsc_blocking_send)]
            let _ = chan
                .send(super::Event::KeyFetch(addr, wg_keys.clone()))
                .await;

            telio_log_debug!("Rekey interval: {}s", rekey_interval.as_secs());
            let mut ticker = SuspendAwareTicker::new_after_with_jitter(
                rekey_interval,
                rekey_interval,
                JITTER_RANGE,
            );
            // After a failed rekey, retries are triggered by `ticker` in both modes
            let mut retrying = false;

            loop {
                if rekey_attached_to_wg_handshake && !retrying {
                    rekey_event.notified().await;
                } else {
                    // The ticker may overshoot after suspension, so the rekey
                    // may also be requested by the entity when it is overdue
                    tokio::select! {
                        _ = ticker.tick() => {}
                        _ = rekey_event.notified() => {}
                    }
                }

                // Dylint is unhappy about the `rekey` future size
                // and asks for using `Box::pin` to move it on the heap
                let rekey = if pq_version == 2 {
                    Box::pin(super::proto::rekey(
                        &socket_pool,
                        &pq_secret,
                        pq_version,
                        Some(super::proto::RekeyV2Auth {
                            pre_shared_key: wg_keys.pq_shared.clone(),
                            wg_client_public: wg_keys.wg_secret.public(),
                            wg_server_public: peer,
                        }),
                        pq_upgrader_ip,
                    ))
                } else {
                    Box::pin(super::proto::rekey(
                        &socket_pool,
                        &pq_secret,
                        pq_version,
                        None,
                        pq_upgrader_ip,
                    ))
                };

                match tokio::time::timeout(request_retry, rekey).await {
                    Ok(Ok(key)) => {
                        telio_log_debug!("Successful PQ REKEY");
                        retrying = false;
                        // Rekey might have been requested by the entity, while the ticker deadline
                        // is near or already passed (e.g. after suspension). Start the interval
                        // anew, so the ticker does not trigger a redundant rekey right away.
                        ticker.reset_after(rekey_interval);
                        // Drop the rekey request, which might have been made while this
                        // rekey was in progress, so it does not trigger a redundant rekey
                        drain_notification(&rekey_event);
                        wg_keys.pq_shared = key.clone();

                        // The channel is allways open during the library operation.
                        // It can only be closed on library shutdown, in that case we
                        // may not care since the task itself will be killed soon
                        #[allow(mpsc_blocking_send)]
                        let _ = chan.send(super::Event::Rekey(wg_keys.clone())).await;
                    }
                    Ok(Err(err)) => {
                        telio_log_warn!("Failed to perform PQ rekey: {err}");
                        ticker.reset_after(request_retry);
                        retrying = true;
                    }
                    Err(_timeout) => {
                        telio_log_warn!(
                            "Failed to perform PQ rekey: TIMEOUT({}s)",
                            request_retry.as_secs()
                        );
                        ticker.reset_after(tokio::time::Duration::ZERO);
                        retrying = true;
                    }
                }
            }
        };

        let task = tokio::spawn(task);

        Self { task }
    }
}

#[cfg(test)]
impl ConnKeyRotation {
    /// Key rotation task guard, which does nothing
    pub fn noop() -> Self {
        Self {
            task: tokio::spawn(async {}),
        }
    }
}

/// Consumes a stored `notify_one` permit, if any, without waiting
fn drain_notification(notify: &tokio::sync::Notify) {
    // The first `enable` consumes a permit stored by an earlier `notify_one`.
    // The `Notified` is dropped at the end of the statement, and if it got
    // notified in the meantime, the notification is passed on, not lost.
    let _ = std::pin::pin!(notify.notified()).enable();
}

impl Drop for ConnKeyRotation {
    fn drop(&mut self) {
        self.task.abort();
        telio_log_debug!("PQ rekey task aborted");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn drain_notification_consumes_stored_permit() {
        let notify = tokio::sync::Notify::new();
        notify.notify_one();

        drain_notification(&notify);

        let notified = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        assert!(notified.is_err());
    }

    #[test]
    fn drain_notification_keeps_later_notification() {
        let notify = tokio::sync::Notify::new();

        // Nothing to drain
        drain_notification(&notify);

        // A notification made after draining is still received
        notify.notify_one();
        assert!(std::pin::pin!(notify.notified()).enable());
    }
}
