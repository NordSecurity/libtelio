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

        let mut rekey_interval = features.rekey_interval_s;
        if rekey_interval == 0 {
            rekey_interval = 1;
        }
        let rekey_interval = Duration::from_secs(rekey_interval as _);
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
            let mut ticker = SuspendAwareTicker::new_after(rekey_interval, rekey_interval);

            loop {
                // The ticker may overshoot after suspension, so the rekey
                // may also be requested by the entity when it is overdue
                tokio::select! {
                    _ = ticker.tick() => {}
                    _ = rekey_event.notified() => {}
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
                        // Rekey might have been requested by the entity, while the ticker deadline
                        // is near or already passed (e.g. after suspension). Start the interval
                        // anew, so the ticker does not trigger a redundant rekey right away.
                        ticker.reset_after(rekey_interval);
                        // Drop the rekey request, which might have been made while this
                        // rekey was in progress, so it does not trigger a redundant rekey
                        drain_notification(&rekey_event).await;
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
                    }
                    Err(_timeout) => {
                        telio_log_warn!(
                            "Failed to perform PQ rekey: TIMEOUT({}s)",
                            request_retry.as_secs()
                        );
                        ticker.reset_immediately();
                    }
                }
            }
        };

        let task = tokio::spawn(task);

        Self { task }
    }
}

/// Consumes a stored `notify_one` permit, if any, without waiting
async fn drain_notification(notify: &tokio::sync::Notify) {
    tokio::select! {
        biased;
        _ = notify.notified() => {}
        _ = std::future::ready(()) => {}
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

        drain_notification(&notify).await;

        let notified = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        assert!(notified.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn drain_notification_does_not_wait_without_permit() {
        let notify = tokio::sync::Notify::new();

        let drained =
            tokio::time::timeout(Duration::from_secs(5), drain_notification(&notify)).await;
        assert!(drained.is_ok());
    }
}
