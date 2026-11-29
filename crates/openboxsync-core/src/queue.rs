use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

pub const DEFAULT_FAST_LANE_WORKERS: usize = 4;
pub const DEFAULT_HEAVY_LANE_WORKERS: usize = 2;
pub const DEFAULT_HEAVY_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferLane {
    Fast,
    Heavy,
}

#[derive(Debug, Clone)]
pub struct QueueConfig {
    pub fast_lane_workers: usize,
    pub heavy_lane_workers: usize,
    pub heavy_threshold_bytes: u64,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            fast_lane_workers: DEFAULT_FAST_LANE_WORKERS,
            heavy_lane_workers: DEFAULT_HEAVY_LANE_WORKERS,
            heavy_threshold_bytes: DEFAULT_HEAVY_THRESHOLD_BYTES,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueMetricsSnapshot {
    pub fast_in_flight: usize,
    pub heavy_in_flight: usize,
    pub fast_completed: usize,
    pub heavy_completed: usize,
    pub fast_failed: usize,
    pub heavy_failed: usize,
    pub paused: bool,
}

/// Two-lane priority executor isolating `< 20 MB` fast tasks from `>= 20 MB` heavy transfers
/// so multi-gigabyte uploads/downloads never starve small file edits or metadata updates.
#[derive(Clone)]
pub struct TwoLaneExecutor {
    config: QueueConfig,
    fast_sem: Arc<Semaphore>,
    heavy_sem: Arc<Semaphore>,
    paused: Arc<AtomicBool>,
    resume_notify: Arc<Notify>,
    fast_in_flight: Arc<AtomicUsize>,
    heavy_in_flight: Arc<AtomicUsize>,
    fast_completed: Arc<AtomicUsize>,
    heavy_completed: Arc<AtomicUsize>,
    fast_failed: Arc<AtomicUsize>,
    heavy_failed: Arc<AtomicUsize>,
}

impl TwoLaneExecutor {
    pub fn new(config: QueueConfig) -> Self {
        Self {
            fast_sem: Arc::new(Semaphore::new(config.fast_lane_workers.max(1))),
            heavy_sem: Arc::new(Semaphore::new(config.heavy_lane_workers.max(1))),
            config,
            paused: Arc::new(AtomicBool::new(false)),
            resume_notify: Arc::new(Notify::new()),
            fast_in_flight: Arc::new(AtomicUsize::new(0)),
            heavy_in_flight: Arc::new(AtomicUsize::new(0)),
            fast_completed: Arc::new(AtomicUsize::new(0)),
            heavy_completed: Arc::new(AtomicUsize::new(0)),
            fast_failed: Arc::new(AtomicUsize::new(0)),
            heavy_failed: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn config(&self) -> &QueueConfig {
        &self.config
    }

    pub fn lane_for_size(&self, size_bytes: u64) -> TransferLane {
        if size_bytes >= self.config.heavy_threshold_bytes {
            TransferLane::Heavy
        } else {
            TransferLane::Fast
        }
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
        self.resume_notify.notify_waiters();
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub async fn wait_if_paused(&self) {
        loop {
            let notified = self.resume_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.paused.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }

    pub fn metrics(&self) -> QueueMetricsSnapshot {
        QueueMetricsSnapshot {
            fast_in_flight: self.fast_in_flight.load(Ordering::SeqCst),
            heavy_in_flight: self.heavy_in_flight.load(Ordering::SeqCst),
            fast_completed: self.fast_completed.load(Ordering::SeqCst),
            heavy_completed: self.heavy_completed.load(Ordering::SeqCst),
            fast_failed: self.fast_failed.load(Ordering::SeqCst),
            heavy_failed: self.heavy_failed.load(Ordering::SeqCst),
            paused: self.is_paused(),
        }
    }

    pub async fn run_in_lane<F, T, E>(&self, lane: TransferLane, fut: F) -> Result<T, E>
    where
        F: Future<Output = Result<T, E>>,
    {
        self.wait_if_paused().await;

        let sem = match lane {
            TransferLane::Fast => &self.fast_sem,
            TransferLane::Heavy => &self.heavy_sem,
        };
        let _permit = sem.acquire().await.expect("lane semaphore never closes");

        let in_flight = match lane {
            TransferLane::Fast => &self.fast_in_flight,
            TransferLane::Heavy => &self.heavy_in_flight,
        };
        in_flight.fetch_add(1, Ordering::SeqCst);
        let _in_flight_guard = InFlightGuard(in_flight);
        let result = fut.await;
        drop(_in_flight_guard);

        match (&result, lane) {
            (Ok(_), TransferLane::Fast) => {
                self.fast_completed.fetch_add(1, Ordering::SeqCst);
            }
            (Ok(_), TransferLane::Heavy) => {
                self.heavy_completed.fetch_add(1, Ordering::SeqCst);
            }
            (Err(_), TransferLane::Fast) => {
                self.fast_failed.fetch_add(1, Ordering::SeqCst);
            }
            (Err(_), TransferLane::Heavy) => {
                self.heavy_failed.fetch_add(1, Ordering::SeqCst);
            }
        }
        result
    }

    /// Runs a heterogeneous batch of `(TransferLane, Future)` tasks across both lanes concurrently,
    /// returning results in their original input order.
    pub async fn execute_all<I, F, T, E>(&self, tasks: I) -> Vec<Result<T, E>>
    where
        I: IntoIterator<Item = (TransferLane, F)>,
        F: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
    {
        let mut set = JoinSet::new();
        let mut count = 0usize;

        for (idx, (lane, fut)) in tasks.into_iter().enumerate() {
            count += 1;
            let exec = self.clone();
            set.spawn(async move {
                let res = exec.run_in_lane(lane, fut).await;
                (idx, res)
            });
        }

        let mut ordered: Vec<Option<Result<T, E>>> = (0..count).map(|_| None).collect();
        while let Some(joined) = set.join_next().await {
            if let Ok((idx, res)) = joined {
                ordered[idx] = Some(res);
            }
        }

        ordered
            .into_iter()
            .map(|item| item.expect("all lane tasks completed"))
            .collect()
    }
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn test_fast_lane_not_blocked_when_heavy_lane_saturated() {
        let exec = TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 4,
            heavy_lane_workers: 1,
            heavy_threshold_bytes: 20 * 1024 * 1024,
        });

        let start = Instant::now();
        let (heavy_tx, heavy_rx) = tokio::sync::oneshot::channel::<()>();
        let exec_heavy = exec.clone();
        let heavy_handle = tokio::spawn(async move {
            exec_heavy
                .run_in_lane(TransferLane::Heavy, async move {
                    let _ = heavy_rx.await;
                    Ok::<_, ()>("heavy-done")
                })
                .await
        });

        // Wait briefly until heavy task holds the sole heavy-lane slot.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(exec.metrics().heavy_in_flight, 1);

        // Fast-lane tasks must finish immediately while heavy lane is blocked.
        let fast_res = exec
            .execute_all((0..4).map(|i| {
                (TransferLane::Fast, async move {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Ok::<_, ()>(i)
                })
            }))
            .await;

        assert!(start.elapsed() < Duration::from_millis(200));
        assert_eq!(
            fast_res.into_iter().map(Result::unwrap).collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );

        let _ = heavy_tx.send(());
        assert_eq!(heavy_handle.await.unwrap(), Ok("heavy-done"));
        let metrics = exec.metrics();
        assert_eq!(metrics.fast_completed, 4);
        assert_eq!(metrics.heavy_completed, 1);
    }

    #[tokio::test]
    async fn test_pause_resume_race_lane_routing_and_error_metrics() {
        let exec = TwoLaneExecutor::new(QueueConfig::default());
        assert_eq!(exec.lane_for_size(0), TransferLane::Fast);
        assert_eq!(
            exec.lane_for_size(DEFAULT_HEAVY_THRESHOLD_BYTES - 1),
            TransferLane::Fast
        );
        assert_eq!(
            exec.lane_for_size(DEFAULT_HEAVY_THRESHOLD_BYTES),
            TransferLane::Heavy
        );

        exec.pause();
        assert!(exec.is_paused());
        assert!(exec.metrics().paused);

        let exec_wait = exec.clone();
        let waiter = tokio::spawn(async move {
            exec_wait
                .run_in_lane(TransferLane::Fast, async { Err::<(), &str>("boom") })
                .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !waiter.is_finished(),
            "paused executor must block new tasks"
        );

        exec.resume();
        let res = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("waiter should wake immediately on resume")
            .unwrap();
        assert_eq!(res, Err("boom"));

        let heavy_err = exec
            .run_in_lane(TransferLane::Heavy, async { Err::<(), &str>("heavy-boom") })
            .await;
        assert_eq!(heavy_err, Err("heavy-boom"));
        let metrics = exec.metrics();
        assert_eq!(metrics.fast_failed, 1);
        assert_eq!(metrics.heavy_failed, 1);
        assert_eq!(metrics.fast_in_flight, 0);
        assert_eq!(metrics.heavy_in_flight, 0);

        // Concurrent pause/resume wakeup stress: no missed notifications
        for _ in 0..25 {
            exec.pause();
            let e1 = exec.clone();
            let e2 = exec.clone();
            let h = tokio::spawn(async move {
                e1.wait_if_paused().await;
            });
            tokio::task::yield_now().await;
            e2.resume();
            tokio::time::timeout(Duration::from_secs(1), h)
                .await
                .expect("wait_if_paused must never miss resume notification")
                .unwrap();
        }
    }
}
