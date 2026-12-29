use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

pub const DEFAULT_FAST_LANE_WORKERS: usize = 8;
pub const DEFAULT_HEAVY_LANE_WORKERS: usize = 4;
pub const DEFAULT_HEAVY_THRESHOLD_BYTES: u64 = 20 * 1024 * 1024;
/// Multi-gigabyte (`>= 1 GiB`) heavy transfers take 2 heavy-lane permits (at most 2 concurrent on
/// the default 4 heavy workers), and giant (`>= 4 GiB`) transfers take 3 permits (1 giant file at
/// a time on default 4 workers, leaving 1 permit free so a sub-1 GiB heavy file can overlap),
/// finishing each multi-GB file sooner instead of splitting bandwidth four ways.
pub const HEAVY_MULTI_GIB_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024;
pub const HEAVY_GIANT_FILE_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Thread-safe cooperative cancellation signal usable in both async (`tokio::select!`)
/// and synchronous `spawn_blocking` loops.
#[derive(Debug, Clone, Default)]
pub struct CancelSignal {
    inner: Arc<(AtomicBool, Notify)>,
}

impl CancelSignal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        if !self.inner.0.swap(true, Ordering::SeqCst) {
            self.inner.1.notify_waiters();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.0.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        let notified = self.inner.1.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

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

    /// Returns the number of heavy-lane permits a transfer of `size_bytes` should acquire,
    /// always clamped to `1..=heavy_lane_workers` so it can never deadlock even with 1 worker.
    pub fn heavy_permits_for_size(&self, size_bytes: u64) -> u32 {
        let max_permits = self.config.heavy_lane_workers.max(1) as u32;
        let desired = if size_bytes >= HEAVY_GIANT_FILE_THRESHOLD_BYTES {
            3
        } else if size_bytes >= HEAVY_MULTI_GIB_THRESHOLD_BYTES {
            2
        } else {
            1
        };
        desired.min(max_permits)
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
        let _ = self.wait_if_paused_cancellable(None).await;
    }

    /// Waits while the executor is paused, returning `false` immediately if `cancel` triggers.
    pub async fn wait_if_paused_cancellable(&self, cancel: Option<&CancelSignal>) -> bool {
        loop {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                return false;
            }
            let notified = self.resume_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.paused.load(Ordering::SeqCst) {
                return true;
            }
            if let Some(sig) = cancel {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => return false,
                    _ = notified => {}
                }
            } else {
                notified.await;
            }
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
        let sem = match lane {
            TransferLane::Fast => &self.fast_sem,
            TransferLane::Heavy => &self.heavy_sem,
        };
        let _permit = loop {
            self.wait_if_paused().await;
            let permit = sem.acquire().await.expect("lane semaphore never closes");
            if !self.is_paused() {
                break permit;
            }
            drop(permit);
        };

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

    /// Runs `fut` in `lane`, aborting wait-for-resume and lane-permit waits immediately if
    /// `cancel` triggers (returning `on_cancelled()` without deadlocking when paused).
    pub async fn run_in_lane_cancellable<F, T, E, C>(
        &self,
        lane: TransferLane,
        cancel: Option<&CancelSignal>,
        on_cancelled: C,
        fut: F,
    ) -> Result<T, E>
    where
        F: Future<Output = Result<T, E>>,
        C: FnOnce() -> E,
    {
        self.run_in_lane_weighted_cancellable(lane, 1, cancel, on_cancelled, fut)
            .await
    }

    /// Runs `fut` in `lane` while acquiring `permits` semaphore slots (clamped to `1..=lane_cap`),
    /// allowing multi-gigabyte heavy transfers to cap parallel giant-file contention cleanly.
    pub async fn run_in_lane_weighted_cancellable<F, T, E, C>(
        &self,
        lane: TransferLane,
        permits: u32,
        cancel: Option<&CancelSignal>,
        on_cancelled: C,
        fut: F,
    ) -> Result<T, E>
    where
        F: Future<Output = Result<T, E>>,
        C: FnOnce() -> E,
    {
        let (sem, lane_cap) = match lane {
            TransferLane::Fast => (&self.fast_sem, self.config.fast_lane_workers.max(1) as u32),
            TransferLane::Heavy => (
                &self.heavy_sem,
                self.config.heavy_lane_workers.max(1) as u32,
            ),
        };
        let eff_permits = permits.clamp(1, lane_cap);
        let _permit = loop {
            if !self.wait_if_paused_cancellable(cancel).await {
                return Err(on_cancelled());
            }
            let permit = if let Some(sig) = cancel {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => return Err(on_cancelled()),
                    p = sem.acquire_many(eff_permits) => p.expect("lane semaphore never closes"),
                }
            } else {
                sem.acquire_many(eff_permits)
                    .await
                    .expect("lane semaphore never closes")
            };
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                return Err(on_cancelled());
            }
            if !self.is_paused() {
                break permit;
            }
            drop(permit);
        };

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
    /// returning results in their original input order with bounded task-spawning memory.
    pub async fn execute_all<I, F, T, E>(&self, tasks: I) -> Vec<Result<T, E>>
    where
        I: IntoIterator<Item = (TransferLane, F)>,
        F: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
    {
        self.execute_all_with_cancel(tasks, None, || {
            panic!("internal error: cancel callback invoked without a cancel signal")
        })
        .await
    }

    /// Runs a heterogeneous batch of `(TransferLane, Future)` tasks across both lanes concurrently
    /// with cooperative cancellation across pause/semaphore waits and bounded in-flight spawning
    /// (preventing multi-thousand-task memory spikes and pause/shutdown deadlocks).
    pub async fn execute_all_cancellable<I, F, T, E, C>(
        &self,
        tasks: I,
        cancel: Option<&CancelSignal>,
        on_cancelled: C,
    ) -> Vec<Result<T, E>>
    where
        I: IntoIterator<Item = (TransferLane, F)>,
        F: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
        C: Fn() -> E + Send + Sync + Clone + 'static,
    {
        self.execute_all_with_cancel(tasks, cancel, on_cancelled)
            .await
    }

    async fn execute_all_with_cancel<I, F, T, E, C>(
        &self,
        tasks: I,
        cancel: Option<&CancelSignal>,
        on_cancelled: C,
    ) -> Vec<Result<T, E>>
    where
        I: IntoIterator<Item = (TransferLane, F)>,
        F: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
        C: Fn() -> E + Send + Sync + Clone + 'static,
    {
        // Keep enough fast & heavy tasks ready in the JoinSet so heavy transfers can never starve
        // fast-lane slots, while capping concurrent Tokio tasks for multi-thousand-file batches.
        let mut fast_pending = std::collections::VecDeque::new();
        let mut heavy_pending = std::collections::VecDeque::new();
        let mut count = 0usize;
        for (idx, (lane, fut)) in tasks.into_iter().enumerate() {
            count += 1;
            match lane {
                TransferLane::Fast => fast_pending.push_back((idx, fut)),
                TransferLane::Heavy => heavy_pending.push_back((idx, fut)),
            }
        }

        if count == 0 {
            return Vec::new();
        }

        let max_fast_window = self.config.fast_lane_workers.max(1).saturating_mul(2);
        let max_heavy_window = self.config.heavy_lane_workers.max(1).saturating_mul(2);
        let fast_spawned = Arc::new(AtomicUsize::new(0));
        let heavy_spawned = Arc::new(AtomicUsize::new(0));
        let mut set: JoinSet<(usize, Result<T, E>)> = JoinSet::new();
        let mut ordered: Vec<Option<Result<T, E>>> = (0..count).map(|_| None).collect();

        let spawn_lane_task = |set: &mut JoinSet<(usize, Result<T, E>)>,
                               exec: TwoLaneExecutor,
                               lane: TransferLane,
                               spawned_counter: &Arc<AtomicUsize>,
                               idx: usize,
                               fut: F,
                               cancel_opt: Option<CancelSignal>,
                               on_cancel: C| {
            spawned_counter.fetch_add(1, Ordering::SeqCst);
            let lane_guard = SpawnedLaneGuard(Arc::clone(spawned_counter));
            set.spawn(async move {
                let _lane_guard = lane_guard;
                let res = exec
                    .run_in_lane_cancellable(lane, cancel_opt.as_ref(), on_cancel, fut)
                    .await;
                (idx, res)
            });
        };

        let cancel_owned = cancel.cloned();

        loop {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                while let Some((idx, _)) = fast_pending.pop_front() {
                    ordered[idx] = Some(Err(on_cancelled()));
                }
                while let Some((idx, _)) = heavy_pending.pop_front() {
                    ordered[idx] = Some(Err(on_cancelled()));
                }
            } else {
                while fast_spawned.load(Ordering::SeqCst) < max_fast_window {
                    let Some((idx, fut)) = fast_pending.pop_front() else {
                        break;
                    };
                    spawn_lane_task(
                        &mut set,
                        self.clone(),
                        TransferLane::Fast,
                        &fast_spawned,
                        idx,
                        fut,
                        cancel_owned.clone(),
                        on_cancelled.clone(),
                    );
                }
                while heavy_spawned.load(Ordering::SeqCst) < max_heavy_window {
                    let Some((idx, fut)) = heavy_pending.pop_front() else {
                        break;
                    };
                    spawn_lane_task(
                        &mut set,
                        self.clone(),
                        TransferLane::Heavy,
                        &heavy_spawned,
                        idx,
                        fut,
                        cancel_owned.clone(),
                        on_cancelled.clone(),
                    );
                }
            }

            let Some(joined) = set.join_next().await else {
                break;
            };
            match joined {
                Ok((idx, res)) => {
                    ordered[idx] = Some(res);
                }
                Err(join_err) => {
                    if join_err.is_panic() {
                        std::panic::resume_unwind(join_err.into_panic());
                    }
                    if cancel.is_none() {
                        panic!("spawned transfer task aborted unexpectedly: {join_err}");
                    }
                }
            }
        }

        ordered
            .into_iter()
            .map(|item| match item {
                Some(res) => res,
                None => {
                    if cancel.is_some() {
                        Err(on_cancelled())
                    } else {
                        panic!("spawned transfer task exited without producing a result")
                    }
                }
            })
            .collect()
    }

    /// Executes a potentially huge batch of lane-tagged work items lazily, constructing each future
    /// via `make_fut` ONLY when a bounded window slot opens and streaming each result directly
    /// into `on_result` without pre-allocating millions of unpolled async futures or a full
    /// `Vec<Result<T, E>>` in memory.
    ///
    /// Propagates any worker task panic rather than masquerading it as cancellation. Use
    /// [`Self::execute_all_lazy_streaming_cancellable_with_panic`] to convert worker panics into
    /// domain errors instead of unwinding.
    pub async fn execute_all_lazy_streaming_cancellable<I, Item, MakeFut, F, T, E, C, R>(
        &self,
        items: I,
        make_fut: MakeFut,
        cancel: Option<&CancelSignal>,
        on_cancelled: C,
        on_result: R,
    ) where
        I: IntoIterator<Item = (TransferLane, Item)>,
        MakeFut: FnMut(Item) -> F,
        F: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
        C: Fn() -> E + Send + Sync + Clone + 'static,
        R: FnMut(Result<T, E>),
    {
        let on_cancel_join = on_cancelled.clone();
        self.execute_all_lazy_streaming_inner(
            items.into_iter().map(|(lane, item)| (lane, 1u32, item)),
            make_fut,
            cancel,
            on_cancelled,
            move |join_err| {
                if join_err.is_panic() {
                    std::panic::resume_unwind(join_err.into_panic());
                }
                on_cancel_join()
            },
            on_result,
        )
        .await;
    }

    /// Executes a lazy streaming batch across both lanes, converting any spawned worker task
    /// panic via `on_panic` instead of masquerading it as cancellation or unwinding the caller.
    /// Variant of [`Self::execute_all_lazy_streaming_cancellable_with_panic`] supporting per-item
    /// lane permit weights (`(lane, permits, item)`) so multi-gigabyte heavy transfers cap
    /// concurrent giant uploads cleanly without changing small-file or sub-1 GiB concurrency.
    pub async fn execute_all_lazy_streaming_weighted_cancellable_with_panic<
        I,
        Item,
        MakeFut,
        F,
        T,
        E,
        C,
        P,
        R,
    >(
        &self,
        items: I,
        make_fut: MakeFut,
        cancel: Option<&CancelSignal>,
        on_cancelled: C,
        mut on_panic: P,
        on_result: R,
    ) where
        I: IntoIterator<Item = (TransferLane, u32, Item)>,
        MakeFut: FnMut(Item) -> F,
        F: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
        C: Fn() -> E + Send + Sync + Clone + 'static,
        P: FnMut(String) -> E,
        R: FnMut(Result<T, E>),
    {
        let on_cancel_join = on_cancelled.clone();
        self.execute_all_lazy_streaming_inner(
            items,
            make_fut,
            cancel,
            on_cancelled,
            move |join_err| {
                if join_err.is_panic() {
                    on_panic(join_err.to_string())
                } else {
                    on_cancel_join()
                }
            },
            on_result,
        )
        .await;
    }

    pub async fn execute_all_lazy_streaming_cancellable_with_panic<
        I,
        Item,
        MakeFut,
        F,
        T,
        E,
        C,
        P,
        R,
    >(
        &self,
        items: I,
        make_fut: MakeFut,
        cancel: Option<&CancelSignal>,
        on_cancelled: C,
        on_panic: P,
        on_result: R,
    ) where
        I: IntoIterator<Item = (TransferLane, Item)>,
        MakeFut: FnMut(Item) -> F,
        F: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
        C: Fn() -> E + Send + Sync + Clone + 'static,
        P: FnMut(String) -> E,
        R: FnMut(Result<T, E>),
    {
        self.execute_all_lazy_streaming_weighted_cancellable_with_panic(
            items.into_iter().map(|(lane, item)| (lane, 1u32, item)),
            make_fut,
            cancel,
            on_cancelled,
            on_panic,
            on_result,
        )
        .await;
    }

    async fn execute_all_lazy_streaming_inner<I, Item, MakeFut, F, T, E, C, J, R>(
        &self,
        items: I,
        mut make_fut: MakeFut,
        cancel: Option<&CancelSignal>,
        on_cancelled: C,
        mut on_join_err: J,
        mut on_result: R,
    ) where
        I: IntoIterator<Item = (TransferLane, u32, Item)>,
        MakeFut: FnMut(Item) -> F,
        F: Future<Output = Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + 'static,
        C: Fn() -> E + Send + Sync + Clone + 'static,
        J: FnMut(tokio::task::JoinError) -> E,
        R: FnMut(Result<T, E>),
    {
        let mut fast_pending = std::collections::VecDeque::new();
        let mut heavy_pending = std::collections::VecDeque::new();
        for (lane, permits, item) in items {
            match lane {
                TransferLane::Fast => fast_pending.push_back((permits, item)),
                TransferLane::Heavy => heavy_pending.push_back((permits, item)),
            }
        }
        if fast_pending.is_empty() && heavy_pending.is_empty() {
            return;
        }

        let max_fast_window = self.config.fast_lane_workers.max(1).saturating_mul(2);
        let max_heavy_window = self.config.heavy_lane_workers.max(1).saturating_mul(2);
        let fast_spawned = Arc::new(AtomicUsize::new(0));
        let heavy_spawned = Arc::new(AtomicUsize::new(0));
        let mut popped_since_shrink = 0usize;
        let mut set: JoinSet<Result<T, E>> = JoinSet::new();
        let cancel_owned = cancel.cloned();

        loop {
            if cancel.is_some_and(CancelSignal::is_cancelled) {
                while fast_pending.pop_front().is_some() {
                    on_result(Err(on_cancelled()));
                }
                while heavy_pending.pop_front().is_some() {
                    on_result(Err(on_cancelled()));
                }
            } else {
                while fast_spawned.load(Ordering::SeqCst) < max_fast_window {
                    let Some((permits, item)) = fast_pending.pop_front() else {
                        break;
                    };
                    popped_since_shrink += 1;
                    let fut = make_fut(item);
                    fast_spawned.fetch_add(1, Ordering::SeqCst);
                    let lane_guard = SpawnedLaneGuard(Arc::clone(&fast_spawned));
                    let exec = self.clone();
                    let cancel_opt = cancel_owned.clone();
                    let on_cancel = on_cancelled.clone();
                    set.spawn(async move {
                        let _lane_guard = lane_guard;
                        exec.run_in_lane_weighted_cancellable(
                            TransferLane::Fast,
                            permits,
                            cancel_opt.as_ref(),
                            on_cancel,
                            fut,
                        )
                        .await
                    });
                }
                while heavy_spawned.load(Ordering::SeqCst) < max_heavy_window {
                    let Some((permits, item)) = heavy_pending.pop_front() else {
                        break;
                    };
                    popped_since_shrink += 1;
                    let fut = make_fut(item);
                    heavy_spawned.fetch_add(1, Ordering::SeqCst);
                    let lane_guard = SpawnedLaneGuard(Arc::clone(&heavy_spawned));
                    let exec = self.clone();
                    let cancel_opt = cancel_owned.clone();
                    let on_cancel = on_cancelled.clone();
                    set.spawn(async move {
                        let _lane_guard = lane_guard;
                        exec.run_in_lane_weighted_cancellable(
                            TransferLane::Heavy,
                            permits,
                            cancel_opt.as_ref(),
                            on_cancel,
                            fut,
                        )
                        .await
                    });
                }
                if popped_since_shrink >= 16_384 {
                    popped_since_shrink = 0;
                    if fast_pending.capacity() > fast_pending.len().saturating_mul(2) + 4096 {
                        fast_pending.shrink_to_fit();
                    }
                    if heavy_pending.capacity() > heavy_pending.len().saturating_mul(2) + 1024 {
                        heavy_pending.shrink_to_fit();
                    }
                }
            }

            let Some(joined) = set.join_next().await else {
                break;
            };
            match joined {
                Ok(res) => {
                    on_result(res);
                }
                Err(join_err) => {
                    on_result(Err(on_join_err(join_err)));
                }
            }
        }
    }
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct SpawnedLaneGuard(Arc<AtomicUsize>);

impl Drop for SpawnedLaneGuard {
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

    #[tokio::test]
    async fn test_cancellable_batch_unblocks_while_paused_and_bounds_spawn_window() {
        let exec = TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 4,
            heavy_lane_workers: 2,
            heavy_threshold_bytes: 1024,
        });

        // 1. Pause, enqueue 200 mixed tasks, and cancel WITHOUT resuming — must return promptly.
        exec.pause();
        let cancel = CancelSignal::new();
        let cancel_trigger = cancel.clone();
        let exec_batch = exec.clone();
        let handle = tokio::spawn(async move {
            let tasks = (0..200usize).map(|i| {
                let lane = if i.is_multiple_of(5) {
                    TransferLane::Heavy
                } else {
                    TransferLane::Fast
                };
                (lane, async move { Ok::<usize, &'static str>(i) })
            });
            exec_batch
                .execute_all_cancellable(tasks, Some(&cancel), || "cancelled")
                .await
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !handle.is_finished(),
            "paused cancellable batch must remain blocked before cancel"
        );
        cancel_trigger.cancel();
        let results = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("cancelling while paused must unblock immediately without deadlock")
            .unwrap();
        assert_eq!(results.len(), 200);
        assert!(results.iter().all(|r| *r == Err("cancelled")));
        assert_eq!(exec.metrics().fast_in_flight, 0);
        assert_eq!(exec.metrics().heavy_in_flight, 0);

        // 2. Resume and run 250 tasks verifying exact ordering and bounded concurrency.
        exec.resume();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let tasks = (0..250usize).map(|i| {
            let lane = if i.is_multiple_of(10) {
                TransferLane::Heavy
            } else {
                TransferLane::Fast
            };
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            (lane, async move {
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(cur, Ordering::SeqCst);
                tokio::task::yield_now().await;
                active.fetch_sub(1, Ordering::SeqCst);
                Ok::<usize, &'static str>(i)
            })
        });
        let ordered = exec.execute_all(tasks).await;
        assert_eq!(ordered.len(), 250);
        for (idx, res) in ordered.into_iter().enumerate() {
            assert_eq!(res, Ok(idx));
        }
        assert!(
            peak.load(Ordering::SeqCst) <= 6,
            "peak active tasks must not exceed fast_workers + heavy_workers (6), got {}",
            peak.load(Ordering::SeqCst)
        );
        assert_eq!(exec.metrics().fast_in_flight, 0);
        assert_eq!(exec.metrics().heavy_in_flight, 0);
    }

    #[tokio::test]
    async fn test_lazy_streaming_executor_constructs_futures_on_demand_and_respects_cancel() {
        let exec = TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 4,
            heavy_lane_workers: 2,
            heavy_threshold_bytes: 20 * 1024 * 1024,
        });

        // 1. Verify cancellation while paused never constructs futures beyond the initial window.
        exec.pause();
        let constructed = Arc::new(AtomicUsize::new(0));
        let constructed_c = Arc::clone(&constructed);
        let cancel = CancelSignal::new();
        let cancel_trigger = cancel.clone();
        let exec_c = exec.clone();

        let handle = tokio::spawn(async move {
            let items = (0..500usize).map(|i| {
                let lane = if i.is_multiple_of(10) {
                    TransferLane::Heavy
                } else {
                    TransferLane::Fast
                };
                (lane, i)
            });
            let mut cancelled_count = 0usize;
            exec_c
                .execute_all_lazy_streaming_cancellable(
                    items,
                    |i| {
                        constructed_c.fetch_add(1, Ordering::SeqCst);
                        async move { Ok::<usize, &'static str>(i) }
                    },
                    Some(&cancel),
                    || "cancelled",
                    |res| {
                        if res == Err("cancelled") {
                            cancelled_count += 1;
                        }
                    },
                )
                .await;
            cancelled_count
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        // Bounded window is 4*2 + 2*2 = 12 futures max, NOT 500!
        assert!(
            constructed.load(Ordering::SeqCst) <= 12,
            "lazy executor must only build futures for the active window (<= 12), built {}",
            constructed.load(Ordering::SeqCst)
        );
        cancel_trigger.cancel();
        let cancelled = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("cancel while paused must finish promptly")
            .unwrap();
        assert_eq!(cancelled, 500);
        assert!(constructed.load(Ordering::SeqCst) <= 12);

        // 2. Resume and stream 300 tasks cleanly without pre-allocating a result Vec.
        exec.resume();
        let mut completed_sum = 0usize;
        let mut completed_count = 0usize;
        exec.execute_all_lazy_streaming_cancellable(
            (0..300usize).map(|i| {
                let lane = if i.is_multiple_of(15) {
                    TransferLane::Heavy
                } else {
                    TransferLane::Fast
                };
                (lane, i)
            }),
            |i| async move { Ok::<usize, &'static str>(i) },
            None,
            || "cancelled",
            |res| {
                completed_sum += res.unwrap();
                completed_count += 1;
            },
        )
        .await;
        assert_eq!(completed_count, 300);
        assert_eq!(completed_sum, (0..300usize).sum::<usize>());
        assert_eq!(exec.metrics().fast_in_flight, 0);
        assert_eq!(exec.metrics().heavy_in_flight, 0);
    }

    #[tokio::test]
    async fn test_lazy_streaming_worker_panic_calls_on_panic_and_releases_lane_slots() {
        let exec = TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 2,
            heavy_lane_workers: 1,
            heavy_threshold_bytes: 20 * 1024 * 1024,
        });

        let mut panic_errors = Vec::new();
        let mut cancel_errors = 0usize;
        let mut ok_values = Vec::new();

        // Launch more tasks than the fast window (`2 * 2 = 4`) so that leaking a lane slot on
        // panic would starve or hang the tail of the batch.
        tokio::time::timeout(
            Duration::from_secs(5),
            exec.execute_all_lazy_streaming_cancellable_with_panic(
                (0..12usize).map(|i| (TransferLane::Fast, i)),
                |i| async move {
                    if i == 1 || i == 2 {
                        panic!("simulated worker panic on item {i}");
                    }
                    Ok::<usize, String>(i)
                },
                None,
                || "cancelled".to_string(),
                |msg| format!("panic:{msg}"),
                |res| match res {
                    Ok(v) => ok_values.push(v),
                    Err(e) if e == "cancelled" => cancel_errors += 1,
                    Err(e) => panic_errors.push(e),
                },
            ),
        )
        .await
        .expect("worker panics must release lane counters and never deadlock remaining tasks");

        assert_eq!(
            cancel_errors, 0,
            "worker panics must never masquerade as Cancelled"
        );
        assert_eq!(panic_errors.len(), 2);
        assert!(panic_errors.iter().all(|e| e.starts_with("panic:")));
        assert_eq!(ok_values.len(), 10);
        assert_eq!(exec.metrics().fast_in_flight, 0);
        assert_eq!(exec.metrics().heavy_in_flight, 0);
    }

    #[tokio::test]
    async fn test_size_weighted_heavy_permits_cap_giant_file_concurrency_without_deadlock() {
        let exec = TwoLaneExecutor::new(QueueConfig::default()); // 4 heavy workers
        assert_eq!(exec.heavy_permits_for_size(100 * 1024 * 1024), 1);
        assert_eq!(
            exec.heavy_permits_for_size(HEAVY_MULTI_GIB_THRESHOLD_BYTES),
            2
        );
        assert_eq!(
            exec.heavy_permits_for_size(HEAVY_GIANT_FILE_THRESHOLD_BYTES),
            3
        );

        // Single-worker config clamps giant permit request down to 1 (never deadlocks).
        let single = TwoLaneExecutor::new(QueueConfig {
            fast_lane_workers: 2,
            heavy_lane_workers: 1,
            heavy_threshold_bytes: DEFAULT_HEAVY_THRESHOLD_BYTES,
        });
        assert_eq!(single.heavy_permits_for_size(14 * 1024 * 1024 * 1024), 1);
        assert_eq!(
            single
                .run_in_lane_weighted_cancellable(
                    TransferLane::Heavy,
                    3,
                    None,
                    || "cancelled",
                    async { Ok::<&str, &str>("ok") },
                )
                .await,
            Ok("ok")
        );

        // Four giant (>= 4 GiB, 3 permits each) transfers on 4 workers must run at most 1 giant
        // file concurrently, while a sub-1 GiB heavy transfer (1 permit) can still overlap!
        let active_giants = Arc::new(AtomicUsize::new(0));
        let peak_giants = Arc::new(AtomicUsize::new(0));
        let overlapped_medium = Arc::new(AtomicBool::new(false));
        let items = vec![
            (TransferLane::Heavy, 3u32, (true, 0usize)),
            (TransferLane::Heavy, 3u32, (true, 1usize)),
            (TransferLane::Heavy, 1u32, (false, 2usize)),
            (TransferLane::Heavy, 3u32, (true, 3usize)),
        ];
        let mut results = Vec::new();
        exec.execute_all_lazy_streaming_weighted_cancellable_with_panic(
            items,
            |(is_giant, id)| {
                let active_g = Arc::clone(&active_giants);
                let peak_g = Arc::clone(&peak_giants);
                let overlap = Arc::clone(&overlapped_medium);
                async move {
                    if is_giant {
                        let cur = active_g.fetch_add(1, Ordering::SeqCst) + 1;
                        peak_g.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        active_g.fetch_sub(1, Ordering::SeqCst);
                    } else {
                        if active_g.load(Ordering::SeqCst) >= 1 {
                            overlap.store(true, Ordering::SeqCst);
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Ok::<usize, &str>(id)
                }
            },
            None,
            || "cancelled",
            |_| "panic",
            |r| results.push(r.unwrap()),
        )
        .await;

        assert_eq!(results.len(), 4);
        assert_eq!(
            peak_giants.load(Ordering::SeqCst),
            1,
            "giant (>= 4 GiB) files must cap at 1 concurrent on default 4 heavy workers"
        );
        assert!(
            overlapped_medium.load(Ordering::SeqCst),
            "sub-1 GiB heavy file (1 permit) should overlap with an active giant file (3 permits)"
        );
    }
}
