//! Unified cross-platform desktop notification subsystem owning non-blocking worker dispatch,
//! replaceable notification slots, cooldown deduplication, and user quiet-mode preferences.

pub mod policy;

#[cfg(unix)]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use linux::PlatformDesktopBackend;
#[cfg(windows)]
use windows::PlatformDesktopBackend;

use async_trait::async_trait;
pub use policy::{NotificationMode, NotificationPolicy, NotificationSpec, NotificationUrgency};
use std::time::Duration;

#[async_trait]
pub trait Notifier: Send + Sync {
    async fn notify(&self, title: &str, body: &str, urgency: NotificationUrgency);

    /// Non-blocking structured dispatch supporting replaceable `slot_key`s, cooldown dedup,
    /// transient popups, and auto-dismiss timeouts.
    ///
    /// Default implementation spawns/delegates to `notify` for custom test `Notifier` stubs.
    fn notify_spec(&self, spec: NotificationSpec) {
        let title = spec.title;
        let body = spec.body;
        let urgency = spec.urgency;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            futures_executor_block_fallback(self, &title, &body, urgency);
        }));
    }

    /// Async variant of [`notify_spec`] that awaits direct delivery in short-lived CLI `--notify`
    /// invocations while remaining non-blocking in the long-lived daemon.
    async fn notify_spec_await(&self, spec: NotificationSpec) {
        self.notify(&spec.title, &spec.body, spec.urgency).await;
    }

    fn notify_replaceable(
        &self,
        slot_key: &str,
        title: &str,
        body: &str,
        urgency: NotificationUrgency,
        transient: bool,
        timeout_ms: Option<i32>,
    ) {
        self.notify_spec(NotificationSpec::replaceable(
            slot_key, title, body, urgency, transient, timeout_ms,
        ));
    }

    fn notify_dedup(
        &self,
        dedup_key: &str,
        cooldown: Duration,
        title: &str,
        body: &str,
        urgency: NotificationUrgency,
    ) {
        self.notify_spec(
            NotificationSpec::basic(title, body, urgency).with_dedup(dedup_key, cooldown),
        );
    }

    fn mode(&self) -> NotificationMode {
        NotificationMode::ImportantOnly
    }

    fn set_mode(&self, _mode: NotificationMode) {}
}

fn futures_executor_block_fallback<N: Notifier + ?Sized>(
    notifier: &N,
    title: &str,
    body: &str,
    urgency: NotificationUrgency,
) {
    // Poll a zero-yield test `RecordingNotifier` / `NoopTestNotifier` future synchronously without
    // blocking Tokio threads; real `DesktopNotifier` overrides `notify_spec` directly via its
    // bounded mpsc worker channel.
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, RawWaker, RawWakerVTable, Waker};

    fn noop_raw_waker() -> RawWaker {
        fn clone(_: *const ()) -> RawWaker {
            noop_raw_waker()
        }
        fn noop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        RawWaker::new(std::ptr::null(), &VTABLE)
    }

    let waker = unsafe { Waker::from_raw(noop_raw_waker()) };
    let mut ctx = Context::from_waker(&waker);
    let mut fut: Pin<Box<dyn Future<Output = ()> + Send + '_>> =
        notifier.notify(title, body, urgency);
    let _ = fut.as_mut().poll(&mut ctx);
}

/// Cross-platform desktop notification sender:
/// - **Unix:** FreeDesktop notifications (`notify-rust` / `zbus`) dispatched on a non-blocking
///   bounded background queue with `replaces_id` slot replacement and `4s` D-Bus timeout protection.
/// - **Windows:** Native Windows Toast notifications dispatched on a non-blocking background thread
///   with `Tag`/`Group` slot replacement.
#[derive(Debug, Default)]
pub struct DesktopNotifier {
    policy: NotificationPolicy,
    backend: PlatformDesktopBackend,
    direct_cli_mode: bool,
}

impl DesktopNotifier {
    pub fn new() -> Self {
        Self::with_mode(NotificationMode::default())
    }

    pub fn with_mode(mode: NotificationMode) -> Self {
        Self {
            policy: NotificationPolicy::new(mode),
            backend: PlatformDesktopBackend::new(),
            direct_cli_mode: false,
        }
    }

    /// Creates a direct-await notifier for short-lived CLI `--notify` commands so the CLI process
    /// delivers the user-requested notification before exiting.
    pub fn new_cli_direct() -> Self {
        Self {
            policy: NotificationPolicy::new(NotificationMode::SlowDownloadsProgress),
            backend: PlatformDesktopBackend::new(),
            direct_cli_mode: true,
        }
    }
}

#[async_trait]
impl Notifier for DesktopNotifier {
    async fn notify(&self, title: &str, body: &str, urgency: NotificationUrgency) {
        let spec = NotificationSpec::basic(title, body, urgency)
            .with_explicit_user_action(self.direct_cli_mode);
        if self.direct_cli_mode {
            if self.policy.should_dispatch(&spec) {
                self.backend.send_direct(&spec).await;
            }
        } else {
            self.notify_spec(spec);
        }
    }

    fn notify_spec(&self, spec: NotificationSpec) {
        if self.policy.should_dispatch(&spec) {
            self.backend.enqueue(spec);
        }
    }

    async fn notify_spec_await(&self, spec: NotificationSpec) {
        if self.direct_cli_mode {
            if self.policy.should_dispatch(&spec) {
                self.backend.send_direct(&spec).await;
            }
        } else {
            self.notify_spec(spec);
        }
    }

    fn mode(&self) -> NotificationMode {
        self.policy.mode()
    }

    fn set_mode(&self, mode: NotificationMode) {
        self.policy.set_mode(mode);
    }
}

/// Silent notifier used when `--no-notifications` is passed or in isolated tests.
#[derive(Debug, Default, Clone)]
pub struct NoopNotifier;

#[async_trait]
impl Notifier for NoopNotifier {
    async fn notify(&self, _title: &str, _body: &str, _urgency: NotificationUrgency) {}

    fn notify_spec(&self, _spec: NotificationSpec) {}
}
