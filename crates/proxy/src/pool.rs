use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

struct PooledEntry<S> {
    session_id: u64,
    generation: u64,
    session: S,
}

/// Shared single-slot connection pool keyed by unique `session_id` and network `generation`.
///
/// Evictions compare `session_id` so a stale error report from an earlier session never
/// drops a healthy successor established in the same network generation.
pub(crate) struct SessionPool<S> {
    slot: Arc<Mutex<Option<PooledEntry<S>>>>,
    generation: Arc<AtomicU64>,
    next_session_id: Arc<AtomicU64>,
}

impl<S> SessionPool<S> {
    pub(crate) fn new() -> Self {
        Self {
            slot: Arc::new(Mutex::new(None)),
            generation: Arc::new(AtomicU64::new(0)),
            next_session_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub(crate) async fn get_or_connect<F, Fut>(
        &self,
        is_live: impl Fn(&S) -> bool,
        on_drop_stale: impl FnOnce(S),
        connect: F,
    ) -> io::Result<(u64, S)>
    where
        S: Clone,
        F: FnOnce(u64) -> Fut,
        Fut: Future<Output = io::Result<S>>,
    {
        let mut guard = self.slot.lock().await;
        let current_gen = self.generation.load(Ordering::SeqCst);

        if let Some(existing) = guard.as_ref() {
            if existing.generation == current_gen && is_live(&existing.session) {
                return Ok((existing.session_id, existing.session.clone()));
            }
            if let Some(old) = guard.take() {
                on_drop_stale(old.session);
            }
        }

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let session = connect(session_id).await?;
        *guard = Some(PooledEntry {
            session_id,
            generation: current_gen,
            session: session.clone(),
        });
        Ok((session_id, session))
    }

    pub(crate) async fn evict_if(&self, session_id: u64, on_evict: impl FnOnce(S)) {
        let mut guard = self.slot.lock().await;
        if let Some(old) = evict_entry(&mut guard, session_id) {
            on_evict(old);
        }
    }

    /// Return a cloneable eviction handle for background connection-driver tasks.
    pub(crate) fn evictor(&self) -> SessionEvictor<S> {
        SessionEvictor {
            slot: Arc::clone(&self.slot),
        }
    }

    /// Advance network generation and clear any pooled session from an older generation.
    pub(crate) fn on_network_changed(&self, on_clear: impl FnOnce(S) + Send + 'static)
    where
        S: Send + 'static,
    {
        let new_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut guard) = self.slot.try_lock() {
            clear_older(&mut guard, new_gen, on_clear);
            return;
        }
        let slot = Arc::clone(&self.slot);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut guard = slot.lock().await;
                clear_older(&mut guard, new_gen, on_clear);
            });
        }
    }
}

fn evict_entry<S>(slot: &mut Option<PooledEntry<S>>, session_id: u64) -> Option<S> {
    if slot.as_ref().is_some_and(|e| e.session_id == session_id) {
        slot.take().map(|e| e.session)
    } else {
        None
    }
}

fn clear_older<S>(slot: &mut Option<PooledEntry<S>>, min_gen: u64, on_clear: impl FnOnce(S)) {
    if slot.as_ref().is_some_and(|e| e.generation < min_gen) {
        if let Some(old) = slot.take() {
            on_clear(old.session);
        }
    }
}

pub(crate) struct SessionEvictor<S> {
    slot: Arc<Mutex<Option<PooledEntry<S>>>>,
}

impl<S> SessionEvictor<S> {
    pub(crate) async fn evict(self, session_id: u64) {
        let mut guard = self.slot.lock().await;
        evict_entry(&mut guard, session_id);
    }
}
