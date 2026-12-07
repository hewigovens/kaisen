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

    pub(crate) fn has_live(&self, is_live: impl FnOnce(&S) -> bool) -> bool {
        let current_gen = self.generation.load(Ordering::SeqCst);
        self.slot.try_lock().is_ok_and(|guard| {
            guard
                .as_ref()
                .is_some_and(|e| e.generation == current_gen && is_live(&e.session))
        })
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

    pub(crate) async fn take_and_bump(&self) -> Option<S> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.slot.lock().await.take().map(|e| e.session)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_evict_by_stale_id_is_noop() {
        let pool: SessionPool<u32> = SessionPool::new();
        let (id1, _) = pool
            .get_or_connect(|_| true, |_| {}, |_| async { Ok(10) })
            .await
            .unwrap();
        pool.evict_if(id1, |_| {}).await;
        let (id2, s2) = pool
            .get_or_connect(|_| true, |_| {}, |_| async { Ok(20) })
            .await
            .unwrap();
        assert_ne!(id1, id2);
        assert_eq!(s2, 20);

        let mut evicted = None;
        pool.evict_if(id1, |s| evicted = Some(s)).await;
        assert_eq!(evicted, None);
        pool.evictor().evict(id1).await;
        assert!(pool.has_live(|_| true));
    }

    #[tokio::test]
    async fn test_generation_bump_rejects_older_session() {
        let pool: SessionPool<u32> = SessionPool::new();
        let (id1, s1) = pool
            .get_or_connect(|_| true, |_| {}, |_| async { Ok(1) })
            .await
            .unwrap();
        assert_eq!(s1, 1);

        let mut cleared = None;
        pool.on_network_changed(move |s| {
            let _ = s;
        });
        assert!(!pool.has_live(|_| true));

        let (id2, s2) = pool
            .get_or_connect(|_| true, |s| cleared = Some(s), |_| async { Ok(2) })
            .await
            .unwrap();
        assert_ne!(id1, id2);
        assert_eq!(s2, 2);
        assert!(pool.has_live(|_| true));
    }
}
