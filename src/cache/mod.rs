//! Concurrent storage with a TTL per entry, which also tracks the keys of
//! warmable values used most recently, so they can be refreshed before
//! they expire. Knows nothing about what it stores beyond which values are
//! warmable.

mod metrics;

use std::fmt;
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use moka::Expiry;
use moka::policy::EvictionPolicy;

#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct Settings {
    /// Entries held at most; past it, the least used are evicted.
    pub(crate) size: NonZeroUsize,
}

pub(crate) struct Cache<K, V> {
    entries: moka::sync::Cache<K, Arc<Entry<V>>>,
    /// Keys of warmable values used most recently, up to the warm set's size.
    recent_keys: moka::sync::Cache<K, ()>,
    is_warmable: fn(&V) -> bool,
}

#[derive(Debug)]
struct Entry<V> {
    value: V,
    stored_at: Instant,
    ttl: Duration,
}

impl<V> Entry<V> {
    /// `None` once the TTL has run out: an entry at 0 has expired.
    fn remaining_ttl(&self, now: Instant) -> Option<Duration> {
        self.ttl
            .checked_sub(now.saturating_duration_since(self.stored_at))
            .filter(|remaining| !remaining.is_zero())
    }
}

/// Expires each entry after its own TTL, counted again from every store,
/// where moka's default would keep the replaced entry's deadline.
struct EntryTtl;

impl<K, V> Expiry<K, Arc<Entry<V>>> for EntryTtl {
    fn expire_after_create(
        &self,
        _key: &K,
        entry: &Arc<Entry<V>>,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(entry.ttl)
    }

    fn expire_after_update(
        &self,
        _key: &K,
        entry: &Arc<Entry<V>>,
        _updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(entry.ttl)
    }
}

impl<K, V> Cache<K, V>
where
    K: Hash + Eq + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// Only a warmable value's use keeps its key recent, and only recent
    /// keys are ever due. A key stays recent while it is among the last
    /// `warm_set_size` used and was used within `warm_idle`.
    pub(crate) fn new(
        settings: &Settings,
        warm_set_size: NonZeroUsize,
        warm_idle: Duration,
        is_warmable: fn(&V) -> bool,
    ) -> Self {
        metrics::describe();
        metrics::capacities(settings.size, warm_set_size);
        let entries = moka::sync::Cache::builder()
            .max_capacity(capacity(settings.size))
            .expire_after(EntryTtl)
            .eviction_listener(|_key, _entry, cause| metrics::removed(cause))
            .build();
        let recent_keys = moka::sync::Cache::builder()
            .max_capacity(capacity(warm_set_size))
            .eviction_policy(EvictionPolicy::lru())
            .time_to_idle(warm_idle)
            .build();
        Self {
            entries,
            recent_keys,
            is_warmable,
        }
    }

    /// The value stored for `key` and how much of its TTL is left, or
    /// `None` if it expired or was never stored. A hit on a warmable value
    /// counts as a use.
    pub(crate) fn get(&self, key: &K) -> Option<(V, Duration)> {
        let found = self.lookup(key, Instant::now());
        if let Some((value, _)) = &found {
            metrics::hit();
            self.use_key(key, value);
        } else {
            metrics::miss();
        }
        found
    }

    /// Stores `value` for `ttl`, replacing whatever `key` held, and counts
    /// as a use if `value` is warmable. A zero TTL stores nothing, and
    /// doesn't take a recently used key's place.
    pub(crate) fn insert(&self, key: K, value: V, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        self.use_key(&key, &value);
        self.store(key, value, ttl);
    }

    /// Stores like [`Cache::insert`] without counting as a use, so
    /// refreshing a key alone never keeps it recent.
    pub(crate) fn refresh(&self, key: K, value: V, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        self.store(key, value, ttl);
    }

    /// Recently used keys whose entries expire within `lead` and are still
    /// warmable. Keys whose entries are already gone are left out.
    pub(crate) fn due_for_refresh(&self, lead: Duration) -> Vec<K> {
        self.due_at(lead, Instant::now())
    }

    fn use_key(&self, key: &K, value: &V) {
        if (self.is_warmable)(value) {
            self.recent_keys.insert(key.clone(), ());
        }
    }

    fn store(&self, key: K, value: V, ttl: Duration) {
        let entry = Entry {
            value,
            stored_at: Instant::now(),
            ttl,
        };
        metrics::stored();
        self.entries.insert(key, Arc::new(entry));
    }

    /// Applies pending evictions, which moka otherwise defers to later
    /// reads and writes.
    #[cfg(test)]
    pub(crate) fn run_pending_tasks(&self) {
        self.entries.run_pending_tasks();
        self.recent_keys.run_pending_tasks();
    }

    fn lookup(&self, key: &K, now: Instant) -> Option<(V, Duration)> {
        let entry = self.entries.get(key)?;
        let remaining = entry.remaining_ttl(now)?;
        Some((entry.value.clone(), remaining))
    }

    /// Also counts the warm entries, since this walks them every warm tick.
    fn due_at(&self, lead: Duration, now: Instant) -> Vec<K> {
        let warm: Vec<(Arc<K>, Duration)> = self
            .recent_keys
            .iter()
            .filter_map(|(key, ())| {
                let entry = self.entries.get(key.as_ref())?;
                if !(self.is_warmable)(&entry.value) {
                    return None;
                }
                let remaining = entry.remaining_ttl(now)?;
                Some((key, remaining))
            })
            .collect();
        metrics::warm_entries(warm.len());
        warm.into_iter()
            .filter(|(_, remaining)| *remaining <= lead)
            .map(|(key, _)| K::clone(&key))
            .collect()
    }
}

/// moka's own `Debug` lists every entry.
impl<K, V> fmt::Debug for Cache<K, V>
where
    K: Hash + Eq + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache")
            .field("entries", &self.entries.entry_count())
            .field("recent_keys", &self.recent_keys.entry_count())
            .finish_non_exhaustive()
    }
}

fn capacity(size: NonZeroUsize) -> u64 {
    u64::try_from(size.get()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
