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
mod tests {
    use metrics_util::CompositeKey;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;

    const MINUTE: Duration = Duration::from_mins(1);
    const HOUR: Duration = Duration::from_hours(1);

    /// Values of 100 and more stand for answers the warm loop leaves alone.
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "the cache takes `fn(&V) -> bool`"
    )]
    fn is_warmable(value: &u32) -> bool {
        *value < 100
    }

    fn cache_of(size: usize, warm_set_size: usize) -> Cache<&'static str, u32> {
        let settings = Settings {
            size: NonZeroUsize::new(size).unwrap(),
        };
        Cache::new(
            &settings,
            NonZeroUsize::new(warm_set_size).unwrap(),
            HOUR,
            is_warmable,
        )
    }

    /// Everything `record` records into a recorder of its own, read in one
    /// snapshot, since taking one resets every value it reads.
    fn recorded(record: impl FnOnce()) -> Vec<(CompositeKey, DebugValue)> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        ::metrics::with_local_recorder(&recorder, record);
        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(key, _, _, value)| (key, value))
            .collect()
    }

    #[expect(clippy::cast_precision_loss, reason = "test counts are tiny")]
    fn value(
        recorded: &[(CompositeKey, DebugValue)],
        name: &str,
        label: Option<(&str, &str)>,
    ) -> Option<f64> {
        recorded.iter().find_map(|(key, value)| {
            let key = key.key();
            let has_label = label.is_none_or(|(label, label_value)| {
                key.labels()
                    .any(|found| found.key() == label && found.value() == label_value)
            });
            if key.name() != name || !has_label {
                return None;
            }
            match value {
                DebugValue::Counter(counter) => Some(*counter as f64),
                DebugValue::Gauge(gauge) => Some(**gauge),
                DebugValue::Histogram(_) => None,
            }
        })
    }

    #[test]
    fn a_hit_counts_its_ttl_down() {
        let cache = cache_of(10, 10);
        let before = Instant::now();
        cache.insert("a", 1, MINUTE);

        let (value, remaining) = cache
            .lookup(&"a", before + Duration::from_secs(20))
            .unwrap();

        assert_eq!(value, 1);
        assert!(remaining >= Duration::from_secs(40), "{remaining:?}");
        assert!(remaining < Duration::from_secs(41), "{remaining:?}");
    }

    #[test]
    fn an_entry_at_zero_has_expired() {
        let stored_at = Instant::now();
        let entry = Entry {
            value: 1,
            stored_at,
            ttl: MINUTE,
        };

        assert_eq!(
            entry.remaining_ttl(stored_at + Duration::from_secs(59)),
            Some(Duration::from_secs(1))
        );
        assert_eq!(entry.remaining_ttl(stored_at + MINUTE), None);
        assert_eq!(entry.remaining_ttl(stored_at + 2 * MINUTE), None);
    }

    #[test]
    fn a_key_never_stored_misses() {
        let cache = cache_of(10, 10);

        assert_eq!(cache.get(&"a"), None);
    }

    #[test]
    fn a_zero_ttl_stores_nothing() {
        let cache = cache_of(10, 1);
        cache.insert("a", 1, MINUTE);

        cache.insert("b", 2, Duration::ZERO);
        cache.run_pending_tasks();

        assert_eq!(cache.get(&"b"), None);
        assert_eq!(cache.due_for_refresh(MINUTE), ["a"]);
    }

    #[test]
    fn a_store_replaces_the_value_and_its_ttl() {
        let cache = cache_of(10, 10);
        cache.insert("a", 1, Duration::from_secs(1));
        cache.insert("a", 2, MINUTE);
        let after = Instant::now();

        let (value, _) = cache.lookup(&"a", after + Duration::from_secs(30)).unwrap();

        assert_eq!(value, 2);
    }

    /// Only moka's own expiry can drop the entry here, which by default
    /// keeps the first store's deadline.
    #[test]
    fn a_store_restarts_the_expiry_of_the_entry_it_replaces() {
        let cache = cache_of(10, 10);
        cache.insert("a", 1, Duration::from_millis(1));
        cache.insert("a", 2, MINUTE);

        std::thread::sleep(Duration::from_millis(1500));
        cache.run_pending_tasks();

        assert_eq!(cache.get(&"a").map(|(value, _)| value), Some(2));
    }

    #[test]
    fn counts_lookups_and_entries() {
        let recorded = recorded(|| {
            let cache = cache_of(10, 10);
            cache.get(&"a");
            cache.insert("a", 1, MINUTE);
            cache.insert("a", 2, MINUTE);
            cache.get(&"a");
            cache.get(&"a");
            cache.run_pending_tasks();
        });

        let requests = "regate53_cache_requests_total";
        assert_eq!(
            value(&recorded, requests, Some(("result", "hit"))),
            Some(2.0)
        );
        assert_eq!(
            value(&recorded, requests, Some(("result", "miss"))),
            Some(1.0)
        );
        assert_eq!(value(&recorded, "regate53_cache_entries", None), Some(1.0));
        assert_eq!(
            value(&recorded, "regate53_cache_evictions_total", None),
            None
        );
    }

    #[test]
    fn reports_both_configured_sizes() {
        let recorded = recorded(|| {
            cache_of(1000, 50);
        });

        assert_eq!(
            value(&recorded, "regate53_cache_capacity", None),
            Some(1000.0)
        );
        assert_eq!(
            value(&recorded, "regate53_cache_warm_capacity", None),
            Some(50.0)
        );
    }

    #[test]
    fn counts_evictions_for_capacity() {
        let recorded = recorded(|| {
            let cache = cache_of(1, 10);
            cache.insert("a", 1, MINUTE);
            cache.insert("b", 2, MINUTE);
            cache.run_pending_tasks();
            assert_eq!(cache.entries.entry_count(), 1);
        });

        let evictions = "regate53_cache_evictions_total";
        assert_eq!(
            value(&recorded, evictions, Some(("cause", "capacity"))),
            Some(1.0)
        );
        assert_eq!(value(&recorded, "regate53_cache_entries", None), Some(1.0));
    }

    #[test]
    fn counts_evictions_for_expiry() {
        let recorded = recorded(|| {
            let cache = cache_of(10, 10);
            cache.insert("a", 1, Duration::from_millis(1));
            std::thread::sleep(Duration::from_millis(1500));
            cache.run_pending_tasks();
        });

        let evictions = "regate53_cache_evictions_total";
        assert_eq!(
            value(&recorded, evictions, Some(("cause", "expired"))),
            Some(1.0)
        );
        assert_eq!(value(&recorded, "regate53_cache_entries", None), Some(0.0));
    }

    #[test]
    fn counts_only_recent_cached_warmable_entries_as_warm() {
        let recorded = recorded(|| {
            let cache = cache_of(10, 10);
            cache.insert("warm", 1, MINUTE);
            cache.insert("unwarmable", 100, MINUTE);
            cache.refresh("never_used", 2, MINUTE);
            cache.insert("turned_unwarmable", 3, MINUTE);
            cache.refresh("turned_unwarmable", 103, MINUTE);
            cache.insert("expired", 4, Duration::from_millis(1));
            std::thread::sleep(Duration::from_millis(5));

            cache.due_for_refresh(MINUTE);
        });

        assert_eq!(
            value(&recorded, "regate53_cache_warm_entries", None),
            Some(1.0)
        );
    }

    #[test]
    fn keys_expiring_within_the_lead_are_due() {
        let cache = cache_of(10, 10);
        cache.insert("soon", 1, Duration::from_secs(5));
        cache.insert("later", 2, MINUTE);
        let after = Instant::now();

        assert_eq!(cache.due_for_refresh(Duration::from_secs(10)), ["soon"]);

        let due = cache.due_at(Duration::from_secs(10), after + Duration::from_secs(55));
        assert_eq!(due, ["later"], "an expired entry is no longer due");
    }

    #[test]
    fn only_recently_used_keys_are_due() {
        let cache = cache_of(10, 1);
        cache.insert("a", 1, MINUTE);
        cache.insert("b", 2, MINUTE);
        cache.get(&"a");
        cache.run_pending_tasks();

        assert_eq!(cache.due_for_refresh(MINUTE), ["a"]);
    }

    #[test]
    fn a_refresh_stores_without_counting_as_a_use() {
        let cache = cache_of(10, 1);
        cache.insert("a", 1, MINUTE);

        cache.refresh("b", 2, MINUTE);
        cache.run_pending_tasks();

        assert_eq!(
            cache.lookup(&"b", Instant::now()).map(|(value, _)| value),
            Some(2)
        );
        assert_eq!(cache.due_for_refresh(MINUTE), ["a"]);
    }

    #[test]
    fn a_key_unused_for_the_idle_time_isnt_due() {
        let settings = Settings {
            size: NonZeroUsize::new(10).unwrap(),
        };
        let cache = Cache::new(
            &settings,
            NonZeroUsize::new(10).unwrap(),
            Duration::from_millis(100),
            is_warmable,
        );
        cache.insert("idle", 1, MINUTE);
        cache.insert("used", 2, MINUTE);

        std::thread::sleep(Duration::from_millis(60));
        cache.get(&"used");
        std::thread::sleep(Duration::from_millis(60));

        assert_eq!(cache.due_for_refresh(MINUTE), ["used"]);
    }

    /// Standard caching for the rest: served until their TTL runs out, and
    /// never due.
    #[test]
    fn unwarmable_values_are_served_but_never_due() {
        let cache = cache_of(10, 1);
        cache.insert("warm", 1, MINUTE);

        cache.insert("plain", 100, MINUTE);
        cache.get(&"plain");
        cache.run_pending_tasks();

        assert_eq!(cache.get(&"plain").map(|(value, _)| value), Some(100));
        assert_eq!(cache.due_for_refresh(MINUTE), ["warm"]);
    }

    #[test]
    fn a_key_whose_value_turns_unwarmable_is_no_longer_due() {
        let cache = cache_of(10, 10);
        cache.insert("a", 1, MINUTE);

        cache.refresh("a", 100, MINUTE);

        assert!(cache.due_for_refresh(MINUTE).is_empty());
    }
}
