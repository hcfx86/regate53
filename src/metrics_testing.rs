//! What unit tests read their module's metrics with. Shared because every
//! module asserts its own the same way.

use metrics_util::CompositeKey;
use metrics_util::debugging::{DebugValue, DebuggingRecorder};

/// What one snapshot holds, so a test can name it without `metrics-util`.
pub(crate) type Recorded = [(CompositeKey, DebugValue)];

/// Every metric `record` writes, into a recorder of its own and read in one
/// snapshot, since taking one resets every value it reads.
pub(crate) fn recorded(record: impl FnOnce()) -> Vec<(CompositeKey, DebugValue)> {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    metrics::with_local_recorder(&recorder, record);
    snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .map(|(key, _, _, value)| (key, value))
        .collect()
}

/// The counter or gauge named `name` carrying all of `labels`, or `None`
/// where nothing recorded it. A histogram reads as `None`, having no one
/// value.
#[expect(clippy::cast_precision_loss, reason = "test counts are tiny")]
pub(crate) fn value(recorded: &Recorded, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
    match found(recorded, name, labels)? {
        DebugValue::Counter(count) => Some(*count as f64),
        DebugValue::Gauge(gauge) => Some(**gauge),
        DebugValue::Histogram(_) => None,
    }
}

/// The counter named `name` carrying all of `labels`, or 0 where nothing
/// recorded it.
pub(crate) fn counted(recorded: &Recorded, name: &str, labels: &[(&str, &str)]) -> u64 {
    match found(recorded, name, labels) {
        Some(DebugValue::Counter(count)) => *count,
        _ => 0,
    }
}

/// One series: a name and labels identify it, so the first match is it.
fn found<'a>(
    recorded: &'a Recorded,
    name: &str,
    labels: &[(&str, &str)],
) -> Option<&'a DebugValue> {
    recorded.iter().find_map(|(key, value)| {
        let key = key.key();
        let has_all = labels.iter().all(|(label, expected)| {
            key.labels()
                .any(|held| held.key() == *label && held.value() == *expected)
        });
        (key.name() == name && has_all).then_some(value)
    })
}
