use opentelemetry::trace::{SpanContext, SpanId, TraceContextExt, TraceFlags, TraceState};

use opentelemetry_sdk::trace::SamplingDecision;

use super::*;

/// Low enough that a ratio decision drops every trace ID tried here.
const TINY_RATIO: f64 = 1e-12;

fn decide(parent_context: &Context, trace_id: u128, attributes: &[KeyValue]) -> bool {
    let sampling_result = prioritized(TINY_RATIO).should_sample(
        Some(parent_context),
        TraceId::from(trace_id),
        "refresh_blocklist",
        &SpanKind::Internal,
        attributes,
        &[],
    );
    sampling_result.decision == SamplingDecision::RecordAndSample
}

fn child_of(trace_flags: TraceFlags) -> Context {
    Context::new().with_remote_span_context(SpanContext::new(
        TraceId::from(u128::MAX),
        SpanId::from(1),
        trace_flags,
        false,
        TraceState::default(),
    ))
}

/// The ratio decision reads the low 64 bits, so these keep them high.
fn trace_ids() -> impl Iterator<Item = u128> {
    (0..64).map(|index| u128::MAX - index)
}

#[test]
fn keeps_every_prioritized_root() {
    let priority = [KeyValue::new(SAMPLING_PRIORITY, 1)];

    assert!(trace_ids().all(|trace_id| decide(&Context::new(), trace_id, &priority)));
}

#[test]
fn samples_other_roots_by_ratio() {
    let no_priority = [KeyValue::new(SAMPLING_PRIORITY, 0)];

    assert!(!trace_ids().any(|trace_id| decide(&Context::new(), trace_id, &no_priority)));
    assert!(!trace_ids().any(|trace_id| decide(&Context::new(), trace_id, &[])));
}

#[test]
fn children_follow_their_root() {
    let priority = [KeyValue::new(SAMPLING_PRIORITY, 1)];

    assert!(decide(&child_of(TraceFlags::SAMPLED), u128::MAX, &[]));
    assert!(!decide(
        &child_of(TraceFlags::default()),
        u128::MAX,
        &priority
    ));
}
