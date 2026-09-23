use opentelemetry::trace::{Link, SpanKind, TraceId};
use opentelemetry::{Context, KeyValue, Value};
use opentelemetry_sdk::trace::{Sampler, SamplingResult, ShouldSample};

/// A root span carrying this attribute with a positive value is always
/// sampled, the convention Jaeger and others read. Set as a span field,
/// `sampling.priority = 1`, by work too rare to lose to `sample_ratio`.
const SAMPLING_PRIORITY: &str = "sampling.priority";

/// Children follow their root's decision, so a kept trace is kept whole.
pub(super) fn prioritized(sample_ratio: f64) -> Sampler {
    Sampler::ParentBased(Box::new(PrioritySampler {
        ratio_sampler: Sampler::TraceIdRatioBased(sample_ratio),
    }))
}

/// Decides for root spans only, under [`Sampler::ParentBased`].
#[derive(Debug, Clone)]
struct PrioritySampler {
    ratio_sampler: Sampler,
}

impl ShouldSample for PrioritySampler {
    fn should_sample(
        &self,
        parent_context: Option<&Context>,
        trace_id: TraceId,
        name: &str,
        span_kind: &SpanKind,
        attributes: &[KeyValue],
        links: &[Link],
    ) -> SamplingResult {
        let root_sampler = if is_prioritized(attributes) {
            &Sampler::AlwaysOn
        } else {
            &self.ratio_sampler
        };
        root_sampler.should_sample(parent_context, trace_id, name, span_kind, attributes, links)
    }
}

fn is_prioritized(attributes: &[KeyValue]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.key.as_str() == SAMPLING_PRIORITY
            && matches!(attribute.value, Value::I64(priority) if priority > 0)
    })
}

#[cfg(test)]
mod tests {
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
}
