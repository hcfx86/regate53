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
#[path = "tests/sampler.rs"]
mod tests;
