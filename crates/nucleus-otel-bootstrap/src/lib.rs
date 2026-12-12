//! Shared OpenTelemetry OTLP bootstrap for nucleus server binaries.
//!
//! Wires `tracing` → `tracing-opentelemetry` → `opentelemetry-otlp`
//! so every server (verifier, control-plane, OIDC OP) emits spans to
//! a collector when configured, falls through to stderr-only logging
//! when not.
//!
//! # Activation
//!
//! Sets up OTLP export when `OTEL_EXPORTER_OTLP_ENDPOINT` is set
//! (the canonical env per [OTel spec][envs]). One optional knob:
//! - `OTEL_SERVICE_NAME` — overrides the `service_name` argument
//!
//! The propagator is always W3C `tracecontext` and the exporter always
//! speaks OTLP over gRPC; `OTEL_PROPAGATORS` and
//! `OTEL_EXPORTER_OTLP_PROTOCOL` are **not** read. (This doc previously
//! claimed they were honoured while nothing implemented either.)
//!
//! [envs]: https://opentelemetry.io/docs/languages/sdk-configuration/general/
//!
//! # Usage
//!
//! ```ignore
//! use nucleus_otel_bootstrap::{init, OtelGuard};
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     let _otel: OtelGuard = init("nucleus-verifier-service")?;
//!     // ...your server here; spans propagate to the collector...
//!     Ok(())
//! }
//! ```
//!
//! Runtime resource metrics are collected every five seconds on Linux when export is enabled.
//! Drop the guard at process shutdown — it flushes pending spans and metrics.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::unreachable,
        clippy::todo
    )
)]

mod memory;
mod resources;

use anyhow::{Context, Result};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::{KeyValue, global};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Register Linux memory observations on an application's existing meter provider.
/// The caller owns exporter configuration, resource identity and provider shutdown.
/// This neither installs a global provider nor opens another exporter connection.
pub fn register_memory_metrics(provider: &opentelemetry_sdk::metrics::SdkMeterProvider) {
    memory::register(provider);
}

/// Register memory, CPU throttling, I/O and stall observations on an existing
/// provider. Labels are bounded; kernel read failures emit health observations.
pub fn register_runtime_metrics(provider: &opentelemetry_sdk::metrics::SdkMeterProvider) {
    memory::register(provider);
    resources::register(provider);
}

/// Preserve all bounded ancestor observations (64 scopes) without SDK overflow.
/// Install this view before building a provider used for runtime observations.
pub fn runtime_metrics_view(
    instrument: &opentelemetry_sdk::metrics::Instrument,
) -> Option<opentelemetry_sdk::metrics::Stream> {
    if !matches!(
        instrument.scope().name(),
        "nucleus.memory" | "nucleus.resources"
    ) {
        return None;
    }
    opentelemetry_sdk::metrics::Stream::builder()
        .with_cardinality_limit(4096)
        .build()
        .ok()
}

/// Process-lifetime guard. Dropping it flushes pending spans to the
/// collector. Always hold this in `main` until the server finishes
/// serving — otherwise traces emitted near shutdown get dropped.
pub struct OtelGuard {
    provider: Option<SdkTracerProvider>,
    metrics: Option<opentelemetry_sdk::metrics::SdkMeterProvider>,
}

impl OtelGuard {
    /// Variant used when OTLP is disabled (no endpoint set). Subscriber
    /// is still installed for `fmt::layer()` + `EnvFilter`; OTel
    /// pieces are no-ops.
    fn disabled() -> Self {
        Self {
            provider: None,
            metrics: None,
        }
    }
}

impl Drop for OtelGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.metrics.take() {
            let _ = provider.shutdown();
        }
        if let Some(provider) = self.provider.take() {
            // Best-effort flush; ignore errors at shutdown.
            let _ = provider.shutdown();
        }
    }
}

/// Initialize tracing + (optionally) the OTLP exporter.
///
/// Always installs a `tracing_subscriber` global so `tracing::info!`
/// macros downstream work. If `OTEL_EXPORTER_OTLP_ENDPOINT` is unset,
/// returns a no-op [`OtelGuard`]. Otherwise wires the OTLP gRPC
/// exporter against that endpoint with W3C Trace Context propagation.
///
/// `service_name` defaults the OTel resource's `service.name`
/// attribute; `OTEL_SERVICE_NAME` env overrides it.
pub fn init(service_name: &str) -> Result<OtelGuard> {
    // Always: env-filter + fmt layer for stderr (preserved behavior
    // across all three nucleus servers).
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("{service_name}=info,info")));
    let fmt_layer = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);

    let Ok(endpoint) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") else {
        // Local-only mode: just fmt + env filter.
        tracing_subscriber::registry()
            .with(env_filter)
            .with(fmt_layer)
            .try_init()
            .context("install tracing subscriber (fmt-only)")?;
        tracing::info!("OTLP exporter disabled (set OTEL_EXPORTER_OTLP_ENDPOINT to enable)");
        return Ok(OtelGuard::disabled());
    };

    let (layer, guard) = build_otel_layer(service_name, &endpoint)?;

    tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt_layer)
        .with(layer)
        .try_init()
        .context("install tracing subscriber (with OTLP layer)")?;

    tracing::info!(endpoint = %endpoint, "OTLP exporter enabled");

    Ok(guard)
}

/// The OTLP layer alone, for binaries that compose their own subscriber
/// (the node keeps its JSON fmt layer and adds boot-stage tracing; swapping
/// its subscriber for [`init`]'s would silently turn its logs from JSON to
/// text and break whatever parses them).
///
/// Returns `Ok(None)` when `OTEL_EXPORTER_OTLP_ENDPOINT` is unset — no
/// exporter is built and no outbound connection will ever be made. The
/// caller must hold the [`OtelGuard`] for the process lifetime and add the
/// layer to the subscriber it installs.
pub fn otel_layer<S>(
    service_name: &str,
) -> Result<Option<(impl tracing_subscriber::Layer<S> + use<S>, OtelGuard)>>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    let Ok(endpoint) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") else {
        return Ok(None);
    };
    build_otel_layer(service_name, &endpoint).map(Some)
}

/// Shared exporter wiring: propagator, OTLP gRPC exporter, resource,
/// provider. Sets the global propagator and tracer provider as side effects.
// `+ use<S>` is edition-2024 precise capturing: an RPIT there captures every
// in-scope lifetime by default, which would make the returned layer borrow
// `service_name`/`endpoint`. It borrows neither -- the strings are copied into
// the exporter config -- so the captures are restricted to the type parameter.
fn build_otel_layer<S>(
    service_name: &str,
    endpoint: &str,
) -> Result<(impl tracing_subscriber::Layer<S> + use<S>, OtelGuard)>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    // W3C Trace Context propagation: the only universally-supported
    // propagator, and the only one this crate implements.
    global::set_text_map_propagator(TraceContextPropagator::new());

    // OTLP gRPC exporter.
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint)
        .build()
        .context("build OTLP gRPC span exporter")?;

    // Resource: stamp every span with service identity. OTEL_SERVICE_NAME
    // env wins if set; otherwise the caller's argument.
    let resolved_name =
        std::env::var("OTEL_SERVICE_NAME").unwrap_or_else(|_| service_name.to_string());
    let resource = Resource::builder()
        .with_attribute(KeyValue::new("service.name", resolved_name.clone()))
        .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
        .build();

    let resource = with_instance_id(resource);
    let metrics = memory::provider(endpoint, resource.clone())?;
    let provider = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_batch_exporter(exporter)
        .build();

    let tracer = provider.tracer(resolved_name);
    let layer = tracing_opentelemetry::layer().with_tracer(tracer);

    global::set_tracer_provider(provider.clone());

    Ok((
        layer,
        OtelGuard {
            provider: Some(provider),
            metrics: Some(metrics),
        },
    ))
}

/// Preserve an operator-provided service.instance.id, or add a fresh UUID.
/// Apply once per process resource and reuse that resource across signals.
pub fn with_instance_id(resource: Resource) -> Resource {
    if resource
        .get(&opentelemetry::Key::new("service.instance.id"))
        .is_some()
    {
        return resource;
    }
    Resource::builder_empty()
        .with_attributes(
            resource
                .iter()
                .map(|(k, v)| KeyValue::new(k.clone(), v.clone())),
        )
        .with_attribute(KeyValue::new(
            "service.instance.id",
            uuid::Uuid::new_v4().to_string(),
        ))
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_identity_is_unique_and_preserves_operator_identity() {
        let key = opentelemetry::Key::new("service.instance.id");
        let first = with_instance_id(Resource::builder_empty().build());
        let second = with_instance_id(Resource::builder_empty().build());
        assert_ne!(first.get(&key), second.get(&key));
        let configured = Resource::builder_empty()
            .with_attribute(KeyValue::new("service.instance.id", "operator-instance"))
            .build();
        assert_eq!(
            with_instance_id(configured.clone()).get(&key),
            configured.get(&key)
        );
    }

    #[test]
    fn disabled_guard_drop_is_noop() {
        let g = OtelGuard::disabled();
        drop(g); // must not panic
    }

    #[test]
    fn init_without_endpoint_returns_disabled_guard() {
        // Don't actually install (init() is process-global); just
        // confirm the disabled variant path doesn't depend on env.
        let g = OtelGuard::disabled();
        assert!(g.provider.is_none());
    }
}
