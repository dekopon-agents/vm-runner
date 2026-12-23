use crate::{ROLLUP_INTERVAL, config::Category};
use std::collections::BTreeMap;
use tokio::time::Instant;

#[derive(Default)]
struct Totals {
    count: u64,
    errors: u64,
}

pub(crate) struct RequestRollups {
    since: Instant,
    rows: BTreeMap<String, Totals>,
    max_named_routes: usize,
}

pub(crate) struct Batch {
    interval_ms: i64,
    rows: BTreeMap<String, Totals>,
}

impl RequestRollups {
    pub(crate) fn new() -> Self {
        Self {
            since: Instant::now(),
            rows: BTreeMap::new(),
            max_named_routes: 63,
        }
    }

    pub(crate) fn record(&mut self, route: String, status: poem::http::StatusCode) {
        let route = if self.rows.contains_key(&route) || self.rows.len() < self.max_named_routes {
            route
        } else {
            "*".into()
        };
        let row = self.rows.entry(route).or_default();
        row.count = row.count.saturating_add(1);
        row.errors = row.errors.saturating_add(u64::from(status.as_u16() >= 400));
    }

    pub(crate) fn tick(&mut self) -> Batch {
        self.drain(i64::try_from(ROLLUP_INTERVAL.as_millis()).unwrap_or(i64::MAX))
    }

    pub(crate) fn flush(&mut self) -> Batch {
        self.drain(i64::try_from(self.since.elapsed().as_millis()).unwrap_or(i64::MAX))
    }

    fn drain(&mut self, interval_ms: i64) -> Batch {
        let batch = Batch {
            interval_ms,
            rows: std::mem::take(&mut self.rows),
        };
        self.since = Instant::now();
        batch
    }
}

impl Batch {
    pub(crate) fn emit(self) {
        for (route, row) in self.rows {
            tracing::info!(name: "vm_runner.request.rollup", target: "vm.exec", {
                telemetry.detail = crate::telemetry::detail!(Category::VmExec),
                http.route = %route,
                rollup.interval_ms = self.interval_ms,
                vm_runner.request.count = i64::try_from(row.count).unwrap_or(i64::MAX),
                vm_runner.request.error.count = i64::try_from(row.errors).unwrap_or(i64::MAX),
            }, "vm_runner.request.rollup");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry::logs::AnyValue;
    use opentelemetry_sdk::logs::{InMemoryLogExporter, SdkLoggerProvider};
    use tracing_subscriber::layer::SubscriberExt;

    #[test]
    fn request_rollups_fold_the_sixty_fourth_new_route_without_losing_errors() {
        let mut rollups = RequestRollups::new();
        for n in 0..65 {
            rollups.record(format!("/route/{n}"), poem::http::StatusCode::NOT_FOUND);
        }
        let batch = rollups.flush();
        assert_eq!(batch.rows.len(), 64);
        assert_eq!(batch.rows.values().map(|row| row.count).sum::<u64>(), 65);
        assert_eq!(batch.rows.values().map(|row| row.errors).sum::<u64>(), 65);
        assert_eq!(batch.rows.get("*").map(|row| row.count), Some(2));
    }

    #[test]
    fn a_request_rollup_names_no_vm_and_keeps_integer_counts() {
        let exporter = InMemoryLogExporter::default();
        let provider = SdkLoggerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(
            opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(&provider),
        ));
        let mut rollups = RequestRollups::new();
        rollups.record(
            "/v1/sessions/{vm}/exec".into(),
            poem::http::StatusCode::BAD_REQUEST,
        );
        tracing::dispatcher::with_default(&dispatch, || rollups.flush().emit());
        let logs = exporter.get_emitted_logs().unwrap();
        let log = logs
            .iter()
            .find(|log| log.record.event_name() == Some("vm_runner.request.rollup"))
            .unwrap();
        assert!(
            !log.record
                .attributes_iter()
                .any(|(key, _)| key.as_str() == "vm_runner.session_id")
        );
        assert!(log.record.attributes_iter().any(|(key, value)| key.as_str()
            == "vm_runner.request.error.count"
            && value == &AnyValue::Int(1)));
        provider.shutdown().unwrap();
    }
}
