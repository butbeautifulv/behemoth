use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{Request, State};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::Response;

/// Low-cardinality HTTP metrics (route templates, not raw ids).
#[derive(Clone, Default)]
pub struct MetricsRegistry {
    inner: Arc<Mutex<HashMap<(String, String, u16), AtomicU64>>>,
    latency_sum_ms: Arc<AtomicU64>,
    latency_count: Arc<AtomicU64>,
    latency_bucket_le_5: Arc<AtomicU64>,
    latency_bucket_le_25: Arc<AtomicU64>,
    latency_bucket_le_100: Arc<AtomicU64>,
    latency_bucket_le_500: Arc<AtomicU64>,
    latency_bucket_le_2000: Arc<AtomicU64>,
    latency_bucket_inf: Arc<AtomicU64>,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn record(&self, method: &str, route: &str, status: u16, dur_ms: u64) {
        {
            let key = (method.to_string(), route.to_string(), status);
            let mut map = self.inner.lock().expect("metrics lock");
            map.entry(key)
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(1, Ordering::Relaxed);
        }
        self.latency_sum_ms.fetch_add(dur_ms, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        let bucket = if dur_ms <= 5 {
            &self.latency_bucket_le_5
        } else if dur_ms <= 25 {
            &self.latency_bucket_le_25
        } else if dur_ms <= 100 {
            &self.latency_bucket_le_100
        } else if dur_ms <= 500 {
            &self.latency_bucket_le_500
        } else if dur_ms <= 2000 {
            &self.latency_bucket_le_2000
        } else {
            &self.latency_bucket_inf
        };
        bucket.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP behemoth_http_requests_total HTTP requests by method, route, status\n");
        out.push_str("# TYPE behemoth_http_requests_total counter\n");
        let map = self.inner.lock().expect("metrics lock");
        let mut keys: Vec<_> = map.keys().cloned().collect();
        keys.sort_by(|a, b| (&a.0, &a.1, a.2).cmp(&(&b.0, &b.1, b.2)));
        for (method, route, status) in keys {
            if let Some(c) = map.get(&(method.clone(), route.clone(), status)) {
                let n = c.load(Ordering::Relaxed);
                out.push_str(&format!(
                    "behemoth_http_requests_total{{method=\"{method}\",route=\"{route}\",status=\"{status}\"}} {n}\n"
                ));
            }
        }
        drop(map);

        out.push_str("# HELP behemoth_http_request_duration_ms_sum Request duration sum (ms)\n");
        out.push_str("# TYPE behemoth_http_request_duration_ms_sum counter\n");
        out.push_str(&format!(
            "behemoth_http_request_duration_ms_sum {}\n",
            self.latency_sum_ms.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP behemoth_http_request_duration_ms_count Request duration count\n");
        out.push_str("# TYPE behemoth_http_request_duration_ms_count counter\n");
        out.push_str(&format!(
            "behemoth_http_request_duration_ms_count {}\n",
            self.latency_count.load(Ordering::Relaxed)
        ));

        let buckets = [
            ("5", self.latency_bucket_le_5.load(Ordering::Relaxed)),
            ("25", self.latency_bucket_le_25.load(Ordering::Relaxed)),
            ("100", self.latency_bucket_le_100.load(Ordering::Relaxed)),
            ("500", self.latency_bucket_le_500.load(Ordering::Relaxed)),
            ("2000", self.latency_bucket_le_2000.load(Ordering::Relaxed)),
            ("+Inf", self.latency_bucket_inf.load(Ordering::Relaxed)),
        ];
        // cumulative histogram style
        let mut cum = 0u64;
        out.push_str("# HELP behemoth_http_request_duration_ms Request duration histogram (ms)\n");
        out.push_str("# TYPE behemoth_http_request_duration_ms histogram\n");
        for (le, n) in buckets {
            cum += n;
            out.push_str(&format!(
                "behemoth_http_request_duration_ms_bucket{{le=\"{le}\"}} {cum}\n"
            ));
        }
        out.push_str(&format!(
            "behemoth_http_request_duration_ms_sum {}\n",
            self.latency_sum_ms.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "behemoth_http_request_duration_ms_count {}\n",
            self.latency_count.load(Ordering::Relaxed)
        ));
        out
    }
}

/// Collapse path params to templates to keep cardinality low.
pub fn route_template(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        out.push('/');
        if seg.chars().all(|c| c.is_ascii_digit()) {
            out.push_str("{id}");
        } else if looks_like_id(seg) {
            out.push_str("{id}");
        } else {
            out.push_str(seg);
        }
    }
    if out.is_empty() {
        "/".into()
    } else {
        out
    }
}

fn looks_like_id(seg: &str) -> bool {
    // long hex / uuid-ish
    seg.len() >= 16
        && seg
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-' || c == '_')
}

pub async fn metrics_middleware(
    State(reg): State<MetricsRegistry>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let skip = method == Method::GET && path == "/metrics";
    let start = Instant::now();
    let response = next.run(req).await;
    if !skip {
        let status = response.status().as_u16();
        let dur_ms = start.elapsed().as_millis() as u64;
        let route = route_template(&path);
        reg.record(method.as_str(), &route, status, dur_ms);
        tracing::info!(
            method = %method,
            route = %route,
            status,
            dur_ms,
            "http_request"
        );
    }
    response
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_ids() {
        assert_eq!(route_template("/engagements/12"), "/engagements/{id}");
        assert_eq!(
            route_template("/vectors/3/advance"),
            "/vectors/{id}/advance"
        );
        assert_eq!(route_template("/health"), "/health");
    }
}
